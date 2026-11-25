//! KOSMOS UEFI boot loader - platform crate.
//!
//! Runs as a normal UEFI application (`BOOTX64.EFI`) on the FAT formatted EFI
//! system partition.  Steps:
//!
//! 1. bring up the serial console and report the firmware revision,
//! 2. find the graphics output protocol and record the linear framebuffer,
//! 3. read `\EFI\KOSMOS\KERNEL.BIN` into a staging buffer,
//! 4. find the ACPI RSDP in the configuration tables,
//! 5. leave boot services and translate the UEFI memory map into our own,
//! 6. copy the kernel from the staging buffer to its link address, which is
//!    only guaranteed to be free once boot services are gone,
//! 7. return the [`BootInfo`]; the firmware independent code jumps to the
//!    kernel.
//!
//! No heap allocator is used anywhere, so the loader stays small and its
//! behaviour is predictable.

#![no_std]

use kosmos_bootinfo::{
    BootInfo, BootKind, FramebufferInfo, MemoryKind, MemoryRegion, PixelFormat, KERNEL_LOAD_ADDR,
};
use kosmos_log::{kerror, kinfo, kprintln, Console};
use kosmos_serial::Serial;

use uefi::boot::{self, AllocateType, MemoryType};
use uefi::cstr16;
use uefi::data_types::PhysicalAddress;
use uefi::mem::memory_map::{MemoryMap, MemoryMapOwned};
use uefi::proto::console::gop::{GraphicsOutput, PixelFormat as GopPixelFormat};
use uefi::proto::media::file::{File, FileAttribute, FileMode, FileType};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::Identify;
use uefi::table::cfg::{ACPI2_GUID, ACPI_GUID};

/// Path of the flat kernel image on the EFI system partition.
const KERNEL_PATH: &uefi::CStr16 = cstr16!("\\EFI\\KOSMOS\\KERNEL.BIN");
/// Upper bound for the kernel image we are willing to load.
const KERNEL_MAX_SIZE: usize = 32 * 1024 * 1024;
/// Page size assumed throughout the loader.
const PAGE_SIZE: usize = 4096;

/// The one and only boot information block.
static mut BOOT_INFO: BootInfo = BootInfo::empty();
/// Serial console, kept alive for the whole run.
static mut SERIAL: Option<Serial> = None;

/// Everything the loader has to remember across `exit_boot_services`.
struct Staged {
    /// Physical address of the staging buffer.
    buffer: u64,
    /// Size of the kernel image in bytes.
    size: u64,
    /// Number of pages the staging buffer occupies.
    pages: usize,
    framebuffer: FramebufferInfo,
    rsdp: u64,
}

/// Load the kernel, build the boot information and hand it over.
pub fn boot() -> &'static BootInfo {
    // SAFETY: single threaded, called once from the UEFI entry point.
    unsafe {
        SERIAL = Some(Serial::init());
        kosmos_log::install((*core::ptr::addr_of!(SERIAL)).as_ref().unwrap() as &'static dyn Console);
    }

    kprintln!();
    kprintln!("KOSMOS UEFI boot loader");
    kinfo!("firmware revision {:#x}", uefi::system::uefi_revision().0);

    let framebuffer = find_framebuffer();
    if framebuffer.is_valid() {
        kinfo!(
            "framebuffer {:#x} {}x{}x{} pitch {}",
            framebuffer.address,
            framebuffer.width,
            framebuffer.height,
            framebuffer.bpp,
            framebuffer.pitch
        );
    }
    let rsdp = find_rsdp();
    kinfo!("boot info block at {:#x}", core::ptr::addr_of!(BOOT_INFO) as u64);
    let staged = stage_kernel(framebuffer, rsdp);

    // --- leave boot services ---------------------------------------------
    // SAFETY: every protocol reference is dropped by now; only plain physical
    // addresses are kept in `staged`.
    let memory_map = unsafe { boot::exit_boot_services(MemoryType::LOADER_DATA) };
    kinfo!("left boot services, {} memory map entries", memory_map.entries().len());

    install_kernel(&staged, &memory_map);
    build_boot_info(&staged, &memory_map)
}

/// Reserve a staging buffer and read the kernel image into it.
fn stage_kernel(framebuffer: FramebufferInfo, rsdp: u64) -> Staged {
    let pages = KERNEL_MAX_SIZE / PAGE_SIZE;
    let buffer = match boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, pages) {
        Ok(ptr) => ptr.as_ptr() as u64,
        Err(err) => {
            kerror!("cannot allocate the kernel staging buffer: {:?}", err);
            fatal();
        }
    };
    kinfo!("staging buffer at {buffer:#x}, {pages} pages");

    let size = read_kernel(buffer as *mut u8);
    if size == 0 {
        kerror!("the kernel image is empty");
        fatal();
    }
    Staged { buffer, size, pages, framebuffer, rsdp }
}

/// Read `\EFI\KOSMOS\KERNEL.BIN` into `dst`, returning its size.
fn read_kernel(dst: *mut u8) -> u64 {
    let mut sfs = open_boot_volume();
    let mut root = match sfs.open_volume() {
        Ok(root) => root,
        Err(err) => {
            kerror!("cannot open the volume: {:?}", err);
            fatal();
        }
    };
    let handle = match root.open(KERNEL_PATH, FileMode::Read, FileAttribute::empty()) {
        Ok(handle) => handle,
        Err(err) => {
            kerror!("cannot open the kernel image: {:?}", err);
            fatal();
        }
    };
    let mut file = match handle.into_type() {
        Ok(FileType::Regular(file)) => file,
        _ => {
            kerror!("the kernel image is not a regular file");
            fatal();
        }
    };

    let mut total = 0usize;
    loop {
        // SAFETY: `dst` points at KERNEL_MAX_SIZE bytes of our own buffer.
        let chunk = unsafe {
            core::slice::from_raw_parts_mut(dst.add(total), KERNEL_MAX_SIZE - total)
        };
        match file.read(chunk) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if total >= KERNEL_MAX_SIZE {
                    kerror!("kernel image too large");
                    fatal();
                }
            }
            Err(err) => {
                kerror!("read error: {:?}", err);
                fatal();
            }
        }
    }

    drop(file);
    drop(root);
    drop(sfs);
    kinfo!("kernel image: {} bytes", total);
    total as u64
}

/// Open the file system our own image was loaded from.
///
/// The straightforward `get_image_file_system` walks the device path of the
/// loaded image; some firmware does not expose it, so we fall back to probing
/// every `SimpleFileSystem` in the system for our kernel file.
fn open_boot_volume() -> boot::ScopedProtocol<SimpleFileSystem> {
    if let Ok(sfs) = boot::get_image_file_system(boot::image_handle()) {
        return sfs;
    }
    kinfo!("image file system not available, scanning all volumes");

    let handles = match boot::locate_handle_buffer(boot::SearchType::ByProtocol(
        &<SimpleFileSystem as Identify>::GUID,
    )) {
        Ok(handles) => handles,
        Err(err) => {
            kerror!("cannot enumerate file systems: {:?}", err);
            fatal();
        }
    };
    for &handle in handles.as_ref() {
        let mut sfs = match boot::open_protocol_exclusive::<SimpleFileSystem>(handle) {
            Ok(sfs) => sfs,
            Err(_) => continue,
        };
        let mut root = match sfs.open_volume() {
            Ok(root) => root,
            Err(_) => continue,
        };
        if root.open(KERNEL_PATH, FileMode::Read, FileAttribute::empty()).is_ok() {
            drop(root);
            return sfs;
        }
    }
    kerror!("no volume contains {KERNEL_PATH:?}");
    fatal()
}

/// Copy the staged kernel image to its link address.
///
/// This has to happen *after* `exit_boot_services`: until then the firmware may
/// own the pages at [`KERNEL_LOAD_ADDR`], and UEFI refuses to hand out memory at
/// a fixed address that is already in use.
fn install_kernel(staged: &Staged, memory_map: &MemoryMapOwned) {
    let size = (staged.size + PAGE_SIZE as u64 - 1) & !(PAGE_SIZE as u64 - 1);
    let target = KERNEL_LOAD_ADDR..KERNEL_LOAD_ADDR + size;

    // Refuse to scribble over firmware memory that stays live.
    for entry in memory_map.entries() {
        let start = entry.phys_start;
        let end = start + entry.page_count as u64 * PAGE_SIZE as u64;
        if end <= target.start || start >= target.end {
            continue;
        }
        match entry.ty {
            MemoryType::CONVENTIONAL
            | MemoryType::BOOT_SERVICES_CODE
            | MemoryType::BOOT_SERVICES_DATA
            | MemoryType::LOADER_CODE
            | MemoryType::LOADER_DATA => {}
            other => {
                kerror!(
                    "kernel load address {:#x}..{:#x} overlaps live firmware memory ({:?} at {:#x})",
                    target.start,
                    target.end,
                    other,
                    start
                );
                fatal();
            }
        }
    }

    // SAFETY: both ranges are valid physical memory, we checked the target
    // above and the source is our own allocation.  They cannot overlap: the
    // staging buffer is handed out by the firmware, and the kernel address was
    // either free or just released by the boot services.
    unsafe {
        core::ptr::copy_nonoverlapping(
            staged.buffer as *const u8,
            KERNEL_LOAD_ADDR as *mut u8,
            staged.size as usize,
        );
    }
    kinfo!("kernel installed at {:#x} ({} bytes)", KERNEL_LOAD_ADDR, staged.size);
    kinfo!("boot info block at {:#x}", core::ptr::addr_of!(BOOT_INFO) as u64);
}

/// Translate the UEFI memory map into a [`BootInfo`].
fn build_boot_info(staged: &Staged, memory_map: &MemoryMapOwned) -> &'static BootInfo {
    // SAFETY: single threaded boot.
    let info: &'static mut BootInfo = unsafe { &mut *core::ptr::addr_of_mut!(BOOT_INFO) };
    *info = BootInfo::empty();
    info.boot_kind = BootKind::Uefi as u32;
    info.kernel_base = KERNEL_LOAD_ADDR;
    info.kernel_entry = KERNEL_LOAD_ADDR;
    info.kernel_size = staged.size;
    info.rsdp = staged.rsdp;
    info.framebuffer = staged.framebuffer;
    info.set_cmdline("boot=uefi");

    for entry in memory_map.entries() {
        let kind = match entry.ty {
            // Boot services are gone, so their memory is ours to use.
            MemoryType::CONVENTIONAL
            | MemoryType::BOOT_SERVICES_CODE
            | MemoryType::BOOT_SERVICES_DATA => MemoryKind::Usable,
            MemoryType::ACPI_RECLAIM | MemoryType::ACPI_NON_VOLATILE => MemoryKind::Acpi,
            MemoryType::UNUSABLE | MemoryType::MMIO | MemoryType::MMIO_PORT_SPACE => {
                MemoryKind::Unusable
            }
            MemoryType::RUNTIME_SERVICES_CODE | MemoryType::RUNTIME_SERVICES_DATA => {
                MemoryKind::Firmware
            }
            _ => MemoryKind::Reserved,
        };
        info.push_region(MemoryRegion {
            base: entry.phys_start,
            len: entry.page_count as u64 * PAGE_SIZE as u64,
            kind: kind as u32,
            _pad: 0,
        });
    }

    // Protect the kernel image, the staging buffer and the framebuffer
    // explicitly, whatever the firmware says about them.
    info.push_region(MemoryRegion {
        base: KERNEL_LOAD_ADDR,
        len: (staged.size + PAGE_SIZE as u64 - 1) & !(PAGE_SIZE as u64 - 1),
        kind: MemoryKind::Reserved as u32,
        _pad: 0,
    });
    info.push_region(MemoryRegion {
        base: staged.buffer,
        len: staged.pages as u64 * PAGE_SIZE as u64,
        kind: MemoryKind::Reserved as u32,
        _pad: 0,
    });
    if info.framebuffer.is_valid() {
        info.push_region(MemoryRegion {
            base: info.framebuffer.address,
            len: u64::from(info.framebuffer.pitch) * u64::from(info.framebuffer.height),
            kind: MemoryKind::Reserved as u32,
            _pad: 0,
        });
    }

    info
}

/// Find the first graphics output protocol and describe its framebuffer.
fn find_framebuffer() -> FramebufferInfo {
    let handle = match boot::get_handle_for_protocol::<GraphicsOutput>() {
        Ok(handle) => handle,
        Err(_) => {
            kerror!("no graphics output protocol");
            return FramebufferInfo::empty();
        }
    };
    let mut gop = match boot::open_protocol_exclusive::<GraphicsOutput>(handle) {
        Ok(gop) => gop,
        Err(_) => {
            kerror!("cannot open the graphics output protocol");
            return FramebufferInfo::empty();
        }
    };

    let mode = gop.current_mode_info();
    let (width, height) = mode.resolution();
    let format = match mode.pixel_format() {
        GopPixelFormat::Rgb => PixelFormat::Rgb,
        GopPixelFormat::Bgr => PixelFormat::Bgr,
        _ => PixelFormat::Unknown,
    };

    // The frame buffer base is a physical address; it stays valid after we
    // leave boot services, the protocol handle does not.
    let address = gop.frame_buffer().as_mut_ptr() as u64;
    let pitch = mode.stride() as u32 * 4;

    FramebufferInfo {
        address,
        width: width as u32,
        height: height as u32,
        pitch,
        bpp: 32,
        format,
        _pad: 0,
    }
}

/// Look for the ACPI RSDP in the UEFI configuration tables.
fn find_rsdp() -> u64 {
    uefi::system::with_config_table(|entries| {
        let mut rsdp = 0u64;
        for entry in entries {
            if entry.guid == ACPI2_GUID {
                // Prefer the ACPI 2.0+ table when the firmware provides one.
                rsdp = entry.address as PhysicalAddress;
            } else if entry.guid == ACPI_GUID && rsdp == 0 {
                rsdp = entry.address as PhysicalAddress;
            }
        }
        if rsdp != 0 {
            kinfo!("RSDP at {rsdp:#x}");
        } else {
            kerror!("no ACPI table found");
        }
        rsdp
    })
}

/// Stop the machine.
fn fatal() -> ! {
    loop {
        kosmos_port_io::halt();
    }
}
