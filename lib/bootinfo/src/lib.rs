//! KOSMOS boot protocol.
//!
//! This crate is the *only* contract between a boot loader and the kernel.
//! It is deliberately tiny, `no_std`, allocation free and contains nothing but
//! plain old data, so that it can be linked into
//!
//!   * the BIOS boot loader  (32/64 bit freestanding code),
//!   * the UEFI boot loader  (uefi-rs),
//!   * the kernel itself.
//!
//! Everything a boot loader has to tell the kernel lives in [`BootInfo`].
//! The kernel receives a `&'static BootInfo` as its first argument.

#![no_std]

/// Magic value placed at the beginning of [`BootInfo`].
pub const BOOTINFO_MAGIC: u64 = 0x4B4F_534D_4F53_0001; // "KOSMOS" + protocol version 1
/// Version of this boot protocol.
pub const BOOTINFO_VERSION: u32 = 1;

/// Physical address the kernel image is linked at.
///
/// Both boot paths place the kernel exactly here so that the kernel can be a
/// plain identity mapped image.  Must match `kernel/linker.ld`.
pub const KERNEL_LOAD_ADDR: u64 = 0x0020_0000; // 2 MiB

/// Physical address the BIOS stage 2 (Rust part) is loaded at and linked at.
pub const STAGE2_LOAD_ADDR: u64 = 0x0001_0000;

/// Physical address of the raw hand-off block used on the BIOS path.
///
/// The fasm stage2 fills this structure in real mode, the Rust stage2 reads it.
pub const BIOS_RAW_BLOCK_ADDR: u64 = 0x0000_4F00;
/// Magic for [`BiosHandoff`].
pub const BIOS_RAW_MAGIC: u32 = 0x4B4F_5352; // "KOSR"

/// Number of memory map entries [`BootInfo`] can hold.
pub const MAX_MEMORY_REGIONS: usize = 96;
/// Maximum length of the kernel command line (including NUL).
pub const CMDLINE_LEN: usize = 256;

/// How the machine was booted.
#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BootKind {
    Unknown = 0,
    /// Legacy BIOS / CSM, booted from a 512 byte MBR style sector.
    Bios = 1,
    /// UEFI, booted from an EFI application.
    Uefi = 2,
}

/// Meaning of a [`MemoryRegion`].
#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemoryKind {
    /// RAM the kernel may use for anything.
    Usable = 1,
    /// RAM that is already occupied (loader, firmware, ...).
    Reserved = 2,
    /// ACPI tables / NVS.
    Acpi = 3,
    /// Memory that must not be touched, but is not RAM (MMIO, ROM, holes).
    Unusable = 4,
    /// Firmware runtime services code/data.
    Firmware = 5,
}

/// One physical memory range.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MemoryRegion {
    pub base: u64,
    pub len: u64,
    pub kind: u32,
    pub _pad: u32,
}

impl MemoryRegion {
    pub const fn empty() -> Self {
        Self { base: 0, len: 0, kind: 0, _pad: 0 }
    }

    pub fn end(&self) -> u64 {
        self.base.saturating_add(self.len)
    }

    pub fn kind(&self) -> Option<MemoryKind> {
        match self.kind {
            1 => Some(MemoryKind::Usable),
            2 => Some(MemoryKind::Reserved),
            3 => Some(MemoryKind::Acpi),
            4 => Some(MemoryKind::Unusable),
            5 => Some(MemoryKind::Firmware),
            _ => None,
        }
    }
}

/// Pixel layout of the linear framebuffer.
#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PixelFormat {
    Unknown = 0,
    /// 32bpp, byte order R,G,B,X in memory.
    Rgb = 1,
    /// 32bpp, byte order B,G,R,X in memory.
    Bgr = 2,
}

/// Linear framebuffer handed over by the firmware.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FramebufferInfo {
    /// Physical base address, 0 when there is no framebuffer.
    pub address: u64,
    /// Visible width in pixels.
    pub width: u32,
    /// Visible height in pixels.
    pub height: u32,
    /// Bytes per scan line.
    pub pitch: u32,
    /// Bits per pixel.
    pub bpp: u32,
    pub format: PixelFormat,
    pub _pad: u32,
}

impl FramebufferInfo {
    pub const fn empty() -> Self {
        Self { address: 0, width: 0, height: 0, pitch: 0, bpp: 0, format: PixelFormat::Unknown, _pad: 0 }
    }

    pub fn is_valid(&self) -> bool {
        self.address != 0 && self.width > 0 && self.height > 0 && self.pitch >= self.width * (self.bpp / 8)
    }
}

/// Everything the kernel needs to know about the machine it was booted on.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BootInfo {
    pub magic: u64,
    pub version: u32,
    pub boot_kind: u32,
    pub framebuffer: FramebufferInfo,
    pub memory_map_len: u32,
    /// Physical address of the ACPI RSDP, 0 when not found.
    pub rsdp: u64,
    pub kernel_base: u64,
    pub kernel_size: u64,
    /// Address of the kernel entry point (physical, identity mapped).
    pub kernel_entry: u64,
    pub memory_map: [MemoryRegion; MAX_MEMORY_REGIONS],
    pub cmdline: [u8; CMDLINE_LEN],
}

impl BootInfo {
    /// Create an empty, invalid `BootInfo`.
    pub const fn empty() -> Self {
        Self {
            magic: BOOTINFO_MAGIC,
            version: BOOTINFO_VERSION,
            boot_kind: BootKind::Unknown as u32,
            framebuffer: FramebufferInfo::empty(),
            memory_map_len: 0,
            rsdp: 0,
            kernel_base: KERNEL_LOAD_ADDR,
            kernel_size: 0,
            kernel_entry: KERNEL_LOAD_ADDR,
            memory_map: [MemoryRegion::empty(); MAX_MEMORY_REGIONS],
            cmdline: [0; CMDLINE_LEN],
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.magic != BOOTINFO_MAGIC {
            return Err("bad bootinfo magic");
        }
        if self.version != BOOTINFO_VERSION {
            return Err("unsupported bootinfo version");
        }
        if self.boot_kind != BootKind::Bios as u32 && self.boot_kind != BootKind::Uefi as u32 {
            return Err("bad boot kind");
        }
        if self.memory_map_len as usize > MAX_MEMORY_REGIONS {
            return Err("memory map too long");
        }
        if self.memory_map_len == 0 {
            return Err("empty memory map");
        }
        Ok(())
    }

    pub fn kind(&self) -> BootKind {
        match self.boot_kind {
            1 => BootKind::Bios,
            2 => BootKind::Uefi,
            _ => BootKind::Unknown,
        }
    }

    pub fn regions(&self) -> &[MemoryRegion] {
        &self.memory_map[..core::cmp::min(self.memory_map_len as usize, MAX_MEMORY_REGIONS)]
    }

    pub fn regions_mut(&mut self) -> &mut [MemoryRegion] {
        let n = core::cmp::min(self.memory_map_len as usize, MAX_MEMORY_REGIONS);
        &mut self.memory_map[..n]
    }

    /// Append a memory region, silently dropping it when the map is full.
    pub fn push_region(&mut self, region: MemoryRegion) {
        let n = self.memory_map_len as usize;
        if n < MAX_MEMORY_REGIONS && region.len != 0 {
            self.memory_map[n] = region;
            self.memory_map_len = (n + 1) as u32;
        }
    }

    /// Highest physical address covered by a usable region.
    pub fn highest_usable(&self) -> u64 {
        self.regions()
            .iter()
            .filter(|r| r.kind == MemoryKind::Usable as u32)
            .map(|r| r.end())
            .max()
            .unwrap_or(0)
    }

    /// Sum of all usable memory in bytes.
    pub fn usable_bytes(&self) -> u64 {
        self.regions().iter().filter(|r| r.kind == MemoryKind::Usable as u32).map(|r| r.len).sum()
    }

    /// Copy a command line string into the boot info.
    pub fn set_cmdline(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let n = core::cmp::min(bytes.len(), CMDLINE_LEN - 1);
        self.cmdline[..n].copy_from_slice(&bytes[..n]);
        self.cmdline[n] = 0;
    }

    /// The command line as a string slice.
    pub fn cmdline(&self) -> &str {
        let end = self.cmdline.iter().position(|&b| b == 0).unwrap_or(CMDLINE_LEN);
        core::str::from_utf8(&self.cmdline[..end]).unwrap_or("")
    }
}

/// Hand-off block written by the BIOS `fasm` stage 1/stage 2 and read by the
/// Rust stage 2 in long mode.
///
/// The layout is fixed and shared with
/// `boot/bootloader/amd64/bios/asm/stage1.asm` and `stage2.asm`; keep the three
/// in sync.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BiosHandoff {
    /// First LBA of the flat kernel image (patched by the build tool).
    pub kernel_lba: u32,
    /// Number of 512 byte sectors of the kernel image.
    pub kernel_sectors: u32,
    /// Number of sectors stage 1 loaded for stage 2 (fasm part + Rust part).
    pub stage2_sectors: u32,
    /// Exact size of the kernel image in bytes.
    pub kernel_size: u32,
    /// [`BIOS_RAW_MAGIC`] once the fasm stage 2 has run.
    pub magic: u32,
    pub e820_count: u32,
    /// Physical address of the [`E820Entry`] array.
    pub e820_addr: u32,
    /// Physical address of the VBE mode information block.
    pub vbe_mode_info: u32,
    /// VBE mode number, `0xFFFF` when no linear framebuffer mode was set.
    pub vbe_mode: u32,
    /// Bytes per scan line of the VBE mode.
    pub vbe_pitch: u32,
    /// Physical address of the ACPI RSDP, 0 when not found.
    pub rsdp: u64,
    /// Where the kernel image has been loaded (identity mapped).
    pub kernel_phys: u64,
    /// Copy of `kernel_size` as a 64 bit value.
    pub kernel_size64: u64,
    /// BIOS drive number the boot sector came from (0x80 = first disk).
    pub boot_drive: u32,
    pub _pad: u32,
}

impl BiosHandoff {
    /// Physical address of the hand-off block.
    pub const ADDR: u64 = BIOS_RAW_BLOCK_ADDR;

    pub fn is_valid(&self) -> bool {
        self.magic == BIOS_RAW_MAGIC
    }

    /// View the E820 entries recorded by the firmware.
    ///
    /// # Safety
    /// The caller must make sure `e820_addr` points at `e820_count` valid
    /// [`E820Entry`] values that are identity mapped.
    pub unsafe fn e820(&self) -> &'static [E820Entry] {
        if self.e820_addr == 0 || self.e820_count == 0 {
            return &[];
        }
        core::slice::from_raw_parts(self.e820_addr as *const E820Entry, self.e820_count as usize)
    }
}

/// One entry of the `INT 15h/E820` memory map, as reported by the BIOS.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct E820Entry {
    pub base: u64,
    pub len: u64,
    pub kind: u32,
    pub acpi_ext: u32,
}

impl E820Entry {
    pub fn to_region(&self) -> MemoryRegion {
        // E820 type 1 is usable; 3 is ACPI reclaimable; 4 is ACPI NVS;
        // everything else (2, 5, ...) is reserved.
        let kind = match self.kind {
            1 => MemoryKind::Usable,
            3 | 4 => MemoryKind::Acpi,
            9 | 10 | 11 | 12 | 13 | 14 => MemoryKind::Unusable,
            _ => MemoryKind::Reserved,
        };
        MemoryRegion { base: self.base, len: self.len, kind: kind as u32, _pad: 0 }
    }
}
