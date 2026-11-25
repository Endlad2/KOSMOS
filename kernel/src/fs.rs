//! Volumes and the namespace.
//!
//! KOSMOS mounts every FAT32 volume it finds.  A path such as `\SYSTEM32\CMD.EXE`
//! is resolved by asking each volume in turn, which is what makes the same
//! system image work no matter which disk the firmware booted from: the BIOS
//! loader reads its kernel from the raw first disk, the UEFI loader from a FAT
//! partition, and the data volume may be either of them.
//!
//! Volumes are ordered by preference: a volume that contains [`BOOT_MARKER`] is
//! searched first, because that is the volume the system was installed on.

use alloc::vec::Vec;

use kosmos_ata::AtaDrive;
use kosmos_fat::{DirEntry, Fat32};
use kosmos_log::{kinfo, kwarn};

/// A file that marks the volume the system was installed on.
pub const BOOT_MARKER: &str = "\\INIT.BIN";

/// A mounted volume.
pub struct Volume {
    /// The file system on the volume.
    pub file_system: Fat32<AtaDrive>,
    /// Index of the disk it lives on, for diagnostics.
    pub disk: usize,
}

/// Every mounted volume, in search order.
static mut VOLUMES: Vec<Volume> = Vec::new();

/// Probe the disks and mount every FAT32 volume.
pub fn init() {
    let disks = AtaDrive::probe_all();
    let count = disks.iter().flatten().count();
    kinfo!("{count} ATA disk(s)");

    for (index, disk) in disks.into_iter().enumerate() {
        let Some(disk) = disk else { continue };
        kinfo!(
            "  disk {index}: {} MiB, lba48={}",
            disk.sectors / 2048,
            disk.supports_lba48
        );
        match Fat32::mount(disk) {
            Ok(file_system) => {
                kinfo!(
                    "  mounted FAT32 on disk {index}: {} clusters of {} bytes",
                    file_system.cluster_count(),
                    file_system.cluster_size()
                );
                // SAFETY: single threaded boot.
                unsafe {
                    (*core::ptr::addr_of_mut!(VOLUMES)).push(Volume { file_system, disk: index });
                }
            }
            Err(error) => {
                kwarn!("  disk {index}: not a FAT32 volume ({error:?})");
            }
        }
    }

    if unsafe { (*core::ptr::addr_of!(VOLUMES)).is_empty() } {
        kwarn!("no FAT32 volume found");
        return;
    }
    prefer_boot_volume();
}

/// Move the volume that holds the boot marker to the front of the list.
fn prefer_boot_volume() {
    // SAFETY: single threaded boot.
    let volumes = unsafe { &mut *core::ptr::addr_of_mut!(VOLUMES) };
    let position = volumes
        .iter_mut()
        .position(|volume| volume.file_system.lookup(BOOT_MARKER).is_ok());
    if let Some(position) = position {
        if position != 0 {
            volumes.swap(0, position);
        }
        kinfo!("boot volume is disk {}", volumes[0].disk);
    }
}

/// Run `f` with every mounted volume until one returns `Some`.
pub fn with_volume<R>(mut f: impl FnMut(&mut Volume) -> Option<R>) -> Option<R> {
    // SAFETY: the volumes are installed once during boot and only borrowed
    // mutably here, from a single thread.
    let volumes = unsafe { &mut *core::ptr::addr_of_mut!(VOLUMES) };
    for volume in volumes.iter_mut() {
        if let Some(result) = f(volume) {
            return Some(result);
        }
    }
    None
}

/// Look up a path on the first volume that has it.
pub fn lookup(path: &str) -> Option<DirEntry> {
    with_volume(|volume| volume.file_system.lookup(path).ok())
}

/// List a directory, returning its entries.
pub fn list_directory(path: &str) -> Option<Vec<DirEntry>> {
    with_volume(|volume| {
        let entry = volume.file_system.lookup(path).ok()?;
        if !entry.is_dir() {
            return None;
        }
        let mut entries = Vec::new();
        volume
            .file_system
            .read_dir(entry.cluster, |entry| {
                entries.push(*entry);
                true
            })
            .ok()?;
        Some(entries)
    })
}

/// Read a whole file into memory.
pub fn read_file(path: &str) -> Option<Vec<u8>> {
    with_volume(|volume| {
        let entry = volume.file_system.lookup(path).ok()?;
        let mut buffer = alloc::vec![0u8; entry.size as usize];
        let read = volume.file_system.read_whole_file(&entry, &mut buffer).ok()?;
        buffer.truncate(read);
        Some(buffer)
    })
}
