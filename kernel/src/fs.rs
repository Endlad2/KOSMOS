//! Disk and file system bring-up.
//!
//! Finds the ATA disks the machine has, mounts the first FAT32 volume it can
//! find and exposes it to the rest of the kernel.  This is what the loader and
//! later the Win32 subsystem read their files from.

use alloc::vec::Vec;

use kosmos_ata::AtaDrive;
use kosmos_fat::{DirEntry, Fat32};
use kosmos_log::{kinfo, kwarn};

/// A mounted volume.
pub struct Volume {
    /// The file system on the volume.
    pub file_system: Fat32<AtaDrive>,
    /// Index of the disk it lives on, for diagnostics.
    pub disk: usize,
}

/// The boot volume, if one was found.
static mut VOLUME: Option<Volume> = None;

/// Probe the disks and mount the first FAT32 volume.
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
                    VOLUME = Some(Volume { file_system, disk: index });
                }
                return;
            }
            Err(error) => {
                kwarn!("  disk {index}: not a FAT32 volume ({error:?})");
            }
        }
    }
    kwarn!("no FAT32 volume found");
}

/// Run `f` with the mounted volume, if there is one.
pub fn with_volume<R>(f: impl FnOnce(&mut Volume) -> R) -> Option<R> {
    // SAFETY: the volume is installed once during boot and only ever borrowed
    // mutably here, from a single thread.
    unsafe { (*core::ptr::addr_of_mut!(VOLUME)).as_mut().map(f) }
}

/// List a directory, returning its entries.
pub fn list_directory(path: &str) -> Option<Vec<DirEntry>> {
    with_volume(|volume| {
        let entry = volume.file_system.lookup(path).ok()?;
        if !entry.is_dir() {
            return None;
        }
        let mut entries = Vec::new();
        let result = volume.file_system.read_dir(entry.cluster, |entry| {
            entries.push(*entry);
            true
        });
        result.ok().map(|_| entries)
    })
    .flatten()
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
    .flatten()
}
