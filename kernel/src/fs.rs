//! Volumes and the namespace.
//!
//! KOSMOS mounts every FAT32 volume it finds and gives each one a drive letter,
//! the way Windows does.  A path such as `C:\SYSTEM32\CMD.EXE` names a volume
//! explicitly; a path without a letter is searched for on every volume in turn.
//!
//! That second rule is what makes one system image work no matter which disk the
//! firmware booted from: the BIOS loader reads its kernel from the raw first
//! disk, the UEFI loader from a FAT partition, and the data volume may be
//! either.  Programs should not have to know.
//!
//! # Ordering
//!
//! Volumes are ordered by preference: a volume that contains [`BOOT_MARKER`] is
//! searched first and becomes `C:`, because that is the volume the system was
//! installed on.  The rest follow in the order the disks were probed.

use alloc::string::String;
use alloc::vec::Vec;

use kosmos_ata::AtaDrive;
use kosmos_fat::{DirEntry, Fat32};
use kosmos_log::{kinfo, kwarn};

/// A file that marks the volume the system was installed on.
pub const BOOT_MARKER: &str = "\\KOSMOS\\SYSTEM32\\KERNEL32.DLL";

/// The first drive letter handed out.
const FIRST_LETTER: u8 = b'C';

/// A mounted volume.
pub struct Volume {
    /// The file system on the volume.
    pub file_system: Fat32<AtaDrive>,
    /// Index of the disk it lives on, for diagnostics.
    pub disk: usize,
    /// Drive letter, as an upper case ASCII character.
    pub letter: u8,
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
        kinfo!("  disk {index}: {} MiB, lba48={}", disk.sectors / 2048, disk.supports_lba48);
        match Fat32::mount(disk) {
            Ok(file_system) => {
                kinfo!(
                    "  mounted FAT32 on disk {index}: {} clusters of {} bytes",
                    file_system.cluster_count(),
                    file_system.cluster_size()
                );
                // SAFETY: single threaded boot.
                unsafe {
                    (*core::ptr::addr_of_mut!(VOLUMES))
                        .push(Volume { file_system, disk: index, letter: FIRST_LETTER });
                }
            }
            Err(error) => {
                kwarn!("  disk {index}: not a FAT32 volume ({error:?})");
            }
        }
    }

    // SAFETY: single threaded boot.
    if unsafe { (*core::ptr::addr_of!(VOLUMES)).is_empty() } {
        kwarn!("no FAT32 volume found");
        return;
    }
    prefer_boot_volume();
    assign_letters();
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

/// Give every volume a letter, in list order.
fn assign_letters() {
    // SAFETY: single threaded boot.
    let volumes = unsafe { &mut *core::ptr::addr_of_mut!(VOLUMES) };
    for (index, volume) in volumes.iter_mut().enumerate() {
        volume.letter = FIRST_LETTER + index as u8;
    }
    let letters: Vec<String> =
        volumes.iter().map(|volume| alloc::format!("{}:", volume.letter as char)).collect();
    kinfo!("drive letters: {}", letters.join(" "));
}

/// Number of mounted volumes.
pub fn volume_count() -> usize {
    // SAFETY: the list is installed once and only read afterwards.
    unsafe { (*core::ptr::addr_of!(VOLUMES)).len() }
}

/// The letter of the boot volume, which is the one programs start on.
pub fn boot_letter() -> u8 {
    // SAFETY: see `volume_count`.
    unsafe { (*core::ptr::addr_of!(VOLUMES)).first().map(|volume| volume.letter).unwrap_or(FIRST_LETTER) }
}

/// Split a path into an optional drive letter and the rest.
///
/// `C:\A\B` becomes `(Some(b'C'), "\A\B")`; `\A\B` becomes `(None, "\A\B")`.
pub fn split_drive(path: &str) -> (Option<u8>, &str) {
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        (Some(bytes[0].to_ascii_uppercase()), &path[2..])
    } else {
        (None, path)
    }
}

/// Run `f` with the volume that owns `letter`.
fn with_letter<R>(letter: u8, mut f: impl FnMut(&mut Volume) -> Option<R>) -> Option<R> {
    // SAFETY: the volumes are installed once during boot and only borrowed
    // mutably here, from a single thread.
    let volumes = unsafe { &mut *core::ptr::addr_of_mut!(VOLUMES) };
    volumes.iter_mut().find(|volume| volume.letter == letter).and_then(&mut f)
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

/// Run `f` on the volume a path names, or on every volume when it names none.
fn with_path<R>(path: &str, mut f: impl FnMut(&mut Volume, &str) -> Option<R>) -> Option<R> {
    let (letter, rest) = split_drive(path);
    match letter {
        Some(letter) => with_letter(letter, |volume| f(volume, rest)),
        None => with_volume(|volume| f(volume, rest)),
    }
}

/// Look up a path, honouring a drive letter when there is one.
pub fn lookup(path: &str) -> Option<DirEntry> {
    with_path(path, |volume, path| volume.file_system.lookup(path).ok())
}

/// List a directory, returning its entries.
pub fn list_directory(path: &str) -> Option<Vec<DirEntry>> {
    with_path(path, |volume, path| {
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
    with_path(path, |volume, path| {
        let entry = volume.file_system.lookup(path).ok()?;
        let mut buffer = alloc::vec![0u8; entry.size as usize];
        let read = volume.file_system.read_whole_file(&entry, &mut buffer).ok()?;
        buffer.truncate(read);
        Some(buffer)
    })
}

/// Whether a path names a volume root rather than a directory in it.
///
/// `C:` and `C:\` are the root of a volume; there is no file system object to
/// look up, so callers that list a directory handle it specially.
pub fn is_volume_root(path: &str) -> bool {
    let (_, rest) = split_drive(path);
    rest.is_empty() || rest == "\\"
}

/// Write a whole file, creating or replacing it.
pub fn write_file(path: &str, data: &[u8]) -> Option<()> {
    with_path(path, |volume, path| volume.file_system.create_file(path, data).ok())
}

/// Append to a file, creating it when it does not exist.
pub fn append_file(path: &str, data: &[u8]) -> Option<()> {
    with_path(path, |volume, path| volume.file_system.append_file(path, data).ok())
}

/// Create a directory.
pub fn create_directory(path: &str) -> Option<()> {
    with_path(path, |volume, path| volume.file_system.create_directory(path).ok())
}

/// Delete a file or an empty directory.
pub fn remove(path: &str) -> Option<()> {
    with_path(path, |volume, path| volume.file_system.remove(path).ok())
}

/// Move or rename a file within one volume.
///
/// Implemented as copy then delete, which is what a FAT volume requires: an
/// entry cannot be moved between two directories without being rewritten,
/// because the name lives in the directory rather than in the file.
pub fn rename(from: &str, to: &str) -> Option<()> {
    let data = read_file(from)?;
    let entry = lookup(from)?;
    if entry.is_dir() {
        // Directories are not moved yet: doing it correctly means rewriting
        // `..` in the moved directory and every entry below it.
        return None;
    }
    write_file(to, &data)?;
    remove(from)?;
    Some(())
}
