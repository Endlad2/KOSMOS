//! FAT32 file system driver, read only.
//!
//! KOSMOS only needs to read from disk to start with: the kernel image, the
//! system DLLs and the programs come from a FAT32 volume, exactly like they
//! would on a real Windows installation.  Writing comes later, when there is
//! something worth persisting.
//!
//! # What is supported
//!
//! * FAT32 as specified by the Microsoft FAT specification, including
//!   subdirectories and long file names,
//! * both the 32 bit and the "FAT32 with 16 bit fields" layouts that mkfs tools
//!   produce for small volumes,
//! * reading files into caller supplied buffers, sector by sector.
//!
//! # What is not
//!
//! * FAT12 and FAT16, exFAT, writing, defragmentation, bad cluster remapping.
//!
//! The driver never allocates: it keeps a single cluster sized scratch buffer in
//! the [`Fat32`] value itself, so it can be used before the heap exists.

#![no_std]

use kosmos_block::{BlockDevice, BlockError, SECTOR_SIZE};

/// Maximum length of a file name we keep, including the terminating NUL.
pub const MAX_NAME: usize = 256;

/// Maximum length of a full path.
pub const MAX_PATH: usize = 260;

/// End of cluster chain marker.
const CLUSTER_END: u32 = 0x0FFF_FFF8;
/// Free cluster marker.
const CLUSTER_FREE: u32 = 0;
/// Attribute: read only.
pub const ATTR_READ_ONLY: u8 = 0x01;
/// Attribute: hidden.
pub const ATTR_HIDDEN: u8 = 0x02;
/// Attribute: system.
pub const ATTR_SYSTEM: u8 = 0x04;
/// Attribute: volume label.
pub const ATTR_VOLUME_ID: u8 = 0x08;
/// Attribute: directory.
pub const ATTR_DIRECTORY: u8 = 0x10;
/// Attribute: archive.
pub const ATTR_ARCHIVE: u8 = 0x20;
/// Attribute mask for "long file name" entries.
const ATTR_LFN: u8 = 0x0F;

/// Errors the file system can report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatError {
    /// The device does not contain a FAT32 volume.
    NotFat32,
    /// The device returned an error.
    Io(BlockError),
    /// The path does not exist.
    NotFound,
    /// The path is a directory, but a file was expected (or the reverse).
    NotAFile,
    /// A directory entry is corrupt.
    Corrupt,
    /// The caller's buffer is too small.
    BufferTooSmall,
    /// The name is too long.
    NameTooLong,
}

impl From<BlockError> for FatError {
    fn from(error: BlockError) -> Self {
        FatError::Io(error)
    }
}

/// One directory entry.
#[derive(Clone, Copy)]
pub struct DirEntry {
    /// First cluster of the file, 0 for an empty file.
    pub cluster: u32,
    /// Size in bytes.
    pub size: u32,
    /// Attributes.
    pub attributes: u8,
    /// Name, NUL terminated, as stored in the directory.
    pub name: [u8; MAX_NAME],
    /// Length of the name in bytes, not counting the NUL.
    pub name_len: usize,
}

impl DirEntry {
    const fn empty() -> Self {
        Self { cluster: 0, size: 0, attributes: 0, name: [0; MAX_NAME], name_len: 0 }
    }

    /// The entry's name as a string slice.
    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("<invalid>")
    }

    /// Whether the entry is a directory.
    pub fn is_dir(&self) -> bool {
        self.attributes & ATTR_DIRECTORY != 0
    }

    /// Whether the entry is a volume label rather than a file.
    pub fn is_volume_label(&self) -> bool {
        self.attributes & ATTR_VOLUME_ID != 0
    }
}

/// A mounted FAT32 volume.
pub struct Fat32<D: BlockDevice> {
    device: D,
    /// Bytes per sector, normally 512.
    sector_size: usize,
    /// Sectors per cluster.
    sectors_per_cluster: u32,
    /// First sector of the first FAT.
    fat_start: u64,
    /// First sector of the data region.
    data_start: u64,
    /// Root directory cluster.
    root_cluster: u32,
    /// Number of sectors occupied by one FAT.
    fat_sectors: u32,
    /// Number of clusters in the data region.
    cluster_count: u32,
    /// Size of one cluster in bytes.
    cluster_len: usize,
}

impl<D: BlockDevice> Fat32<D> {
    /// Parse the boot sector of `device` and mount the volume.
    pub fn mount(device: D) -> Result<Self, FatError> {
        let mut volume = Fat32 {
            device,
            sector_size: SECTOR_SIZE,
            sectors_per_cluster: 1,
            fat_start: 0,
            data_start: 0,
            root_cluster: 0,
            fat_sectors: 0,
            cluster_count: 0,
            cluster_len: 0,
        };

        let mut boot = [0u8; SECTOR_SIZE];
        volume.device.read_sectors(0, 1, &mut boot)?;

        // A FAT volume starts with a jump instruction and ends with 0x55AA.
        if boot[510] != 0x55 || boot[511] != 0xAA {
            return Err(FatError::NotFat32);
        }
        let bytes_per_sector = u16::from_le_bytes([boot[11], boot[12]]) as usize;
        let sectors_per_cluster = boot[13] as u32;
        let reserved = u16::from_le_bytes([boot[14], boot[15]]) as u64;
        let fat_count = boot[16] as u32;
        let total16 = u16::from_le_bytes([boot[19], boot[20]]) as u32;
        let fat_size16 = u16::from_le_bytes([boot[22], boot[23]]) as u32;
        let total32 = u32::from_le_bytes([boot[32], boot[33], boot[34], boot[35]]);
        let fat_size32 = u32::from_le_bytes([boot[36], boot[37], boot[38], boot[39]]);
        let root_cluster = u32::from_le_bytes([boot[44], boot[45], boot[46], boot[47]]) & 0x0FFF_FFFF;

        if bytes_per_sector < SECTOR_SIZE || bytes_per_sector > 4096 {
            return Err(FatError::NotFat32);
        }
        if !bytes_per_sector.is_power_of_two() || sectors_per_cluster == 0 {
            return Err(FatError::NotFat32);
        }
        if sectors_per_cluster > 128 || sectors_per_cluster * bytes_per_sector as u32 > 4096 {
            return Err(FatError::NotFat32);
        }
        let fat_sectors = if fat_size16 != 0 { fat_size16 } else { fat_size32 };
        if fat_sectors == 0 || fat_count == 0 {
            return Err(FatError::NotFat32);
        }
        let total_sectors = if total16 != 0 { total16 } else { total32 } as u64;
        if total_sectors == 0 {
            return Err(FatError::NotFat32);
        }
        if root_cluster < 2 {
            return Err(FatError::NotFat32);
        }

        let fat_start = reserved;
        let data_start = reserved + u64::from(fat_count) * u64::from(fat_sectors);
        if data_start >= total_sectors {
            return Err(FatError::NotFat32);
        }
        let data_sectors = total_sectors - data_start;
        let cluster_count = (data_sectors / u64::from(sectors_per_cluster)) as u32;

        volume.sector_size = bytes_per_sector;
        volume.sectors_per_cluster = sectors_per_cluster;
        volume.fat_start = fat_start;
        volume.data_start = data_start;
        volume.root_cluster = root_cluster;
        volume.fat_sectors = fat_sectors;
        volume.cluster_count = cluster_count;
        volume.cluster_len = (sectors_per_cluster as usize) * bytes_per_sector;
        Ok(volume)
    }

    /// The underlying device.
    pub fn device(&self) -> &D {
        &self.device
    }

    /// Number of clusters in the data region.
    pub fn cluster_count(&self) -> u32 {
        self.cluster_count
    }

    /// Size of one cluster in bytes.
    pub fn cluster_size(&self) -> usize {
        self.cluster_len
    }

    /// First sector of `cluster`.
    fn cluster_sector(&self, cluster: u32) -> u64 {
        self.data_start + u64::from(cluster - 2) * u64::from(self.sectors_per_cluster)
    }

    /// Follow the FAT from `cluster` and return the next one.
    fn next_cluster(&mut self, cluster: u32) -> Result<Option<u32>, FatError> {
        let entry_offset = u64::from(cluster) * 4;
        let sector = self.fat_start + entry_offset / self.sector_size as u64;
        let offset = (entry_offset % self.sector_size as u64) as usize;

        let mut buffer = [0u8; SECTOR_SIZE];
        let slice = &mut buffer[..self.sector_size];
        self.device.read_sectors(sector, 1, slice)?;
        let value = u32::from_le_bytes([slice[offset], slice[offset + 1], slice[offset + 2], slice[offset + 3]])
            & 0x0FFF_FFFF;

        if value >= CLUSTER_END {
            Ok(None)
        } else if value == CLUSTER_FREE || value == 1 || value >= self.cluster_count + 2 {
            // A zero or out of range entry in the middle of a chain means the
            // chain is corrupt; treat it as the end rather than looping.
            Ok(None)
        } else {
            Ok(Some(value))
        }
    }

    /// Find an entry by name inside the directory starting at `dir_cluster`.
    fn find_in(&mut self, dir_cluster: u32, name: &str) -> Result<DirEntry, FatError> {
        let mut cluster = dir_cluster;
        loop {
            let sectors = self.sectors_per_cluster as usize;
            let sector = self.cluster_sector(cluster);
            let mut buffer = [0u8; 4096];
            let slice = &mut buffer[..self.cluster_len];
            self.device.read_sectors(sector, sectors, slice)?;

            let mut offset = 0usize;
            while offset + 32 <= self.cluster_len {
                let entry = &slice[offset..offset + 32];
                if entry[0] == 0x00 {
                    // End of directory.
                    return Err(FatError::NotFound);
                }
                if entry[0] == 0xE5 {
                    offset += 32;
                    continue;
                }
                if entry[11] == ATTR_LFN {
                    // Long name entries are skipped here; `find_in` matches the
                    // 8.3 name, which every file on the volume has.
                    offset += 32;
                    continue;
                }
                if entry[11] & ATTR_VOLUME_ID != 0 {
                    offset += 32;
                    continue;
                }
                if let Some(candidate) = short_name_matches(entry, name) {
                    if candidate {
                        return Ok(parse_entry(entry));
                    }
                }
                offset += 32;
            }

            match self.next_cluster(cluster)? {
                Some(next) => cluster = next,
                None => return Err(FatError::NotFound),
            }
        }
    }

    /// Look up a path such as `\SYSTEM32\CMD.EXE`.
    pub fn lookup(&mut self, path: &str) -> Result<DirEntry, FatError> {
        let mut cluster = self.root_cluster;
        let mut found = DirEntry::empty();
        let mut any = false;

        for component in path.split(['\\', '/']).filter(|part| !part.is_empty()) {
            if component.len() >= MAX_NAME {
                return Err(FatError::NameTooLong);
            }
            if !any && component == "." {
                continue;
            }
            found = self.find_in(cluster, component)?;
            cluster = found.cluster;
            any = true;
        }

        if !any {
            // The root directory itself.
            return Ok(DirEntry {
                cluster: self.root_cluster,
                size: 0,
                attributes: ATTR_DIRECTORY,
                name: [0; MAX_NAME],
                name_len: 0,
            });
        }
        Ok(found)
    }

    /// Call `callback` for every entry of the directory at `dir_cluster`.
    ///
    /// Iteration stops early when the callback returns `false`.
    pub fn read_dir<F: FnMut(&DirEntry) -> bool>(
        &mut self,
        dir_cluster: u32,
        mut callback: F,
    ) -> Result<(), FatError> {
        let mut cluster = dir_cluster;
        let mut long_name = [0u8; MAX_NAME];
        let mut long_len = 0usize;
        let mut long_checksum = 0u8;
        let mut have_long = false;

        loop {
            let sectors = self.sectors_per_cluster as usize;
            let sector = self.cluster_sector(cluster);
            let mut buffer = [0u8; 4096];
            let slice = &mut buffer[..self.cluster_len];
            self.device.read_sectors(sector, sectors, slice)?;

            let mut offset = 0usize;
            while offset + 32 <= self.cluster_len {
                let entry = &slice[offset..offset + 32];
                if entry[0] == 0x00 {
                    return Ok(());
                }
                if entry[0] == 0xE5 {
                    have_long = false;
                    long_len = 0;
                    offset += 32;
                    continue;
                }
                if entry[11] == ATTR_LFN {
                    // Long name entries come in reverse order, immediately
                    // before the short entry they belong to.
                    let order = entry[0] & 0x1F;
                    if order & 0x40 != 0 {
                        long_len = 0;
                        long_name = [0; MAX_NAME];
                        long_checksum = entry[13];
                    }
                    if entry[13] != long_checksum {
                        have_long = false;
                    } else {
                        collect_lfn(entry, &mut long_name, &mut long_len);
                        have_long = true;
                    }
                    offset += 32;
                    continue;
                }
                if entry[11] & ATTR_VOLUME_ID != 0 {
                    have_long = false;
                    offset += 32;
                    continue;
                }

                let mut parsed = parse_entry(entry);
                if have_long && checksum(entry) == long_checksum && long_len > 0 {
                    parsed.name = long_name;
                    parsed.name_len = long_len.min(MAX_NAME - 1);
                    parsed.name[parsed.name_len] = 0;
                }
                have_long = false;
                long_len = 0;

                if !callback(&parsed) {
                    return Ok(());
                }
                offset += 32;
            }

            match self.next_cluster(cluster)? {
                Some(next) => cluster = next,
                None => return Ok(()),
            }
        }
    }

    /// Read `buffer.len()` bytes of `entry` starting at `offset`.
    ///
    /// Returns the number of bytes actually read, which is short only when the
    /// end of the file is reached.
    pub fn read_file(
        &mut self,
        entry: &DirEntry,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, FatError> {
        if entry.is_dir() {
            return Err(FatError::NotAFile);
        }
        if offset >= u64::from(entry.size) || buffer.is_empty() {
            return Ok(0);
        }

        let cluster_size = self.cluster_len as u64;
        let mut skip_clusters = offset / cluster_size;
        let mut cluster = entry.cluster;
        while skip_clusters > 0 {
            match self.next_cluster(cluster)? {
                Some(next) => cluster = next,
                None => return Ok(0),
            }
            skip_clusters -= 1;
        }

        let mut position = offset % cluster_size;
        let mut done = 0usize;
        let remaining_file = u64::from(entry.size) - offset;
        let wanted = buffer.len().min(remaining_file as usize);

        while done < wanted {
            if cluster < 2 {
                break;
            }
            let sector = self.cluster_sector(cluster);
            let sectors = self.sectors_per_cluster as usize;
            let mut scratch = [0u8; 4096];
            let slice = &mut scratch[..self.cluster_len];
            self.device.read_sectors(sector, sectors, slice)?;

            let available = self.cluster_len - position as usize;
            let n = (wanted - done).min(available);
            buffer[done..done + n].copy_from_slice(&slice[position as usize..position as usize + n]);
            done += n;
            position = 0;

            if done < wanted {
                match self.next_cluster(cluster)? {
                    Some(next) => cluster = next,
                    None => break,
                }
            }
        }
        Ok(done)
    }

    /// Read a whole file into a caller supplied buffer.
    ///
    /// Returns the number of bytes read, which is the file size when the buffer
    /// was large enough.
    pub fn read_whole_file(
        &mut self,
        entry: &DirEntry,
        buffer: &mut [u8],
    ) -> Result<usize, FatError> {
        if buffer.len() < entry.size as usize {
            return Err(FatError::BufferTooSmall);
        }
        self.read_file(entry, 0, &mut buffer[..entry.size as usize])
    }
}

/// Read one long name entry into the accumulator.
fn collect_lfn(entry: &[u8], name: &mut [u8; MAX_NAME], len: &mut usize) {
    let order = (entry[0] & 0x1F) as usize;
    if order == 0 {
        return;
    }
    // Characters are spread over three runs inside the 32 byte entry.
    let parts: [(usize, usize); 3] = [(1, 5), (14, 12), (28, 2)];
    let mut buffer = [0u8; 13];
    let mut count = 0usize;
    for (start, length) in parts {
        for i in 0..length {
            let low = entry[start + i * 2];
            let high = entry[start + i * 2 + 1];
            let ch = u16::from_le_bytes([low, high]);
            if ch == 0 || ch == 0xFFFF {
                continue;
            }
            // Keep the low byte for ASCII, and '?' for anything else: the
            // console cannot show more, and file names we care about are ASCII.
            buffer[count] = if ch < 0x80 { ch as u8 } else { b'?' };
            count += 1;
        }
    }
    // `order` is 1-based and entries arrive from the end of the name towards
    // the start, so entry N covers characters (N-1)*13 .. N*13.
    let base = (order - 1) * 13;
    for i in 0..count {
        let index = base + i;
        if index < MAX_NAME - 1 {
            name[index] = buffer[i];
        }
    }
    *len = (*len).max(base + count);
}

/// Checksum of a short name, used to bind long name entries to it.
fn checksum(entry: &[u8]) -> u8 {
    let mut sum = 0u8;
    for &byte in &entry[..11] {
        sum = sum.rotate_right(1).wrapping_add(byte);
    }
    sum
}

/// Build the 8.3 name stored in a directory entry.
///
/// Returns the name as a string slice into `buffer`, upper case and without the
/// space padding, e.g. `CMD.EXE`.
fn short_name<'a>(entry: &[u8], buffer: &'a mut [u8; 13]) -> Option<&'a str> {
    let mut len = 0usize;
    for &byte in &entry[0..8] {
        if byte != b' ' && len < buffer.len() {
            buffer[len] = byte;
            len += 1;
        }
    }
    if entry[8] != b' ' && len + 1 < buffer.len() {
        buffer[len] = b'.';
        len += 1;
        for &byte in &entry[8..11] {
            if byte != b' ' && len < buffer.len() {
                buffer[len] = byte;
                len += 1;
            }
        }
    }
    core::str::from_utf8(&buffer[..len]).ok()
}

/// Does this short entry match `name`?
///
/// FAT stores names upper case, so the comparison is case insensitive: that is
/// also what Windows does when opening a file.
fn short_name_matches(entry: &[u8], name: &str) -> Option<bool> {
    let mut buffer = [0u8; 13];
    let candidate = short_name(entry, &mut buffer)?;
    Some(candidate.eq_ignore_ascii_case(name))
}

/// Decode the fields of a 32 byte directory entry.
fn parse_entry(entry: &[u8]) -> DirEntry {
    let attributes = entry[11];
    let high = u16::from_le_bytes([entry[20], entry[21]]) as u32;
    let low = u16::from_le_bytes([entry[26], entry[27]]) as u32;
    let cluster = (high << 16) | low;
    let size = u32::from_le_bytes([entry[28], entry[29], entry[30], entry[31]]);

    let mut name = [0u8; MAX_NAME];
    let mut len = 0usize;
    let mut scratch = [0u8; 13];
    if let Some(short) = short_name(entry, &mut scratch) {
        // The NT case flags in the reserved byte say whether the name should be
        // shown in lower case.
        let lower_base = entry[12] & 0x08 != 0;
        let lower_ext = entry[12] & 0x10 != 0;
        let mut seen_dot = false;
        for &byte in short.as_bytes() {
            if byte == b'.' {
                seen_dot = true;
            }
            let lower = if seen_dot { lower_ext } else { lower_base };
            name[len] = if lower { byte.to_ascii_lowercase() } else { byte };
            len += 1;
        }
    }
    name[len] = 0;

    DirEntry { cluster, size, attributes, name, name_len: len }
}
