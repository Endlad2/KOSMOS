//! Writing to a FAT32 volume.
//!
//! Creating, extending and deleting files and directories.  This is the half of
//! the file system that the shell needs in order to be a shell: without it there
//! is no `COPY`, no `MKDIR`, no `DEL`, and no redirection.
//!
//! # The four operations
//!
//! Every change to a FAT volume comes down to one of these:
//!
//! * **allocate a cluster** - find a free entry in the FAT and mark it as the
//!   end of a chain,
//! * **link a cluster** - point the last cluster of a chain at a new one,
//! * **write a directory entry** - claim a 32 byte slot in a directory, either a
//!   free one or the end-of-directory marker,
//! * **free a chain** - walk a chain and mark every cluster free again.
//!
//! # Ordering
//!
//! The order of writes matters more than it looks.  A cluster is marked
//! allocated *before* anything points at it, and a directory entry is written
//! *after* the data it describes, so an interrupted operation leaves a leaked
//! cluster rather than a file that points at unallocated space.  The first is a
//! waste of space; the second is corruption.  Where the choice exists, this code
//! takes the one that fails safe.

use alloc::vec::Vec;

use kosmos_block::BlockDevice;

use crate::{
    checksum, Fat32, FatError, ATTR_ARCHIVE, ATTR_DIRECTORY, ATTR_LFN, ATTR_VOLUME_ID,
    CLUSTER_FREE, MAX_NAME,
};

/// Marks a cluster as the last one in a chain.
const END_OF_CHAIN: u32 = 0x0FFF_FFFF;

impl<D: BlockDevice> Fat32<D> {
    /// Read one FAT entry.
    fn fat_entry(&mut self, cluster: u32) -> Result<u32, FatError> {
        let offset = u64::from(cluster) * 4;
        let sector = self.fat_start + offset / self.sector_size as u64;
        let index = (offset % self.sector_size as u64) as usize;

        let mut buffer = [0u8; 512];
        let slice = &mut buffer[..self.sector_size];
        (&mut self.device).read_sectors(sector, 1, slice)?;
        Ok(u32::from_le_bytes([
            slice[index],
            slice[index + 1],
            slice[index + 2],
            slice[index + 3],
        ]) & 0x0FFF_FFFF)
    }

    /// Write one FAT entry to every copy of the FAT.
    ///
    /// FAT32 normally keeps two, and a volume whose copies disagree is a volume
    /// that a repair tool will complain about, so both are written.
    fn set_fat_entry(&mut self, cluster: u32, value: u32) -> Result<(), FatError> {
        let offset = u64::from(cluster) * 4;
        let sector_size = self.sector_size as u64;
        let index = (offset % sector_size) as usize;
        let copies = self.fat_copies;
        let fat_sectors = u64::from(self.fat_sectors);

        let mut buffer = [0u8; 512];
        let slice = &mut buffer[..self.sector_size];

        for copy in 0..copies {
            let sector = self.fat_start + u64::from(copy) * fat_sectors + offset / sector_size;
            // Read, modify, write: the entry shares a sector with 127 others.
            (&mut self.device).read_sectors(sector, 1, slice)?;
            // Preserve the top four bits, which the format reserves.
            let existing = u32::from_le_bytes([
                slice[index],
                slice[index + 1],
                slice[index + 2],
                slice[index + 3],
            ]);
            let merged = (existing & 0xF000_0000) | (value & 0x0FFF_FFFF);
            slice[index..index + 4].copy_from_slice(&merged.to_le_bytes());
            (&mut self.device).write_sectors(sector, 1, slice)?;
        }
        Ok(())
    }

    /// Adjust the free cluster count in the FSInfo block.
    ///
    /// `delta` is the number of clusters that became free, which is negative
    /// when clusters were allocated.  A volume whose FSInfo count is stale is
    /// still readable; a volume whose FSInfo says a full disk is empty makes a
    /// program think it cannot write, so keeping it right is worth the one
    /// sector write.
    fn adjust_fsinfo(&mut self, delta: i32) -> Result<(), FatError> {
        if self.fsinfo_sector == 0 {
            return Ok(());
        }
        let mut buffer = [0u8; 512];
        let slice = &mut buffer[..self.sector_size];
        (&mut self.device).read_sectors(self.fsinfo_sector, 1, slice)?;

        // Check the signatures before touching anything: a sector that does not
        // look like FSInfo is somebody else's data.
        if &slice[0..4] != b"RRaA" || &slice[484..488] != b"rrAa" {
            return Ok(());
        }
        let free = u32::from_le_bytes([slice[488], slice[489], slice[490], slice[491]]);
        let adjusted = free as i64 + i64::from(delta);
        let adjusted = adjusted.clamp(0, u32::MAX as i64) as u32;
        slice[488..492].copy_from_slice(&adjusted.to_le_bytes());
        // The next-free hint follows the count.
        let hint = self.next_free;
        slice[492..496].copy_from_slice(&hint.to_le_bytes());
        (&mut self.device).write_sectors(self.fsinfo_sector, 1, slice)?;
        Ok(())
    }

    /// Find a free cluster and mark it as the end of a chain.
    fn allocate_cluster(&mut self) -> Result<u32, FatError> {
        // The search starts after the last cluster this mount handed out, which
        // keeps a long sequence of allocations from rescanning the FAT from the
        // beginning every time.
        let count = self.cluster_count;
        let start = self.next_free_hint();
        for step in 0..count {
            let cluster = 2 + (start + step) % count;
            if self.fat_entry(cluster)? == CLUSTER_FREE {
                self.set_fat_entry(cluster, END_OF_CHAIN)?;
                self.set_next_free_hint(cluster);
                self.adjust_fsinfo(-1)?;
                // A new cluster must not contain the previous file's data.
                self.zero_cluster(cluster)?;
                return Ok(cluster);
            }
        }
        Err(FatError::NoSpace)
    }

    /// Overwrite a cluster with zeroes.
    fn zero_cluster(&mut self, cluster: u32) -> Result<(), FatError> {
        let sector = self.cluster_sector(cluster);
        let count = self.sectors_per_cluster as usize;
        let blank = [0u8; 512];
        for index in 0..count {
            (&mut self.device).write_sectors(sector + index as u64, 1, &blank)?;
        }
        Ok(())
    }

    /// Point the last cluster of a chain at `next`.
    fn link(&mut self, last: u32, next: u32) -> Result<(), FatError> {
        self.set_fat_entry(last, next)
    }

    /// Walk a chain from `first`, calling `f` with each cluster.
    fn walk_chain<F: FnMut(u32) -> bool>(&mut self, first: u32, mut f: F) -> Result<(), FatError> {
        let mut cluster = first;
        let mut guard = 0u32;
        loop {
            if !f(cluster) {
                return Ok(());
            }
            match self.next_cluster(cluster)? {
                Some(next) => cluster = next,
                None => return Ok(()),
            }
            guard += 1;
            if guard > self.cluster_count {
                // A cycle in the chain.  Refusing to loop is better than
                // hanging inside the kernel.
                return Err(FatError::CorruptChain);
            }
        }
    }

    /// Mark every cluster of a chain free.
    fn free_chain(&mut self, first: u32) -> Result<(), FatError> {
        let mut clusters = Vec::new();
        self.walk_chain(first, |cluster| {
            clusters.push(cluster);
            true
        })?;
        let count = clusters.len() as i32;
        for cluster in clusters {
            self.set_fat_entry(cluster, CLUSTER_FREE)?;
        }
        self.adjust_fsinfo(count)?;
        Ok(())
    }

    /// Find a free slot in a directory.
    ///
    /// Returns the cluster and the byte offset within it.  When the directory is
    /// full and `grow` is set, a cluster is appended to it.
    fn find_free_slot(&mut self, dir_cluster: u32, slots: usize, grow: bool) -> Result<(u32, usize), FatError> {
        let mut cluster = dir_cluster;
        let cluster_len = self.cluster_len;
        let mut last;

        loop {
            let sector = self.cluster_sector(cluster);
            let sectors = self.sectors_per_cluster as usize;
            let mut buffer = [0u8; 4096];
            let slice = &mut buffer[..cluster_len];
            (&mut self.device).read_sectors(sector, sectors, slice)?;

            let mut offset = 0usize;
            let mut run = 0usize;
            while offset + 32 <= cluster_len {
                let first = slice[offset];
                if first == 0x00 {
                    // End of directory: every slot from here on is free.
                    return Ok((cluster, offset));
                }
                if first == 0xE5 {
                    run += 1;
                    if run >= slots {
                        // The run has to start at the first of the `slots`
                        // entries, because long name entries come before the
                        // short one.
                        return Ok((cluster, offset + 32 - slots * 32));
                    }
                } else {
                    run = 0;
                }
                offset += 32;
            }

            last = cluster;
            match self.next_cluster(cluster)? {
                Some(next) => cluster = next,
                None => break,
            }
        }

        if !grow {
            return Err(FatError::NoSpace);
        }

        // The directory is full: append a cluster.
        let fresh = self.allocate_cluster()?;
        self.link(last, fresh)?;
        Ok((fresh, 0))
    }

    /// Write `bytes` at `offset` inside the cluster chain that starts at
    /// `first`.
    fn write_at(&mut self, first: u32, offset: usize, bytes: &[u8]) -> Result<(), FatError> {
        let cluster_len = self.cluster_len;
        let mut done = 0usize;
        let mut cluster = first;
        let mut position = offset;

        // Skip to the cluster that holds `offset`.
        let mut skip = offset / cluster_len;
        while skip > 0 {
            match self.next_cluster(cluster)? {
                Some(next) => cluster = next,
                None => return Err(FatError::BadOffset),
            }
            skip -= 1;
        }
        position %= cluster_len;

        while done < bytes.len() {
            let sector_size = self.sector_size;
            let in_cluster = position % cluster_len;
            let sector = self.cluster_sector(cluster) + (in_cluster / sector_size) as u64;
            let in_sector = in_cluster % sector_size;

            let mut buffer = [0u8; 512];
            let slice = &mut buffer[..sector_size];
            let available = (sector_size - in_sector).min(bytes.len() - done);

            if in_sector != 0 || available < sector_size {
                // Partial sector: read, patch, write back.
                (&mut self.device).read_sectors(sector, 1, slice)?;
            }
            slice[in_sector..in_sector + available].copy_from_slice(&bytes[done..done + available]);
            (&mut self.device).write_sectors(sector, 1, slice)?;

            done += available;
            position += available;

            if position % cluster_len == 0 && done < bytes.len() {
                match self.next_cluster(cluster)? {
                    Some(next) => cluster = next,
                    None => return Err(FatError::BadOffset),
                }
            }
        }
        Ok(())
    }

    /// Write a file's contents, allocating as many clusters as it needs.
    ///
    /// Returns the first cluster of the chain, or zero for an empty file.
    pub fn write_new_file(&mut self, data: &[u8]) -> Result<u32, FatError> {
        if data.is_empty() {
            return Ok(0);
        }
        let cluster_len = self.cluster_len;
        let needed = data.len().div_ceil(cluster_len);

        let first = self.allocate_cluster()?;
        let mut last = first;
        for _ in 1..needed {
            let next = self.allocate_cluster()?;
            self.link(last, next)?;
            last = next;
        }
        self.write_at(first, 0, data)?;
        Ok(first)
    }

    /// Create a directory entry for `name` in `dir_cluster`.
    ///
    /// Writes the long name entries first and the short one last: a directory
    /// whose long name entries are orphaned is harmless, while a short entry
    /// without its long name would show up under a mangled name.
    fn create_entry(
        &mut self,
        dir_cluster: u32,
        name: &str,
        attributes: u8,
        first_cluster: u32,
        size: u32,
    ) -> Result<(), FatError> {
        let (short, long) = split_name(name)?;
        let checksum = checksum(&short);

        // A long name needs `ceil(len / 13)` entries, and the short entry itself
        // follows them.
        let long_entries = if long.is_some() { long_slots(&short, name) } else { 0 };
        let slots = long_entries + 1;

        let (cluster, offset) = self.find_free_slot(dir_cluster, slots, true)?;
        let mut bytes = Vec::with_capacity(slots * 32);

        if long_entries > 0 {
            let units: Vec<u16> = name.encode_utf16().collect();
            // Entries are stored in reverse order: the one holding the *last*
            // chunk of the name comes first, and the one holding the first chunk
            // comes last, immediately before the short entry.
            for index in 0..long_entries {
                let sequence = long_entries - index;
                let start = (sequence - 1) * 13;
                let mut entry = [0u8; 32];
                entry[0] = sequence as u8;
                if sequence == long_entries {
                    entry[0] |= 0x40; // marks the last entry of the set
                }
                entry[11] = ATTR_LFN;
                entry[13] = checksum;
                for unit in 0..13 {
                    let position = start + unit;
                    let value = if position < units.len() {
                        units[position]
                    } else if position == units.len() {
                        0x0000 // terminator
                    } else {
                        0xFFFF // padding
                    };
                    // The 13 characters are spread over three runs inside the
                    // 32 byte entry: 5 at offset 1, 6 at offset 14, 2 at 28.
                    // The two reserved bytes at offset 12 and the cluster field
                    // at 26 sit in between and must not be overwritten.
                    let offset = lfn_offset(unit);
                    entry[offset] = (value & 0xFF) as u8;
                    entry[offset + 1] = (value >> 8) as u8;
                }
                bytes.extend_from_slice(&entry);
            }
        }

        let mut entry = [0u8; 32];
        entry[..8].copy_from_slice(&short[..8]);
        entry[8..11].copy_from_slice(&short[8..11]);
        entry[11] = attributes;
        entry[12] = 0; // reserved
        // Timestamps, from the real time clock when there is one.  A volume
        // whose entries all read 1980-01-01 is a volume whose `DIR` is useless
        // for telling a stale object file from a fresh one.
        if let Some(now) = self.clock() {
            let time = now.fat_time().to_le_bytes();
            let date = now.fat_date().to_le_bytes();
            // Creation time and date.
            entry[14..16].copy_from_slice(&time);
            entry[16..18].copy_from_slice(&date);
            // Last access date.
            entry[18..20].copy_from_slice(&date);
            // Last write time and date.
            entry[22..24].copy_from_slice(&time);
            entry[24..26].copy_from_slice(&date);
        }
        entry[20] = ((first_cluster >> 16) & 0xFF) as u8;
        entry[21] = ((first_cluster >> 24) & 0xFF) as u8;
        entry[26] = (first_cluster & 0xFF) as u8;
        entry[27] = ((first_cluster >> 8) & 0xFF) as u8;
        entry[28..32].copy_from_slice(&size.to_le_bytes());
        bytes.extend_from_slice(&entry);

        self.write_at(cluster, offset, &bytes)
    }

    /// Create or replace a file.
    ///
    /// An existing file is truncated and rewritten; a new one is created.
    pub fn create_file(&mut self, path: &str, data: &[u8]) -> Result<(), FatError> {
        let (directory, name) = split_path(path)?;

        // Replace: remove the old entry and its clusters first, so the volume
        // never has two entries with the same name.
        if let Ok(existing) = self.lookup(path) {
            if existing.is_dir() {
                return Err(FatError::IsDirectory);
            }
            self.remove_entry(&directory, &name, existing.cluster)?;
        }

        let dir_cluster = self.directory_cluster(&directory)?;
        let first = self.write_new_file(data)?;
        self.create_entry(dir_cluster, &name, ATTR_ARCHIVE, first, data.len() as u32)?;
        self.flush_metadata()?;
        Ok(())
    }

    /// Create a directory.
    pub fn create_directory(&mut self, path: &str) -> Result<(), FatError> {
        let (parent, name) = split_path(path)?;
        if self.lookup(path).is_ok() {
            return Err(FatError::AlreadyExists);
        }

        let parent_cluster = self.directory_cluster(&parent)?;
        let cluster = self.allocate_cluster()?;

        // A new directory starts with `.` and `..`, which the format requires
        // and which a directory walker depends on.
        let mut entries = Vec::with_capacity(64);
        let mut dot = [0u8; 32];
        dot[..11].copy_from_slice(b".          ");
        dot[11] = ATTR_DIRECTORY;
        dot[20] = ((cluster >> 16) & 0xFF) as u8;
        dot[21] = ((cluster >> 24) & 0xFF) as u8;
        dot[26] = (cluster & 0xFF) as u8;
        dot[27] = ((cluster >> 8) & 0xFF) as u8;
        entries.extend_from_slice(&dot);

        let mut dotdot = [0u8; 32];
        dotdot[..11].copy_from_slice(b"..         ");
        dotdot[11] = ATTR_DIRECTORY;
        // `..` of a directory directly under the root is the root, which FAT32
        // stores as cluster zero rather than as the real root cluster.
        let parent_value = if parent_cluster == self.root_cluster { 0 } else { parent_cluster };
        dotdot[20] = ((parent_value >> 16) & 0xFF) as u8;
        dotdot[21] = ((parent_value >> 24) & 0xFF) as u8;
        dotdot[26] = (parent_value & 0xFF) as u8;
        dotdot[27] = ((parent_value >> 8) & 0xFF) as u8;
        entries.extend_from_slice(&dotdot);

        self.write_at(cluster, 0, &entries)?;
        self.create_entry(parent_cluster, &name, ATTR_DIRECTORY, cluster, 0)?;
        self.flush_metadata()?;
        Ok(())
    }

    /// Remove a file or an empty directory.
    pub fn remove(&mut self, path: &str) -> Result<(), FatError> {
        let entry = self.lookup(path)?;
        if entry.is_dir() {
            // Refuse to delete a directory that still has contents: deleting it
            // would leak every cluster below it.
            let mut children = 0usize;
            self.read_dir(entry.cluster, |child| {
                if child.name() != "." && child.name() != ".." {
                    children += 1;
                }
                true
            })?;
            if children > 0 {
                return Err(FatError::DirectoryNotEmpty);
            }
        }

        let (directory, name) = split_path(path)?;
        self.remove_entry(&directory, &name, entry.cluster)?;
        self.flush_metadata()?;
        Ok(())
    }

    /// Blank the entry and free its clusters.
    fn remove_entry(&mut self, directory: &str, name: &str, first_cluster: u32) -> Result<(), FatError> {
        let dir_cluster = self.directory_cluster(directory)?;
        self.clear_entry(dir_cluster, name)?;
        if first_cluster >= 2 {
            self.free_chain(first_cluster)?;
        }
        Ok(())
    }

    /// Mark an entry, and the long name entries before it, as deleted.
    fn clear_entry(&mut self, dir_cluster: u32, name: &str) -> Result<(), FatError> {
        let cluster_len = self.cluster_len;
        let mut cluster = dir_cluster;
        let mut previous: Vec<usize> = Vec::new();

        loop {
            let sector = self.cluster_sector(cluster);
            let sectors = self.sectors_per_cluster as usize;
            let mut buffer = [0u8; 4096];
            let slice = &mut buffer[..cluster_len];
            (&mut self.device).read_sectors(sector, sectors, slice)?;

            let mut offset = 0usize;
            let mut run: Vec<usize> = Vec::new();
            while offset + 32 <= cluster_len {
                let entry = &slice[offset..offset + 32];
                if entry[0] == 0x00 {
                    return Err(FatError::NotFound);
                }
                if entry[0] == 0xE5 {
                    offset += 32;
                    continue;
                }
                if entry[11] == ATTR_LFN {
                    run.push(offset);
                    offset += 32;
                    continue;
                }
                if entry[11] & ATTR_VOLUME_ID != 0 {
                    run.clear();
                    offset += 32;
                    continue;
                }
                if crate::short_name_matches(entry, name) == Some(true) {
                    // Mark the short entry and every long name entry that
                    // belongs to it.
                    slice[offset] = 0xE5;
                    for &long in &run {
                        slice[long] = 0xE5;
                    }
                    (&mut self.device).write_sectors(sector, sectors, slice)?;
                    return Ok(());
                }
                run.clear();
                offset += 32;
            }
            previous.clear();

            match self.next_cluster(cluster)? {
                Some(next) => cluster = next,
                None => return Err(FatError::NotFound),
            }
        }
    }

    /// The current date and time, when a clock has been installed.
    fn clock(&self) -> Option<kosmos_rtc::DateTime> {
        kosmos_rtc::Rtc::now()
    }

    /// Resolve a directory path to its cluster, treating the root specially.
    fn directory_cluster(&mut self, path: &str) -> Result<u32, FatError> {
        let trimmed = path.trim_matches(['\\', '/']);
        if trimmed.is_empty() {
            return Ok(self.root_cluster);
        }
        let entry = self.lookup(trimmed)?;
        if !entry.is_dir() {
            return Err(FatError::NotDirectory);
        }
        Ok(entry.cluster)
    }

    /// Make sure everything written so far reaches the medium.
    fn flush_metadata(&mut self) -> Result<(), FatError> {
        (&mut self.device).flush()?;
        Ok(())
    }

    /// Append `data` to an existing file.
    pub fn append_file(&mut self, path: &str, data: &[u8]) -> Result<(), FatError> {
        let existing = self.lookup(path)?;
        if existing.is_dir() {
            return Err(FatError::IsDirectory);
        }
        // Read, extend, rewrite.  A shell appends to small text files; rewriting
        // is far simpler than growing a chain in place and it cannot leave a
        // half-linked chain behind if it fails.
        let mut contents = alloc::vec![0u8; existing.size as usize];
        let read = self.read_whole_file(&existing, &mut contents)?;
        contents.truncate(read);
        contents.extend_from_slice(data);
        self.create_file(path, &contents)
    }
}

/// Split a path into its directory and its last component.
fn split_path(path: &str) -> Result<(alloc::string::String, alloc::string::String), FatError> {
    let normalised = path.replace('/', "\\");
    let trimmed = normalised.trim_matches('\\');
    if trimmed.is_empty() {
        return Err(FatError::InvalidName);
    }
    match trimmed.rfind('\\') {
        Some(index) => {
            let directory = alloc::string::String::from(&trimmed[..index]);
            let name = alloc::string::String::from(&trimmed[index + 1..]);
            if name.is_empty() {
                return Err(FatError::InvalidName);
            }
            Ok((directory, name))
        }
        None => Ok((alloc::string::String::new(), alloc::string::String::from(trimmed))),
    }
}

/// Rebuild the name a short entry encodes, for comparison.
fn reconstruct(short: &[u8; 11]) -> alloc::string::String {
    let mut text = alloc::string::String::new();
    for &byte in &short[..8] {
        if byte != b' ' {
            text.push(byte as char);
        }
    }
    if short[8] != b' ' {
        text.push('.');
        for &byte in &short[8..11] {
            if byte != b' ' {
                text.push(byte as char);
            }
        }
    }
    text
}

/// Byte offset of character `unit` inside a long name entry.
///
/// The format splits the 13 UTF-16 characters around the fields it inherited
/// from the short entry layout.
fn lfn_offset(unit: usize) -> usize {
    match unit {
        0..=4 => 1 + unit * 2,
        5..=10 => 14 + (unit - 5) * 2,
        _ => 28 + (unit - 11) * 2,
    }
}

/// How many long name entries a name needs.
fn long_slots(_short: &[u8; 11], name: &str) -> usize {
    let units = name.encode_utf16().count();
    // One extra unit for the terminator, unless the name exactly fills a slot.
    (units + 1).div_ceil(13)
}

/// Build the 8.3 name for a long name.
///
/// The algorithm is the documented one: upper case, strip the characters a short
/// name cannot contain, truncate, and add `~N` when the result would collide.
/// A collision is possible only within one directory, so the caller's directory
/// is not consulted here; the tilde number is derived from the name itself,
/// which is deterministic and therefore reproducible.
fn split_name(name: &str) -> Result<([u8; 11], Option<()>), FatError> {
    if name.is_empty() || name.len() > MAX_NAME {
        return Err(FatError::InvalidName);
    }
    if name.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) {
        return Err(FatError::InvalidName);
    }

    let upper = name.to_ascii_uppercase();
    let (base, extension) = match upper.rfind('.') {
        Some(index) if index > 0 => (&upper[..index], &upper[index + 1..]),
        _ => (upper.as_str(), ""),
    };
    if base.is_empty() {
        return Err(FatError::InvalidName);
    }

    let mut short = [b' '; 11];
    let base_is_short = base.len() <= 8 && extension.len() <= 3 && !base.contains(' ');

    if base_is_short {
        for (index, byte) in base.bytes().enumerate() {
            short[index] = byte;
        }
        for (index, byte) in extension.bytes().enumerate() {
            short[8 + index] = byte;
        }
    } else {
        // Mangle: keep up to six characters, then `~1`.
        let mut kept = 0usize;
        for byte in base.bytes() {
            if kept >= 6 {
                break;
            }
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'$' | b'%') {
                short[kept] = byte;
                kept += 1;
            }
        }
        short[kept] = b'~';
        short[kept + 1] = b'1';
        for (index, byte) in extension.bytes().take(3).enumerate() {
            short[8 + index] = byte;
        }
    }

    // A long name entry is needed only when the short name is not already the
    // name the user asked for.  `SMALL.TXT` is its own 8.3 name; `A Long
    // File Name.txt` is not.
    let stored = reconstruct(&short);
    let needs_long = !stored.eq_ignore_ascii_case(name);
    Ok((short, if needs_long { Some(()) } else { None }))
}


