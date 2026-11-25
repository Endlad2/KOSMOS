//! Block device abstraction.
//!
//! Disk drivers implement [`BlockDevice`]; file systems consume it.  Keeping the
//! trait in its own crate means a file system can be tested against a memory
//! backed device without pulling in any hardware code, and a driver can be
//! reused by any file system.

#![no_std]

/// Size of a disk sector in bytes.
pub const SECTOR_SIZE: usize = 512;

/// Errors a block device can report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockError {
    /// The requested range is outside the device.
    OutOfRange,
    /// The device did not respond in time.
    Timeout,
    /// The device reported an error.
    Io,
    /// The buffer is the wrong size for the request.
    BadBuffer,
}

/// A device that can read (and optionally write) fixed size sectors.
pub trait BlockDevice {
    /// Size of one sector in bytes.
    fn sector_size(&self) -> usize {
        SECTOR_SIZE
    }

    /// Number of addressable sectors.
    fn sector_count(&self) -> u64;

    /// Read `count` sectors starting at `lba` into `buffer`.
    ///
    /// `buffer` must be exactly `count * sector_size()` bytes long.
    fn read_sectors(&mut self, lba: u64, count: usize, buffer: &mut [u8]) -> Result<(), BlockError>;

    /// Write `count` sectors starting at `lba` from `buffer`.
    ///
    /// Devices that cannot write return [`BlockError::Io`].
    fn write_sectors(&mut self, _lba: u64, _count: usize, _buffer: &[u8]) -> Result<(), BlockError> {
        Err(BlockError::Io)
    }

    /// Flush any write cache to the medium.
    ///
    /// A device that has no cache, or that cannot be told to flush, returns
    /// `Ok`: the contract is "make the data durable if you can", and a device
    /// that writes through satisfies it already.
    fn flush(&mut self) -> Result<(), BlockError> {
        Ok(())
    }

    /// Total capacity in bytes.
    fn capacity(&self) -> u64 {
        self.sector_count() * self.sector_size() as u64
    }

    /// Read `count` bytes starting at byte `offset`.
    ///
    /// The default implementation reads whole sectors into a bounce buffer, so
    /// a device only has to implement [`read_sectors`](Self::read_sectors).
    fn read_bytes(&mut self, offset: u64, count: usize, buffer: &mut [u8]) -> Result<(), BlockError> {
        let sector_size = self.sector_size() as u64;
        let first = offset / sector_size;
        let skip = (offset % sector_size) as usize;
        if buffer.len() < count {
            return Err(BlockError::BadBuffer);
        }

        let mut scratch = [0u8; SECTOR_SIZE];
        let mut done = 0usize;
        let mut sector = first;
        while done < count {
            let slice = &mut scratch[..sector_size as usize];
            self.read_sectors(sector, 1, slice)?;
            let available = sector_size as usize - skip;
            let n = (count - done).min(available);
            buffer[done..done + n].copy_from_slice(&slice[skip..skip + n]);
            done += n;
            sector += 1;
        }
        Ok(())
    }
}
