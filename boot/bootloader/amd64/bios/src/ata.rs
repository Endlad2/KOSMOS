//! Minimal ATA PIO driver.
//!
//! The BIOS `INT 13h` disk interface cannot write above the first megabyte of
//! memory, but the kernel is linked at 2 MiB.  Rather than bouncing the image
//! through low memory, the Rust stage 2 talks to the IDE controller directly:
//! we are already in long mode with 4 GiB identity mapped, so a plain `rep
//! insw` into the final destination works.

use kosmos_port_io::{inb, insw, outb};

const PRIMARY_IO: u16 = 0x1F0;
const PRIMARY_CTRL: u16 = 0x3F6;
const SECONDARY_IO: u16 = 0x170;
const SECONDARY_CTRL: u16 = 0x376;

const ATA_SR_BSY: u8 = 0x80;
const ATA_SR_DF: u8 = 0x20;
const ATA_SR_DRQ: u8 = 0x08;
const ATA_SR_ERR: u8 = 0x01;

const CMD_READ_PIO: u8 = 0x20;
const CMD_READ_PIO_EXT: u8 = 0x24;
const CMD_IDENTIFY: u8 = 0xEC;

/// Errors the ATA layer can report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtaError {
    NoDevice,
    Timeout,
    DeviceFault,
    IoError,
    OutOfRange,
}

/// One ATA device driven in programmed I/O mode.
pub struct AtaDrive {
    io: u16,
    ctrl: u16,
    slave: bool,
    lba48: bool,
    /// Number of addressable 512 byte sectors.
    pub sectors: u64,
    /// Whether the drive advertises the LBA48 feature set.
    pub supports_lba48: bool,
}

impl AtaDrive {
    fn status(&self) -> u8 {
        // SAFETY: port belongs to the ATA controller.
        unsafe { inb(self.io + 7) }
    }

    fn wait_not_busy(&self) -> Result<(), AtaError> {
        for _ in 0..1_000_000 {
            let status = self.status();
            if status == 0 {
                return Err(AtaError::NoDevice);
            }
            if status & ATA_SR_BSY == 0 {
                return Ok(());
            }
        }
        Err(AtaError::Timeout)
    }

    fn wait_drq(&self) -> Result<(), AtaError> {
        for _ in 0..1_000_000 {
            let status = self.status();
            if status & ATA_SR_BSY != 0 {
                continue;
            }
            if status & ATA_SR_DF != 0 {
                return Err(AtaError::DeviceFault);
            }
            if status & ATA_SR_ERR != 0 {
                return Err(AtaError::IoError);
            }
            if status & ATA_SR_DRQ != 0 {
                return Ok(());
            }
        }
        Err(AtaError::Timeout)
    }

    fn select(&self, lba: u64) {
        // 0xE0 = bit 7/6 set (LBA mode), bit 5 clear, bit 4 selects the slave.
        // Getting bit 6 wrong silently addresses the disk in CHS mode, where
        // the sector number is 1-based, so every read comes back one sector
        // early.
        let head = 0xE0 | ((self.slave as u8) << 4) | (((lba >> 24) & 0x0F) as u8);
        // SAFETY: ATA register block.
        unsafe {
            outb(self.io + 6, head);
            // 400 ns delay: four reads of the alternate status register.
            for _ in 0..4 {
                let _ = inb(self.ctrl);
            }
        }
    }

    /// Probe one device and identify it.
    fn probe(io: u16, ctrl: u16, slave: bool) -> Option<AtaDrive> {
        // SAFETY: standard ATA register block.
        unsafe {
            outb(ctrl, 0x02); // nIEN, disable interrupts
            outb(io + 6, 0xE0 | ((slave as u8) << 4));
            for _ in 0..4 {
                let _ = inb(ctrl);
            }
            outb(io + 2, 0);
            outb(io + 3, 0);
            outb(io + 4, 0);
            outb(io + 5, 0);
            outb(io + 7, CMD_IDENTIFY);
        }

        let mut status = 0u8;
        // SAFETY: see above.
        for _ in 0..100_000 {
            status = unsafe { inb(io + 7) };
            if status == 0 {
                kosmos_log::kdebug!("ata {:x}: no device (status 0)", io);
                return None; // no device on this channel
            }
            if status & ATA_SR_BSY == 0 {
                break;
            }
        }
        if status & ATA_SR_BSY != 0 {
            return None;
        }
        // LBA mid/high non zero after identify means ATAPI, not ATA.
        // SAFETY: see above.
        let (mid, high) = unsafe { (inb(io + 4), inb(io + 5)) };
        if mid != 0 || high != 0 {
            kosmos_log::kdebug!("ata {:x}: not an ATA device (mid={:x} high={:x})", io, mid, high);
            return None;
        }

        let mut drive =
            AtaDrive { io, ctrl, slave, lba48: false, sectors: 0, supports_lba48: false };
        if let Err(err) = drive.wait_drq() {
            kosmos_log::kdebug!("ata {:x}: identify failed: {:?} (status {:x})", io, err, drive.status());
            return None;
        }

        let mut identify = [0u16; 256];
        // SAFETY: `identify` is 512 bytes, exactly one sector.
        unsafe { insw(io, identify.as_mut_ptr(), 256) };

        let lba48 = (identify[83] & (1 << 10)) != 0;
        let sectors28 = u64::from(identify[60]) | (u64::from(identify[61]) << 16);
        let sectors48 = u64::from(identify[100])
            | (u64::from(identify[101]) << 16)
            | (u64::from(identify[102]) << 32)
            | (u64::from(identify[103]) << 48);

        drive.lba48 = lba48;
        drive.supports_lba48 = lba48;
        drive.sectors = if lba48 && sectors48 != 0 { sectors48 } else { sectors28 };
        if drive.sectors == 0 {
            kosmos_log::kdebug!(
                "ata {:x}: zero capacity, sectors28={} sectors48={} lba48={} id[83]={:04x} id[100]={:04x} id[101]={:04x}",
                io,
                sectors28,
                sectors48,
                lba48,
                identify[83],
                identify[100],
                identify[101]
            );
            return None;
        }
        Some(drive)
    }

    /// Find the first usable ATA disk: primary master, primary slave, then the
    /// secondary channel.
    pub fn first_disk() -> Option<AtaDrive> {
        for (io, ctrl) in [(PRIMARY_IO, PRIMARY_CTRL), (SECONDARY_IO, SECONDARY_CTRL)] {
            for slave in [false, true] {
                if let Some(drive) = AtaDrive::probe(io, ctrl, slave) {
                    return Some(drive);
                }
            }
        }
        None
    }

    /// Read `count` sectors starting at `lba` into `dst`.
    ///
    /// # Safety
    /// `dst` must be valid for `count * 512` bytes of writes.
    pub unsafe fn read_sectors(
        &mut self,
        lba: u64,
        count: usize,
        dst: *mut u8,
    ) -> Result<(), AtaError> {
        if count == 0 {
            return Ok(());
        }
        if lba + count as u64 > self.sectors {
            return Err(AtaError::OutOfRange);
        }
        let mut remaining = count;
        let mut current_lba = lba;
        let mut out = dst;

        while remaining > 0 {
            // One PIO command moves at most 256 sectors (128 KiB).
            let chunk = remaining.min(256);
            let extended = self.lba48 && (current_lba + chunk as u64) >= (1 << 28);

            self.select(current_lba);
            self.wait_not_busy()?;

            if extended {
                outb(self.io + 2, 0); // high byte of the count
                outb(self.io + 3, ((current_lba >> 24) & 0xFF) as u8);
                outb(self.io + 4, ((current_lba >> 32) & 0xFF) as u8);
                outb(self.io + 5, ((current_lba >> 40) & 0xFF) as u8);
            }
            outb(self.io + 2, chunk as u8);
            outb(self.io + 3, (current_lba & 0xFF) as u8);
            outb(self.io + 4, ((current_lba >> 8) & 0xFF) as u8);
            outb(self.io + 5, ((current_lba >> 16) & 0xFF) as u8);
            outb(self.io + 7, if extended { CMD_READ_PIO_EXT } else { CMD_READ_PIO });

            for _ in 0..chunk {
                self.wait_drq()?;
                insw(self.io, out as *mut u16, 256);
                out = out.add(512);
            }

            current_lba += chunk as u64;
            remaining -= chunk;
        }
        Ok(())
    }

    /// Read `count` bytes starting at byte offset `offset` of the disk.
    ///
    /// # Safety
    /// `dst` must be valid for `count` bytes of writes.
    pub unsafe fn read_bytes(
        &mut self,
        offset: u64,
        count: usize,
        dst: *mut u8,
    ) -> Result<(), AtaError> {
        let first = offset / 512;
        let skip = (offset % 512) as usize;
        let total = (skip + count + 511) / 512;
        if skip == 0 {
            return self.read_sectors(first, total, dst);
        }
        // Unaligned: read into a scratch buffer one sector at a time.
        let mut scratch = [0u8; 512];
        let mut done = 0usize;
        let mut sector = first;
        while done < count {
            self.read_sectors(sector, 1, scratch.as_mut_ptr())?;
            let available = 512 - skip;
            let n = (count - done).min(available);
            core::ptr::copy_nonoverlapping(scratch.as_ptr().add(skip), dst.add(done), n);
            done += n;
            sector += 1;
        }
        Ok(())
    }
}
