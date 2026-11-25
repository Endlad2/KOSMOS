//! The real time clock.
//!
//! Every PC has one: a battery backed chip that keeps the date across power
//! cycles.  It is reached through two I/O ports and speaks BCD, which makes it
//! look older than it is - but it is the only thing on the machine that knows
//! what year it is, and a file system without timestamps is a file system that
//! cannot tell a stale object file from a fresh one.
//!
//! # Why a crate of its own
//!
//! The clock is portable in a way the rest of the x86 code is not: the CMOS
//! interface is the same on every PC from 1984 to today, and it is the same on
//! the emulators.  Keeping it separate means the kernel does not grow a second
//! reason to touch port I/O.
//!
//! # Reading it correctly
//!
//! The clock updates once a second and can be caught mid-update, which produces
//! a reading that is off by a whole second - or, worse, a mixture of the old and
//! new time.  The documented fix is to read it twice and keep the second reading
//! when both agree.  That is what [`Rtc::now`] does.

#![no_std]

use kosmos_port_io::{inb, outb};

/// CMOS index register.
const CMOS_INDEX: u16 = 0x70;
/// CMOS data register.
const CMOS_DATA: u16 = 0x71;

/// Seconds.
const REGISTER_SECOND: u8 = 0x00;
/// Minutes.
const REGISTER_MINUTE: u8 = 0x02;
/// Hours.
const REGISTER_HOUR: u8 = 0x04;
/// Day of the month.
const REGISTER_DAY: u8 = 0x07;
/// Month.
const REGISTER_MONTH: u8 = 0x08;
/// Year, two digits.
const REGISTER_YEAR: u8 = 0x09;
/// Status register A.
const REGISTER_STATUS_A: u8 = 0x0A;
/// Status register B.
const REGISTER_STATUS_B: u8 = 0x0B;

/// Status A bit: the clock is in the middle of an update.
const STATUS_A_UPDATING: u8 = 0x80;
/// Status B bit: the values are binary rather than BCD.
const STATUS_B_BINARY: u8 = 0x04;
/// Status B bit: the hours are in 24 hour form.
const STATUS_B_24_HOUR: u8 = 0x02;

/// A wall clock reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DateTime {
    /// Full year, e.g. 2026.
    pub year: u16,
    /// Month, 1 to 12.
    pub month: u8,
    /// Day of the month, 1 to 31.
    pub day: u8,
    /// Hour, 0 to 23.
    pub hour: u8,
    /// Minute, 0 to 59.
    pub minute: u8,
    /// Second, 0 to 59.
    pub second: u8,
}

impl DateTime {
    /// Day of the week, 0 for Sunday.
    ///
    /// Computed from the date rather than read from the clock, because the
    /// clock's own weekday field is not reliable and the arithmetic is exact.
    pub fn weekday(&self) -> u8 {
        // Sakamoto's method: valid for every Gregorian date.
        const OFFSETS: [i32; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
        let mut year = i32::from(self.year);
        if self.month < 3 {
            year -= 1;
        }
        let month = i32::from(self.month.max(1));
        let day = i32::from(self.day.max(1));
        let index = ((year + year / 4 - year / 100 + year / 400 + OFFSETS[(month - 1) as usize]
            + day)
            % 7) as u8;
        index
    }

    /// The date packed the way a FAT directory entry stores it.
    ///
    /// The year is counted from 1980 and gets seven bits, which is why a FAT
    /// volume cannot express a date after 2107.
    pub fn fat_date(&self) -> u16 {
        let year = self.year.clamp(1980, 2107) - 1980;
        (year << 9) | (u16::from(self.month & 0x0F) << 5) | u16::from(self.day & 0x1F)
    }

    /// The time packed the way a FAT directory entry stores it.
    ///
    /// Seconds are stored in units of two, so the last bit is always zero.
    pub fn fat_time(&self) -> u16 {
        (u16::from(self.hour & 0x1F) << 11)
            | (u16::from(self.minute & 0x3F) << 5)
            | u16::from((self.second / 2) & 0x1F)
    }

    /// Unpack a FAT date into a year, month and day.
    pub fn from_fat_date(date: u16) -> (u16, u8, u8) {
        let year = 1980 + (date >> 9);
        let month = ((date >> 5) & 0x0F) as u8;
        let day = (date & 0x1F) as u8;
        (year, month, day)
    }

    /// Unpack a FAT time into an hour, minute and second.
    pub fn from_fat_time(time: u16) -> (u8, u8, u8) {
        let hour = (time >> 11) as u8;
        let minute = ((time >> 5) & 0x3F) as u8;
        let second = ((time & 0x1F) * 2) as u8;
        (hour, minute, second)
    }

    /// Three letter day name, as `DIR` prints it.
    pub fn weekday_name(&self) -> &'static str {
        const NAMES: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        NAMES[self.weekday() as usize % 7]
    }
}

/// The real time clock.
pub struct Rtc;

impl Rtc {
    /// Read the clock.
    ///
    /// Returns `None` when the clock reports a date that cannot exist, which is
    /// what a machine with a dead battery reports.  A caller that gets `None`
    /// should fall back to something - the kernel stamps files with a fixed date
    /// rather than a wrong one.
    pub fn now() -> Option<DateTime> {
        // Read twice: the first reading may have been taken while the clock was
        // updating, and the second confirms it.
        let first = Self::read_raw()?;
        let second = Self::read_raw()?;
        if first != second {
            return Self::read_raw();
        }
        Some(first)
    }

    /// One reading, waiting for the update to finish first.
    fn read_raw() -> Option<DateTime> {
        // The update takes about two milliseconds; a bounded wait keeps a
        // broken clock from hanging the boot.
        let mut guard = 0u32;
        while Self::register(REGISTER_STATUS_A) & STATUS_A_UPDATING != 0 {
            guard += 1;
            if guard > 1_000_000 {
                return None;
            }
        }

        let status_b = Self::register(REGISTER_STATUS_B);
        let binary = status_b & STATUS_B_BINARY != 0;
        let hour24 = status_b & STATUS_B_24_HOUR != 0;

        let second = Self::decode(Self::register(REGISTER_SECOND), binary);
        let minute = Self::decode(Self::register(REGISTER_MINUTE), binary);
        let hour = Self::register(REGISTER_HOUR);
        let day = Self::decode(Self::register(REGISTER_DAY), binary);
        let month = Self::decode(Self::register(REGISTER_MONTH), binary);
        let year = Self::decode(Self::register(REGISTER_YEAR), binary);

        // The hour needs the 12/24 hour flag and the PM bit handled before any
        // decoding, because bit 7 means PM in 12 hour mode and is not part of
        // the number.
        let hour = if hour24 {
            Self::decode(hour & 0x7F, binary)
        } else {
            let pm = hour & 0x80 != 0;
            let value = Self::decode(hour & 0x7F, binary);
            let value = if value == 12 { 0 } else { value };
            if pm {
                value + 12
            } else {
                value
            }
        };

        // Sanity: a dead battery reports nonsense.
        if !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return None;
        }

        // The year register holds two digits; the century is not stored, so the
        // documented pivot is used: 00-69 is the 2000s, 70-99 the 1900s.
        let year = if year < 70 { 2000 + u16::from(year) } else { 1900 + u16::from(year) };

        Some(DateTime { year, month, day, hour, minute, second })
    }

    /// Read one CMOS register.
    fn register(index: u8) -> u8 {
        // SAFETY: the CMOS index and data ports are fixed and this is the only
        // code that writes them.  Interrupts are disabled around the pair so a
        // handler cannot change the selected register between the two accesses.
        unsafe {
            let was_enabled = kosmos_port_io::interrupts_disable();
            outb(CMOS_INDEX, index);
            let value = inb(CMOS_DATA);
            kosmos_port_io::interrupts_restore(was_enabled);
            value
        }
    }

    /// Convert a BCD byte to binary, or pass it through when the clock is
    /// already in binary mode.
    fn decode(value: u8, binary: bool) -> u8 {
        if binary {
            value
        } else {
            (value & 0x0F) + ((value >> 4) * 10)
        }
    }
}
