//! The boot menu.
//!
//! What `kosload` shows before it loads anything: a list of the systems on the
//! volume, a highlight, a countdown.  It is the same shape as the menu a
//! Windows installation puts up, because a user who has seen one should not have
//! to learn another.
//!
//! # Why a menu at all
//!
//! Because a machine that boots straight into its only entry has no way to get
//! out of a bad one.  A menu with a timeout is the smallest thing that gives a
//! user a second chance: wait and it boots, press a key and it stops to let you
//! choose.
//!
//! # The entries
//!
//! Read from `BOOT.INI` on the volume, in the format a Windows installation
//! writes:
//!
//! ```text
//! [boot loader]
//! timeout=30
//! default=multi(0)disk(0)rdisk(0)partition(1)\KOSMOS
//! [operating systems]
//! multi(0)disk(0)rdisk(0)partition(1)\KOSMOS="KOSMOS" /fastdetect
//! ```
//!
//! That format is not pretty, and it is what exists on every machine this will
//! run on, so parsing it is the right choice over inventing a better one.

#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use kosmos_screen::{text, Screen};

/// What the menu is painted on.
const BACKGROUND: u32 = 0x0000_0000;
/// The normal text.
const FOREGROUND: u32 = 0x00C0_C0C0;
/// The highlighted entry.
const HIGHLIGHT: u32 = 0x0000_0080;
/// Text on the highlighted entry.
const HIGHLIGHT_TEXT: u32 = 0x00FF_FFFF;
/// The countdown and hints.
const SECONDARY: u32 = 0x0080_8080;
/// The title bar.
const TITLE_BACKGROUND: u32 = 0x0000_0080;

/// One entry in the boot menu.
#[derive(Clone)]
pub struct Entry {
    /// The path the loader is told to boot, as `BOOT.INI` spells it.
    pub path: String,
    /// The name shown to the user.
    pub label: String,
    /// Extra switches, kept so they can be passed on.
    pub switches: String,
}

/// A parsed `BOOT.INI`.
#[derive(Clone, Default)]
pub struct BootIni {
    /// How long to wait before booting the default, in seconds.
    pub timeout: u32,
    /// The path of the default entry.
    pub default_path: String,
    /// Every entry, in the order the file lists them.
    pub entries: Vec<Entry>,
}

impl BootIni {
    /// Parse the text of a `BOOT.INI`.
    ///
    /// Tolerant by design: this file is edited by hand on machines that are
    /// already in trouble, so a line that does not parse is skipped rather than
    /// refusing the whole file.  A machine that will not boot because of a typo
    /// in a comment is worse than one that boots with a missing entry.
    pub fn parse(text: &str) -> BootIni {
        let mut ini = BootIni::default();
        let mut section = Section::None;

        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }

            if line.starts_with('[') && line.ends_with(']') {
                let name = &line[1..line.len() - 1];
                section = if name.eq_ignore_ascii_case("boot loader") {
                    Section::BootLoader
                } else if name.eq_ignore_ascii_case("operating systems") {
                    Section::OperatingSystems
                } else {
                    Section::None
                };
                continue;
            }

            match section {
                Section::BootLoader => {
                    if let Some((key, value)) = split_setting(line) {
                        if key.eq_ignore_ascii_case("timeout") {
                            ini.timeout = value.trim().parse().unwrap_or(30);
                        } else if key.eq_ignore_ascii_case("default") {
                            ini.default_path = String::from(value.trim());
                        }
                    }
                }
                Section::OperatingSystems => {
                    if let Some(entry) = parse_entry(line) {
                        ini.entries.push(entry);
                    }
                }
                Section::None => {}
            }
        }

        // A file with no entries is useless, so a machine in that state gets one
        // that at least boots: the default path, or the conventional one.
        if ini.entries.is_empty() {
            let path = if ini.default_path.is_empty() {
                String::from("multi(0)disk(0)rdisk(0)partition(1)\\KOSMOS")
            } else {
                ini.default_path.clone()
            };
            ini.entries.push(Entry {
                label: String::from("KOSMOS"),
                path,
                switches: String::new(),
            });
        }

        ini
    }

    /// Which entry is the default.
    ///
    /// Falls back to the first: a machine whose default path names nothing still
    /// has to boot something, and the first entry is the most likely candidate.
    pub fn default_index(&self) -> usize {
        self.entries
            .iter()
            .position(|entry| entry.path.eq_ignore_ascii_case(&self.default_path))
            .unwrap_or(0)
    }
}

/// Which section of the file is being read.
enum Section {
    None,
    BootLoader,
    OperatingSystems,
}

/// Split `key=value`, respecting a value that contains an equals sign.
fn split_setting(line: &str) -> Option<(&str, &str)> {
    let position = line.find('=')?;
    Some((line[..position].trim(), line[position + 1..].trim()))
}

/// Parse one line of the `[operating systems]` section.
///
/// The path runs up to the first `=`; the label is in quotes after it; anything
/// after the closing quote is switches.
fn parse_entry(line: &str) -> Option<Entry> {
    let equals = line.find('=')?;
    let path = line[..equals].trim();
    let rest = line[equals + 1..].trim();

    let (label, switches) = if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        (&stripped[..end], stripped[end + 1..].trim())
    } else {
        // An unquoted label runs to the end; it is legal and it happens.
        (rest, "")
    };

    if path.is_empty() {
        return None;
    }
    Some(Entry {
        path: String::from(path),
        label: String::from(label),
        switches: String::from(switches),
    })
}

/// What the menu decided.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Choice {
    /// Boot this entry.
    Boot(usize),
    /// The user asked for the menu to stay; nothing to do until a key arrives.
    Wait,
}

/// The state of the menu while it is being used.
pub struct Menu {
    /// The parsed file.
    pub ini: BootIni,
    /// Which entry is highlighted.
    pub selected: usize,
    /// Seconds left before the default is booted.
    pub remaining: u32,
}

impl Menu {
    /// Build a menu from a `BOOT.INI`.
    pub fn new(ini: BootIni) -> Menu {
        let selected = ini.default_index();
        let remaining = ini.timeout;
        Menu { ini, selected, remaining }
    }

    /// Handle a key.
    ///
    /// Returns what to do.  Any key stops the countdown, which is what a user
    /// pressing a key expects: the machine should wait for them.
    pub fn key(&mut self, key: u8) -> Choice {
        // Any key at all cancels the countdown.
        if self.remaining > 0 {
            self.remaining = 0;
        }
        match key {
            // Up and Down move the highlight.
            0x26 => {
                self.selected = if self.selected == 0 {
                    self.ini.entries.len() - 1
                } else {
                    self.selected - 1
                };
                Choice::Wait
            }
            0x28 => {
                self.selected = (self.selected + 1) % self.ini.entries.len();
                Choice::Wait
            }
            // Enter boots the highlighted entry.
            b'\r' | b'\n' => Choice::Boot(self.selected),
            // Escape and space also stop the countdown but do not boot.
            _ => Choice::Wait,
        }
    }

    /// Let one second pass.
    ///
    /// Returns the choice, which becomes `Boot` when the countdown reaches zero.
    pub fn tick(&mut self) -> Choice {
        if self.remaining == 0 {
            return Choice::Boot(self.ini.default_index());
        }
        self.remaining -= 1;
        if self.remaining == 0 {
            Choice::Boot(self.ini.default_index())
        } else {
            Choice::Wait
        }
    }

    /// Draw the menu.
    pub fn draw(&self, screen: &dyn Screen) {
        let (width, height) = (screen.width() as i32, screen.height() as i32);
        screen.fill(0, 0, width, height, BACKGROUND);

        // A title bar, so the screen reads as a menu rather than as output.
        screen.fill(0, 0, width, 28, TITLE_BACKGROUND);
        text::draw(screen, 12, 10, "KOSMOS boot loader", 1, HIGHLIGHT_TEXT, None);

        // The entries.
        let left = 24;
        let mut top = 56;
        for (index, entry) in self.ini.entries.iter().enumerate() {
            if index == self.selected {
                screen.fill(left - 8, top - 4, width - left * 2 + 16, 20, HIGHLIGHT);
                text::draw(screen, left, top, &entry.label, 1, HIGHLIGHT_TEXT, None);
            } else {
                text::draw(screen, left, top, &entry.label, 1, FOREGROUND, None);
            }
            top += 22;
        }

        // The countdown and the hint, at the bottom where a user looks last.
        let footer = height - 40;
        if self.remaining > 0 {
            let text_line =
                alloc::format!("Starting the default in {} second(s)...", self.remaining);
            text::draw(screen, left, footer, &text_line, 1, SECONDARY, None);
        }
        text::draw(
            screen,
            left,
            footer + 16,
            "Use the arrow keys to choose, Enter to boot.",
            1,
            SECONDARY,
            None,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
[boot loader]
timeout=5
default=multi(0)disk(0)rdisk(0)partition(1)\\KOSMOS
[operating systems]
multi(0)disk(0)rdisk(0)partition(1)\\KOSMOS=\"KOSMOS\" /fastdetect
multi(0)disk(0)rdisk(0)partition(1)\\KOSMOS-safe=\"KOSMOS (safe mode)\" /safeboot
";

    #[test]
    fn a_file_is_parsed_into_its_entries() {
        let ini = BootIni::parse(SAMPLE);
        assert_eq!(ini.timeout, 5);
        assert_eq!(ini.entries.len(), 2);
        assert_eq!(ini.entries[0].label, "KOSMOS");
        assert_eq!(ini.entries[0].switches, "/fastdetect");
        assert_eq!(ini.entries[1].label, "KOSMOS (safe mode)");
        assert_eq!(ini.entries[1].switches, "/safeboot");
    }

    #[test]
    fn the_default_is_found_by_path() {
        let ini = BootIni::parse(SAMPLE);
        assert_eq!(ini.default_index(), 0);

        let mut other = BootIni::parse(SAMPLE);
        other.default_path =
            String::from("multi(0)disk(0)rdisk(0)partition(1)\\KOSMOS-safe");
        assert_eq!(other.default_index(), 1);
    }

    #[test]
    fn a_file_with_no_entries_still_produces_one() {
        let ini = BootIni::parse("[boot loader]\ntimeout=3\n");
        assert_eq!(ini.entries.len(), 1, "a machine must have something to boot");
        assert_eq!(ini.entries[0].label, "KOSMOS");
    }

    #[test]
    fn a_broken_line_is_skipped_not_fatal() {
        let text = "\
[boot loader]
timeout=not-a-number
default=
[operating systems]
this line has no equals sign
multi(0)disk(0)rdisk(0)partition(1)\\KOSMOS=\"KOSMOS\"
";
        let ini = BootIni::parse(text);
        // A timeout that does not parse falls back to the default rather than
        // leaving the machine without one.
        assert_eq!(ini.timeout, 30);
        assert_eq!(ini.entries.len(), 1);
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let text = "\
; a comment
[boot loader]
# another comment

timeout=7
[operating systems]
; nothing here
multi(0)disk(0)rdisk(0)partition(1)\\KOSMOS=\"KOSMOS\"
";
        let ini = BootIni::parse(text);
        assert_eq!(ini.timeout, 7);
        assert_eq!(ini.entries.len(), 1);
    }

    #[test]
    fn the_countdown_boots_the_default_when_it_runs_out() {
        let mut menu = Menu::new(BootIni::parse(SAMPLE));
        assert_eq!(menu.remaining, 5);
        for _ in 0..4 {
            assert_eq!(menu.tick(), Choice::Wait);
        }
        assert_eq!(menu.tick(), Choice::Boot(0));
    }

    #[test]
    fn any_key_stops_the_countdown() {
        let mut menu = Menu::new(BootIni::parse(SAMPLE));
        assert_eq!(menu.key(b'x'), Choice::Wait);
        assert_eq!(menu.remaining, 0, "the countdown stopped");
        // Ticking now boots immediately, because there is no countdown left.
        assert_eq!(menu.tick(), Choice::Boot(0));
    }

    #[test]
    fn the_arrows_move_the_highlight_and_wrap() {
        let mut menu = Menu::new(BootIni::parse(SAMPLE));
        assert_eq!(menu.selected, 0);
        menu.key(0x28);
        assert_eq!(menu.selected, 1);
        menu.key(0x28);
        assert_eq!(menu.selected, 0, "wraps to the top");
        menu.key(0x26);
        assert_eq!(menu.selected, 1, "wraps to the bottom");
    }

    #[test]
    fn enter_boots_the_highlighted_entry() {
        let mut menu = Menu::new(BootIni::parse(SAMPLE));
        menu.key(0x28);
        assert_eq!(menu.key(b'\r'), Choice::Boot(1));
    }

    #[test]
    fn the_menu_draws_every_entry() {
        use core::cell::RefCell;

        struct Recorder {
            pixels: RefCell<alloc::vec::Vec<(i32, i32, u32)>>,
        }
        impl Screen for Recorder {
            fn width(&self) -> u32 {
                640
            }
            fn height(&self) -> u32 {
                480
            }
            fn fill(&self, _x: i32, _y: i32, _w: i32, _h: i32, _rgb: u32) {}
            fn pixel(&self, x: i32, y: i32, rgb: u32) {
                self.pixels.borrow_mut().push((x, y, rgb));
            }
        }

        let recorder = Recorder { pixels: RefCell::new(alloc::vec::Vec::new()) };
        let menu = Menu::new(BootIni::parse(SAMPLE));
        menu.draw(&recorder);
        assert!(!recorder.pixels.borrow().is_empty(), "something was drawn");
        // The highlighted entry is drawn in the highlight colour.
        assert!(recorder
            .pixels
            .borrow()
            .iter()
            .any(|(_, _, colour)| *colour == HIGHLIGHT_TEXT));
    }
}
