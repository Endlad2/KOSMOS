//! The shell.
//!
//! Parsing, the built-in commands and the read-eval-print loop.  Everything a
//! command does goes through [`console`](crate::console) and
//! [`files`](crate::files), which in turn only use the Win32 API: the shell has
//! no privileged access to anything.
//!
//! # Command syntax
//!
//! The syntax is the classic `cmd.exe` one:
//!
//! ```text
//! ECHO hello world          prints its arguments
//! DIR [path]                lists a directory
//! CD [path]                 shows or changes the current directory
//! TYPE file                 prints a file
//! CLS                       clears the screen
//! EXIT [code]               leaves the shell
//! ```
//!
//! Commands are case insensitive, arguments are split on whitespace, and a line
//! that starts with `REM` or `::` is a comment.
//!
//! A name that is not a built-in is treated as a batch file when it ends in
//! `.BAT`, and as a program otherwise.  That ordering is what makes
//! `AUTOEXEC.BAT` work at startup.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::batch;
use crate::console;
use crate::env::Environment;
use crate::files;

/// The shell state.
pub struct Shell {
    /// Exit code the process will return.
    exit_code: i32,
    /// Whether the loop should keep going.
    running: bool,
    /// Directory the shell started in, for the banner.
    start_directory: String,
    /// Whether commands are echoed as they run, which `ECHO OFF` turns off.
    echo: bool,
    /// Environment variables and positional arguments.
    environment: Environment,
}

/// What a command decided to do.
enum Outcome {
    /// The command ran; the shell continues.
    Continue,
    /// The command asked the shell to stop.
    Exit(i32),
}

impl Shell {
    /// Create a shell with the given starting directory.
    pub fn new(start_directory: String) -> Shell {
        let environment = Environment::standard(&start_directory);
        Shell { exit_code: 0, running: true, start_directory, echo: true, environment }
    }

    /// Run the interactive loop until `EXIT` or end of input.
    pub fn run(&mut self) -> i32 {
        self.banner();
        self.run_startup_batch();

        while self.running {
            self.print_prompt();
            let Some(line) = console::read_line() else {
                // End of input behaves like `EXIT`.
                break;
            };
            if let Outcome::Exit(code) = self.execute(&line) {
                self.exit_code = code;
                break;
            }
        }
        self.exit_code
    }

    /// Print the banner.
    fn banner(&mut self) {
        // Start on a clean screen: the kernel's boot log belongs to the kernel,
        // and the shell owns the console from here on.
        console::clear_screen();
        console::println("KOSMOS Command Interpreter");
        console::println("(c) 2026 KOSMOS contributors");
        console::println("");
        console::println(&alloc::format!("  starting in {}", self.start_directory));
        console::println("  type HELP for a list of commands");
        console::println("");
    }

    /// Run `AUTOEXEC.BAT` from the current directory, if it is there.
    ///
    /// This is how a system is configured without being recompiled, and it is
    /// the first thing the real `cmd.exe` looks for too.
    fn run_startup_batch(&mut self) {
        if !files::exists("AUTOEXEC.BAT") {
            return;
        }
        let echo = self.echo;
        let mut execute = |command: &str| -> Option<i32> {
            match self.execute(command) {
                Outcome::Continue => None,
                Outcome::Exit(code) => Some(code),
            }
        };
        if let Some(batch::Outcome::Done { exit_code, echo }) =
            batch::run("AUTOEXEC.BAT", echo, &mut execute)
        {
            self.echo = echo;
            if let Some(code) = exit_code {
                self.exit_code = code;
            }
        }
    }

    /// Print the prompt: the current directory followed by `>`.
    ///
    /// The classic `cmd.exe` prompt is the whole path; showing it makes it
    /// obvious which volume and directory a command will act on.
    fn print_prompt(&self) {
        console::print(&console::current_directory());
        console::print(">");
    }

    /// Run one command line, honouring `>` and `>>` redirection.
    ///
    /// Redirection is handled here rather than in each command: the command does
    /// not know where its output goes, and a built-in that had to would need a
    /// separate implementation for the redirected case.  Capturing the output
    /// and writing it afterwards keeps the commands unchanged.
    fn execute(&mut self, line: &str) -> Outcome {
        if let Some((command, target, append)) = split_redirection(line) {
            let mut captured = String::new();
            let outcome = {
                // SAFETY: single threaded; the capture is installed and removed
                // around exactly one command.
                unsafe { console::begin_capture(&mut captured) };
                let outcome = self.execute_plain(command);
                unsafe { console::end_capture() };
                outcome
            };
            let data = captured.into_bytes();
            let ok = if append {
                console::append_file(target, &data)
            } else {
                console::write_file(target, &data)
            };
            if !ok {
                console::println(&alloc::format!("Access is denied - {target}"));
            }
            return outcome;
        }
        // Expansion comes first: `%NAME%` may produce whitespace, quotes or a
        // redirection operator, and Windows expands before it parses.
        let expanded = self.environment.expand(line);
        self.execute_plain(&expanded)
    }

    /// Run one command line without redirection.
    fn execute_plain(&mut self, line: &str) -> Outcome {
        let tokens = tokenize(line);
        let Some((command, arguments)) = tokens.split_first() else {
            return Outcome::Continue;
        };

        match command.to_ascii_uppercase().as_str() {
            "REM" | "::" => Outcome::Continue,
            "ECHO" | "ECHO." => {
                // `ECHO OFF` and `ECHO ON` control whether commands are echoed
                // when a batch file runs them.  They are checked first because
                // otherwise they would print the word "off".
                if let Some(first) = arguments.first() {
                    if first.eq_ignore_ascii_case("OFF") {
                        self.echo = false;
                        return Outcome::Continue;
                    }
                    if first.eq_ignore_ascii_case("ON") {
                        self.echo = true;
                        return Outcome::Continue;
                    }
                }
                // `ECHO` with no arguments prints whether echo is on, exactly
                // like the original; `ECHO.` prints a blank line.
                if arguments.is_empty() {
                    if command.eq_ignore_ascii_case("echo.") {
                        console::println("");
                    } else {
                        console::println("ECHO is on.");
                    }
                } else {
                    console::println(&arguments.join(" "));
                }
                Outcome::Continue
            }
            "DIR" => {
                let path = arguments.first().map(|s| s.as_str()).unwrap_or(".");
                self.command_dir(path);
                Outcome::Continue
            }
            "CD" | "CHDIR" => {
                self.command_cd(arguments.first().map(|s| s.as_str()));
                Outcome::Continue
            }
            "TYPE" => {
                match arguments.first() {
                    Some(path) => self.command_type(path),
                    None => console::println("The syntax of the command is incorrect."),
                }
                Outcome::Continue
            }
            "CLS" => {
                self.command_cls();
                Outcome::Continue
            }
            "HELP" | "?" => {
                self.command_help();
                Outcome::Continue
            }
            "EXIT" | "QUIT" => {
                let code = arguments
                    .first()
                    .and_then(|text| text.parse::<i32>().ok())
                    .unwrap_or(self.exit_code);
                Outcome::Exit(code)
            }
            "VER" => {
                console::println("KOSMOS [Version 0.1.0]");
                Outcome::Continue
            }
            "VOL" => {
                console::println(&alloc::format!(
                    " Volume in drive {} is KOSMOS",
                    console::current_directory().chars().next().unwrap_or('C')
                ));
                Outcome::Continue
            }
            "PAUSE" => {
                console::print("Press any key to continue . . .");
                let _ = console::read_line();
                Outcome::Continue
            }
            "SET" => {
                self.command_set(arguments);
                Outcome::Continue
            }
            "TIME" => {
                // The wall clock, which is what `TIME` shows; the uptime is
                // `UPTIME`'s job and mixing them would make both useless.
                let now = console::now();
                console::println(&alloc::format!(
                    "The current time is: {:02}:{:02}:{:02}.{:02}",
                    now.hour,
                    now.minute,
                    now.second,
                    now.milliseconds / 10
                ));
                Outcome::Continue
            }
            "DATE" => {
                let now = console::now();
                console::println(&alloc::format!(
                    "The current date is: {}/{}/{} {}",
                    now.day,
                    now.month,
                    now.year,
                    console::weekday_name(now.day_of_week)
                ));
                Outcome::Continue
            }
            "UPTIME" => {
                let millis = console::uptime_millis();
                console::println(&alloc::format!(
                    "Uptime: {}.{:03} seconds",
                    millis / 1000,
                    millis % 1000
                ));
                Outcome::Continue
            }
            "COPY" => {
                self.command_copy(arguments);
                Outcome::Continue
            }
            "DEL" | "ERASE" => {
                self.command_del(arguments);
                Outcome::Continue
            }
            "MKDIR" | "MD" => {
                self.command_mkdir(arguments);
                Outcome::Continue
            }
            "RMDIR" | "RD" => {
                self.command_rmdir(arguments);
                Outcome::Continue
            }
            "REN" | "RENAME" => {
                self.command_ren(arguments);
                Outcome::Continue
            }
            "MOVE" => {
                self.command_ren(arguments);
                Outcome::Continue
            }
            other => {
                // Not a built-in: a batch file if it says so, otherwise a
                // program.  This is where `AUTOEXEC.BAT` and a future
                // `cmd /c foo.bat` both land.
                if other.to_ascii_uppercase().ends_with(".BAT") {
                    return self.run_batch_with_arguments(other, arguments);
                }
                // Not a built-in and not a batch file: it may be a program.
                // `cmd.exe` searches the current directory first, which is what
                // a bare name means here too.
                if let Some(code) = self.run_program(command, arguments) {
                    if code != 0 {
                        self.exit_code = code;
                    }
                    return Outcome::Continue;
                }
                console::println(&alloc::format!(
                    "'{other}' is not recognized as an internal or external command,"
                ));
                console::println("operable program or batch file.");
                Outcome::Continue
            }
        }
    }

    /// `DIR`: list a directory.
    fn command_dir(&mut self, path: &str) {
        let target = if path == "." { console::current_directory() } else { path.to_string() };

        // `DIR \` at the file system root lists the drives, the way Windows
        // does: there is no directory object above them.
        if target == "\\" || target == "/" {
            self.list_drives();
            return;
        }

        let Some(entries) = files::list(&target) else {
            console::println("File Not Found");
            return;
        };

        console::println(&alloc::format!(" Directory of {target}"));
        console::println("");

        let mut directories = 0usize;
        let mut file_count = 0usize;
        let mut total_bytes = 0u64;

        for entry in &entries {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            // The classic layout: date, time, then either `<DIR>` or the size.
            let stamp = format_timestamp(entry.timestamp);
            if entry.is_directory {
                console::println(&alloc::format!("{stamp} {:<12} <DIR>", entry.name));
                directories += 1;
            } else {
                console::println(&alloc::format!(
                    "{stamp} {:<12} {:>12}",
                    entry.name, entry.size
                ));
                file_count += 1;
                total_bytes += entry.size;
            }
        }

        console::println("");
        console::println(&alloc::format!("  {file_count} File(s) {total_bytes} bytes"));
        console::println(&alloc::format!("  {directories} Dir(s)"));
    }

    /// `SET`: read, change or list the environment.
    ///
    /// With no arguments it lists everything; with `NAME=value` it sets a
    /// variable; with a bare `NAME` it prints that one.  `SET NAME=` removes it,
    /// which is the documented way to unset a variable.
    fn command_set(&mut self, arguments: &[String]) {
        if arguments.is_empty() {
            for entry in self.environment.list() {
                console::println(&entry);
            }
            return;
        }
        // Everything after `SET` is one argument because the tokenizer keeps
        // `NAME=value` together only when it has no spaces; rejoin in case.
        let joined = arguments.join(" ");
        match joined.split_once('=') {
            Some((name, value)) => {
                let name = name.trim();
                if value.is_empty() {
                    self.environment.remove(name);
                } else {
                    self.environment.set(name, value);
                }
            }
            None => {
                // Print just this one, or complain.
                let name = joined.trim();
                match self.environment.get(name) {
                    Some(value) => console::println(&alloc::format!("{name}={value}")),
                    None => console::println(&alloc::format!("Environment variable {name} not defined")),
                }
            }
        }
    }

    /// `COPY`: copy a file.
    fn command_copy(&mut self, arguments: &[String]) {
        let (Some(from), Some(to)) = (arguments.first(), arguments.get(1)) else {
            console::println("The syntax of the command is incorrect.");
            return;
        };
        let Some(data) = files::read(from) else {
            console::println(&alloc::format!("File not found - {from}"));
            return;
        };
        // A destination that names an existing directory means "same name,
        // different directory", which is what `COPY A.TXT \TEMP` means.
        let target = if files::is_directory(to) {
            let name = from.rsplit('\\').next().unwrap_or(from);
            let base = to.trim_end_matches('\\');
            alloc::format!("{base}\\{name}")
        } else {
            to.clone()
        };
        if console::write_file(&target, &data) {
            console::println(&alloc::format!("        1 file(s) copied."));
        } else {
            console::println("The system cannot find the path specified.");
        }
    }

    /// `DEL`: delete files.
    fn command_del(&mut self, arguments: &[String]) {
        let Some(pattern) = arguments.first() else {
            console::println("The syntax of the command is incorrect.");
            return;
        };
        if pattern.contains('*') || pattern.contains('?') {
            let directory = match pattern.rfind('\\') {
                Some(0) => String::from("\\"),
                Some(index) => String::from(&pattern[..index]),
                None => console::current_directory(),
            };
            let wildcard = pattern.rsplit('\\').next().unwrap_or(pattern);
            let Some(entries) = files::list(&directory) else {
                console::println("File Not Found");
                return;
            };
            let mut removed = 0usize;
            for entry in entries {
                if entry.is_directory || !wildcard_match(wildcard, &entry.name) {
                    continue;
                }
                let path = alloc::format!("{}\\{}", directory.trim_end_matches('\\'), entry.name);
                if console::delete(&path) {
                    removed += 1;
                }
            }
            if removed == 0 {
                console::println("File Not Found");
            }
            return;
        }
        if console::delete(pattern) {
            return;
        }
        console::println(&alloc::format!("Could Not Find {pattern}"));
    }

    /// `MKDIR`: create a directory.
    fn command_mkdir(&mut self, arguments: &[String]) {
        let Some(path) = arguments.first() else {
            console::println("The syntax of the command is incorrect.");
            return;
        };
        if !console::create_directory(path) {
            console::println("A subdirectory or file already exists.");
        }
    }

    /// `RMDIR`: remove an empty directory.
    fn command_rmdir(&mut self, arguments: &[String]) {
        let Some(path) = arguments.first() else {
            console::println("The syntax of the command is incorrect.");
            return;
        };
        if !console::remove_directory(path) {
            console::println("The directory is not empty, or does not exist.");
        }
    }

    /// `REN`: rename or move a file.
    fn command_ren(&mut self, arguments: &[String]) {
        let (Some(from), Some(to)) = (arguments.first(), arguments.get(1)) else {
            console::println("The syntax of the command is incorrect.");
            return;
        };
        // `REN` takes a bare name as its destination; `MOVE` takes a path.  A
        // destination with no separator in it is relative to the source's
        // directory in both cases, which is the behaviour a user expects.
        let target = if to.contains('\\') || to.contains(':') {
            to.clone()
        } else {
            match from.rfind('\\') {
                Some(index) => alloc::format!("{}\\{to}", &from[..index]),
                None => to.clone(),
            }
        };
        if !console::rename(from, &target) {
            console::println("The system cannot find the file specified.");
        }
    }

    /// Run an external program, returning its exit code.
    ///
    /// `None` means there is no such program, which is the shell's cue to
    /// report that the command is unknown.
    fn run_program(&mut self, command: &str, arguments: &[String]) -> Option<i32> {
        // Try the name as given, then with `.EXE` appended: `cmd.exe` accepts
        // `foo` for `foo.exe`.
        let mut line = String::from(command);
        for argument in arguments {
            line.push(' ');
            line.push_str(argument);
        }

        // The current directory first, then every directory on %PATH%: that is
        // the search order `cmd.exe` uses, and it is what makes `hello` find
        // HELLO.EXE in the system directory without a path being typed.
        let mut directories: Vec<String> = Vec::new();
        directories.push(String::new()); // the current directory
        if let Some(path) = self.environment.get("PATH") {
            for entry in path.split(';') {
                let entry = entry.trim();
                if !entry.is_empty() {
                    directories.push(String::from(entry));
                }
            }
        }

        for directory in directories {
            for suffix in ["", ".EXE"] {
                if suffix == ".EXE" && command.to_ascii_uppercase().ends_with(".EXE") {
                    continue;
                }
                let candidate = if directory.is_empty() {
                    alloc::format!("{command}{suffix}")
                } else {
                    alloc::format!("{directory}\\{command}{suffix}")
                };
                if files::exists(&candidate) {
                    return console::run_program(&candidate, &line);
                }
            }
        }
        None
    }

    /// Run a batch file named on the command line.
    fn run_batch(&mut self, path: &str) -> Outcome {
        self.run_batch_with_arguments(path, &[])
    }

    /// Run a batch file with arguments.
    fn run_batch_with_arguments(&mut self, path: &str, arguments: &[String]) -> Outcome {
        let echo = self.echo;
        let mut execute = |command: &str| -> Option<i32> {
            match self.execute(command) {
                Outcome::Continue => None,
                Outcome::Exit(code) => Some(code),
            }
        };
        match batch::run_with_arguments(path, echo, arguments, &mut execute) {
            Some(batch::Outcome::Done { exit_code, echo }) => {
                self.echo = echo;
                match exit_code {
                    Some(code) => Outcome::Exit(code),
                    None => Outcome::Continue,
                }
            }
            Some(batch::Outcome::DirectoryChanged) => Outcome::Continue,
            None => {
                console::println(&alloc::format!("Cannot find the batch file {path}."));
                Outcome::Continue
            }
        }
    }

    /// List the volumes, for `DIR \`.
    fn list_drives(&mut self) {
        console::println(" Volume in drive C is KOSMOS");
        console::println("");
        for (letter, name) in console::drives() {
            console::println(&alloc::format!(" {name}"));
            let _ = letter;
        }
        console::println("");
    }

    /// `CD`: show or change the current directory.
    fn command_cd(&mut self, path: Option<&str>) {
        match path {
            None => console::println(&console::current_directory()),
            Some("..") => {
                let current = console::current_directory();
                let parent = match current.rfind('\\') {
                    Some(0) | None => String::from("\\"),
                    Some(index) => String::from(&current[..index]),
                };
                if !console::set_current_directory(&parent) {
                    console::println("The system cannot find the path specified.");
                }
            }
            Some(path) => {
                // `CD D:` changes to the current directory of drive D, which is
                // its root in KOSMOS; `CD D:\` is the same thing spelled out.
                let path = if path.len() == 2 && path.ends_with(':') {
                    alloc::format!("{path}\\")
                } else {
                    String::from(path)
                };
                if console::set_current_directory(&path) {
                    // `%CD%` follows the shell, so a batch file can use it.
                    let now = console::current_directory();
                    self.environment.set("CD", &now);
                } else {
                    console::println("The system cannot find the path specified.");
                }
            }
        }
    }

    /// `TYPE`: print a file.
    fn command_type(&mut self, path: &str) {
        let Some(bytes) = files::read(path) else {
            console::println(&alloc::format!("File not found - {path}"));
            return;
        };
        // Print line by line so a binary file does not flood the console with
        // control characters.
        let mut start = 0usize;
        for (index, &byte) in bytes.iter().enumerate() {
            if byte == b'\n' {
                let mut line = &bytes[start..index];
                if line.last() == Some(&b'\r') {
                    line = &line[..line.len() - 1];
                }
                print_bytes(line);
                console::println("");
                start = index + 1;
            }
        }
        if start < bytes.len() {
            print_bytes(&bytes[start..]);
            console::println("");
        }
    }

    /// `CLS`: clear the screen.
    fn command_cls(&mut self) {
        console::clear_screen();
    }

    /// `HELP`: list the built-in commands.
    fn command_help(&mut self) {
        console::println("KOSMOS built-in commands:");
        console::println("");
        console::println("  CD [path]      Displays or changes the current directory.");
        console::println("  CLS            Clears the screen.");
        console::println("  COPY from to   Copies one or more files.");
        console::println("  DEL file       Deletes one or more files.");
        console::println("  DIR [path]     Displays a list of files and subdirectories.");
        console::println("  MKDIR path     Creates a directory.");
        console::println("  MOVE from to   Moves a file.");
        console::println("  REN from to    Renames a file.");
        console::println("  RMDIR path     Removes an empty directory.");
        console::println("  ECHO [text]    Displays messages.");
        console::println("  EXIT [code]    Quits the command interpreter.");
        console::println("  HELP           Displays this list.");
        console::println("  REM [text]     Records a comment in a script.");
        console::println("  DATE           Displays the current date.");
        console::println("  TIME           Displays the current time.");
        console::println("  UPTIME         Displays how long the system has been running.");
        console::println("  TYPE file      Displays the contents of a text file.");
        console::println("  VOL            Displays the disk volume label and serial number.");
        console::println("  PAUSE          Suspends processing of a batch file.");
        console::println("  CALL file      Runs another batch file and returns.");
        console::println("  SET [name=value] Displays or changes the environment.");
        console::println("  VER            Displays the operating system version.");
    }
}

/// Print bytes, replacing anything that is not printable ASCII.
fn print_bytes(bytes: &[u8]) {
    let mut text = String::with_capacity(bytes.len());
    for &byte in bytes {
        if byte == b'\t' || (0x20..0x7F).contains(&byte) {
            text.push(byte as char);
        } else if byte == 0x1B {
            // Pass escape sequences through so colours work.
            text.push(byte as char);
        } else {
            text.push('.');
        }
    }
    console::print(&text);
}

/// Split a command line into tokens.
///
/// Whitespace separates tokens, double quotes group them, and a backslash
/// escapes the next character inside quotes - the same rules `cmd.exe` uses for
/// the commands this shell supports.
fn tokenize(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut escaped = false;
    let mut have_token = false;

    for character in line.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            have_token = true;
            continue;
        }
        match character {
            '\\' if quoted => escaped = true,
            '"' => {
                quoted = !quoted;
                // An empty quoted string is still a token.
                have_token = true;
            }
            c if c.is_whitespace() && !quoted => {
                if have_token {
                    tokens.push(core::mem::take(&mut current));
                    have_token = false;
                }
            }
            c => {
                current.push(c);
                have_token = true;
            }
        }
    }
    if have_token {
        tokens.push(current);
    }
    tokens
}

/// Split a line into a command and a redirection target.
///
/// Returns the command, the file to write and whether to append.  `>` truncates
/// and `>>` appends, and the file name is the last word on the line, which is
/// what every shell does.
fn split_redirection(line: &str) -> Option<(&str, &str, bool)> {
    // Look for the operator outside double quotes, so a program can pass `>` as
    // an argument by quoting it.
    let bytes = line.as_bytes();
    let mut quoted = false;
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => quoted = !quoted,
            b'>' if !quoted => {
                let append = index + 1 < bytes.len() && bytes[index + 1] == b'>';
                let operator = if append { 2 } else { 1 };
                let command = line[..index].trim();
                let target = line[index + operator..].trim();
                if target.is_empty() {
                    return None;
                }
                // The target must be a single word; anything else is a syntax
                // error and is better reported as one.
                if target.split_whitespace().count() != 1 {
                    return None;
                }
                return Some((command, target, append));
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// Match a DOS wildcard against a name, case insensitively.
fn wildcard_match(pattern: &str, name: &str) -> bool {
    if pattern == "*" || pattern == "*.*" {
        return true;
    }
    fn matches(pattern: &[char], name: &[char]) -> bool {
        match pattern.first() {
            None => name.is_empty(),
            Some('*') => (0..=name.len()).any(|skip| matches(&pattern[1..], &name[skip..])),
            Some('?') => !name.is_empty() && matches(&pattern[1..], &name[1..]),
            Some(&c) => !name.is_empty() && name[0] == c && matches(&pattern[1..], &name[1..]),
        }
    }
    let pattern: Vec<char> = pattern.chars().flat_map(|c| c.to_lowercase()).collect();
    let name: Vec<char> = name.chars().flat_map(|c| c.to_lowercase()).collect();
    matches(&pattern, &name)
}

/// Format a packed DOS date and time the way `DIR` shows it.
///
/// The layout is `dd/mm/yyyy  hh:mm`, which is the one every `cmd.exe` prints.
/// A zero timestamp - an entry created before there was a clock - is shown as
/// dashes rather than as 1980, because a made up date is worse than an obvious
/// absence.
fn format_timestamp(packed: u32) -> String {
    if packed == 0 {
        return String::from("                   ");
    }
    let date = (packed >> 16) as u16;
    let time = packed as u16;

    let year = 1980 + (date >> 9);
    let month = (date >> 5) & 0x0F;
    let day = date & 0x1F;
    let hour = time >> 11;
    let minute = (time >> 5) & 0x3F;

    alloc::format!("{day:02}/{month:02}/{year:04}  {hour:02}:{minute:02}")
}
