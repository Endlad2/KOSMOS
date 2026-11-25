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
        Shell { exit_code: 0, running: true, start_directory, echo: true }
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

    /// Run one command line.
    fn execute(&mut self, line: &str) -> Outcome {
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
                // Environment variables are not implemented yet, so `SET` with
                // no arguments reports the ones that are fixed.
                console::println(&alloc::format!(
                    "PROMPT={}$G",
                    console::current_directory()
                ));
                console::println("OS=KOSMOS");
                Outcome::Continue
            }
            "TIME" => {
                let millis = console::uptime_millis();
                console::println(&alloc::format!(
                    "Uptime: {}.{:03} seconds",
                    millis / 1000,
                    millis % 1000
                ));
                Outcome::Continue
            }
            other => {
                // Not a built-in: a batch file if it says so, otherwise a
                // program.  This is where `AUTOEXEC.BAT` and a future
                // `cmd /c foo.bat` both land.
                if other.to_ascii_uppercase().ends_with(".BAT") {
                    return self.run_batch(other);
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
            if entry.is_directory {
                console::println(&alloc::format!("{:<12} <DIR>", entry.name));
                directories += 1;
            } else {
                console::println(&alloc::format!("{:<12} {:>12}", entry.name, entry.size));
                file_count += 1;
                total_bytes += entry.size;
            }
        }

        console::println("");
        console::println(&alloc::format!(
            "  {file_count} File(s) {total_bytes} bytes"
        ));
        console::println(&alloc::format!("  {directories} Dir(s)"));
    }

    /// Run an external program, returning its exit code.
    ///
    /// `None` means there is no such program, which is the shell's cue to
    /// report that the command is unknown.
    fn run_program(&mut self, command: &str, arguments: &[String]) -> Option<i32> {
        // Try the name as given, then with `.EXE` appended: `cmd.exe` accepts
        // `foo` for `foo.exe`.
        let mut candidates = Vec::with_capacity(2);
        candidates.push(String::from(command));
        if !command.to_ascii_uppercase().ends_with(".EXE") {
            candidates.push(alloc::format!("{command}.EXE"));
        }

        let mut line = String::from(command);
        for argument in arguments {
            line.push(' ');
            line.push_str(argument);
        }

        for candidate in candidates {
            if files::exists(&candidate) {
                return console::run_program(&candidate, &line);
            }
        }
        None
    }

    /// Run a batch file named on the command line.
    fn run_batch(&mut self, path: &str) -> Outcome {
        let echo = self.echo;
        let mut execute = |command: &str| -> Option<i32> {
            match self.execute(command) {
                Outcome::Continue => None,
                Outcome::Exit(code) => Some(code),
            }
        };
        match batch::run(path, echo, &mut execute) {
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
                if !console::set_current_directory(&path) {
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
        console::println("  DIR [path]     Displays a list of files and subdirectories.");
        console::println("  ECHO [text]    Displays messages.");
        console::println("  EXIT [code]    Quits the command interpreter.");
        console::println("  HELP           Displays this list.");
        console::println("  REM [text]     Records a comment in a script.");
        console::println("  TIME           Displays how long the system has been up.");
        console::println("  TYPE file      Displays the contents of a text file.");
        console::println("  VOL            Displays the disk volume label and serial number.");
        console::println("  PAUSE          Suspends processing of a batch file.");
        console::println("  CALL file      Runs another batch file and returns.");
        console::println("  SET            Displays the current environment variables.");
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
