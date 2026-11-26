//! The environment.
//!
//! A process environment is a set of `NAME=value` strings.  Batch files and
//! interactive commands use it for three things: `%PATH%`-style expansion,
//! `%1`-style batch arguments, and `SET` to read and change it.
//!
//! # Why a module of its own
//!
//! Expansion happens before parsing - `%NAME%` can produce whitespace, quotes or
//! even a redirection operator, and Windows expands it before the command line is
//! interpreted.  Keeping the expansion and the storage together means the order
//! is stated once, in one file, instead of being implied by the order of calls in
//! the shell.
//!
//! # Case
//!
//! Variable names are case insensitive, as they are on Windows: `%Path%` and
//! `%PATH%` are the same variable.  Values keep their case.

use alloc::string::String;
use alloc::vec::Vec;

/// One `NAME=value` pair.
#[derive(Clone)]
struct Variable {
    /// The name, as it was first set.
    name: String,
    /// The value.
    value: String,
}

/// The environment of the running process.
pub struct Environment {
    variables: Vec<Variable>,
    /// Positional arguments, `%0` being the batch file's own name.
    arguments: Vec<String>,
}

impl Environment {
    /// An empty environment.
    pub const fn new() -> Self {
        Self { variables: Vec::new(), arguments: Vec::new() }
    }

    /// Create the environment a fresh shell starts with.
    ///
    /// The values are what a program can rely on: where it is, what it is, and
    /// what system it is running on.  Nothing else is invented.
    pub fn standard(directory: &str) -> Self {
        let mut environment = Environment::new();
        // The system root, then its SYSTEM32 - the same order Windows uses, and
        // the reason `hello` finds HELLO.EXE without being told where it is.
        environment.set("PATH", "C:\\KOSMOS\\SYSTEM32;C:\\KOSMOS");
        environment.set("COMSPEC", "C:\\KOSMOS\\SYSTEM32\\CMD.EXE");
        environment.set("OS", "KOSMOS");
        environment.set("PROMPT", "$P$G");
        environment.set("TEMP", "C:\\TEMP");
        environment.set("TMP", "C:\\TEMP");
        // The system root is where the operating system is installed, not the
        // drive root: a program that builds a path from %SYSTEMROOT% expects
        // %SYSTEMROOT%\\SYSTEM32 to be the directory the DLLs are in.
        environment.set("SYSTEMROOT", "C:\\KOSMOS");
        environment.set("WINDIR", "C:\\KOSMOS");
        environment.set("SystemDrive", "C:");
        environment.set("SystemRoot", "C:\\KOSMOS");
        environment.set("USERPROFILE", "C:\\Documents and Settings\\Administrator");
        environment.set("USERNAME", "Administrator");
        environment.set("COMPUTERNAME", "KOSMOS");
        environment.set("ALLUSERSPROFILE", "C:\\Documents and Settings");
        environment.set("ProgramFiles", "C:\\Program Files");
        environment.set("PROCESSOR_ARCHITECTURE", "AMD64");
        environment.set("CD", directory);
        environment
    }

    /// Set a variable, replacing any existing one.
    pub fn set(&mut self, name: &str, value: &str) {
        if name.is_empty() {
            return;
        }
        match self.find(name) {
            Some(index) => self.variables[index].value = String::from(value),
            None => self.variables.push(Variable {
                name: String::from(name),
                value: String::from(value),
            }),
        }
    }

    /// Read a variable.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.find(name).map(|index| self.variables[index].value.as_str())
    }

    /// Remove a variable.  `SET NAME=` does this on Windows.
    pub fn remove(&mut self, name: &str) {
        if let Some(index) = self.find(name) {
            self.variables.remove(index);
        }
    }

    /// Every variable, as `NAME=value`, sorted so the output is stable.
    pub fn list(&self) -> Vec<String> {
        let mut entries: Vec<String> = self
            .variables
            .iter()
            .map(|variable| alloc::format!("{}={}", variable.name, variable.value))
            .collect();
        entries.sort();
        entries
    }

    /// Set the positional arguments for the batch file being run.
    pub fn set_arguments(&mut self, arguments: &[String]) {
        self.arguments = arguments.to_vec();
    }

    /// The positional arguments.
    pub fn arguments(&self) -> &[String] {
        &self.arguments
    }

    /// Index of a variable by name, case insensitively.
    fn find(&self, name: &str) -> Option<usize> {
        self.variables.iter().position(|variable| variable.name.eq_ignore_ascii_case(name))
    }

    /// Expand every `%NAME%` in `text`.
    ///
    /// A name that is not defined is left as it was written, which is what
    /// Windows does and what makes `ECHO %UNSET%` useful for showing the
    /// literal text.  `%%` produces a single `%`, and `%0` to `%9` are the
    /// positional arguments.
    pub fn expand(&self, text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut index = 0usize;

        while index < bytes.len() {
            if bytes[index] != b'%' {
                out.push(bytes[index] as char);
                index += 1;
                continue;
            }

            // `%%` is an escaped percent sign.
            if index + 1 < bytes.len() && bytes[index + 1] == b'%' {
                out.push('%');
                index += 2;
                continue;
            }

            // A single digit is a positional argument.
            if index + 1 < bytes.len() && bytes[index + 1].is_ascii_digit() {
                let position = (bytes[index + 1] - b'0') as usize;
                if let Some(argument) = self.arguments.get(position) {
                    out.push_str(argument);
                }
                index += 2;
                continue;
            }

            // `%NAME%`: find the closing percent sign.
            match text[index + 1..].find('%') {
                Some(offset) => {
                    let name = &text[index + 1..index + 1 + offset];
                    match self.get(name) {
                        Some(value) => out.push_str(value),
                        None => {
                            // Undefined: leave the text alone.
                            out.push('%');
                            out.push_str(name);
                            out.push('%');
                        }
                    }
                    index += offset + 2;
                }
                None => {
                    // No closing percent sign: a literal one.
                    out.push('%');
                    index += 1;
                }
            }
        }
        out
    }
}

impl Default for Environment {
    fn default() -> Self {
        Self::new()
    }
}
