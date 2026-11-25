//! Batch files.
//!
//! A batch file is a text file of commands, one per line, that the shell runs as
//! if they had been typed.  `AUTOEXEC.BAT` is the batch file the shell runs at
//! startup, and it is the reason this exists: it is how a system is configured
//! without recompiling it.
//!
//! # The language
//!
//! The subset KOSMOS implements is the one that appears in real batch files:
//!
//! ```text
//! @ECHO OFF            stop echoing commands as they run
//! REM comment          a comment (:: works too)
//! ECHO text            print
//! GOTO label           jump
//! :label               a jump target
//! IF ... command       conditional execution
//! CALL file            run another batch file and come back
//! ```
//!
//! # Why a separate module
//!
//! The interpreter is a *reader* of the file and a *dispatcher* of lines; the
//! commands themselves belong to the shell.  Keeping the two apart means the
//! shell does not grow a second, line-oriented copy of everything it already
//! knows how to do.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::console;
use crate::files;

/// How deep `CALL` may nest.
///
/// A batch file that calls itself is a mistake, and a mistake should produce an
/// error rather than a stack overflow inside the kernel.
const MAX_DEPTH: usize = 8;

/// What running a batch file decided.
pub enum Outcome {
    /// The file ran to the end, or to an `EXIT`.
    Done {
        /// Exit code, when the file asked for one.
        exit_code: Option<i32>,
        /// Whether commands should still be echoed afterwards.
        echo: bool,
    },
    /// The file changed the current directory and the shell should notice.
    DirectoryChanged,
}

/// One parsed line of a batch file.
struct Line {
    /// Line number, for diagnostics.
    number: usize,
    /// The text, with leading whitespace removed.
    text: String,
}

/// Run a batch file.
///
/// `execute` is how the interpreter asks the shell to run one command; it
/// returns `Some(code)` when the command asked the shell to exit.
pub fn run(
    path: &str,
    echo: bool,
    execute: &mut dyn FnMut(&str) -> Option<i32>,
) -> Option<Outcome> {
    run_inner(path, echo, execute, 0)
}

fn run_inner(
    path: &str,
    mut echo: bool,
    execute: &mut dyn FnMut(&str) -> Option<i32>,
    depth: usize,
) -> Option<Outcome> {
    if depth > MAX_DEPTH {
        console::println("Batch file nesting is too deep.");
        return None;
    }

    let bytes = files::read(path)?;
    let text = decode(&bytes);
    let lines = parse(&text);
    let mut directory_changed = false;

    // A program counter rather than a `for` loop, because `GOTO` moves it.
    let mut index = 0usize;
    while index < lines.len() {
        let line = &lines[index];
        index += 1;

        let trimmed = line.text.trim();
        if trimmed.is_empty() {
            continue;
        }

        // A leading `@` suppresses the echo for this one line.
        let (suppress, body) = match trimmed.strip_prefix('@') {
            Some(rest) => (true, rest.trim()),
            None => (false, trimmed),
        };

        // Echo the command before running it, the way `cmd.exe` does, so that a
        // batch file's output shows what produced it.
        if echo && !suppress && !is_control(body) {
            console::println(&line.text);
        }

        let keyword = first_word(body).to_ascii_uppercase();
        match keyword.as_str() {
            "REM" | "::" => continue,
            ":" => continue,
            "ECHO" | "ECHO." => {
                if body.len() > 4 {
                    let argument = body[4..].trim();
                    if argument.eq_ignore_ascii_case("OFF") {
                        echo = false;
                    } else if argument.eq_ignore_ascii_case("ON") {
                        echo = true;
                    } else {
                        console::println(argument);
                    }
                } else {
                    console::println("");
                }
            }
            "GOTO" => {
                let label = body[4..].trim().trim_start_matches(':');
                match lines.iter().position(|candidate| is_label(&candidate.text, label)) {
                    Some(target) => index = target + 1,
                    None => {
                        console::println(&alloc::format!("The label {label} was not found."));
                        return Some(Outcome::Done { exit_code: None, echo });
                    }
                }
            }
            "IF" => {
                if let Some(command) = evaluate_if(body) {
                    if let Some(code) = execute(&command) {
                        return Some(Outcome::Done { exit_code: Some(code), echo });
                    }
                    directory_changed = true;
                }
            }
            "CALL" => {
                // `CALL` is a *call*: the nested file runs and this one carries
                // on afterwards.  Only an `EXIT` inside it ends the session, and
                // that is what the exit code reports.
                let target = body[4..].trim();
                if let Some(nested) = run_inner(target, echo, execute, depth + 1) {
                    match nested {
                        Outcome::Done { exit_code, echo: nested_echo } => {
                            echo = nested_echo;
                            if exit_code.is_some() {
                                return Some(Outcome::Done { exit_code, echo });
                            }
                        }
                        Outcome::DirectoryChanged => directory_changed = true,
                    }
                }
            }
            "EXIT" => {
                let code = body[4..].trim().parse::<i32>().unwrap_or(0);
                return Some(Outcome::Done { exit_code: Some(code), echo });
            }
            _ => {
                if let Some(code) = execute(body) {
                    return Some(Outcome::Done { exit_code: Some(code), echo });
                }
                directory_changed = true;
            }
        }
        let _ = line.number;
    }

    if directory_changed {
        Some(Outcome::DirectoryChanged)
    } else {
        Some(Outcome::Done { exit_code: None, echo })
    }
}

/// Whether a line is a label definition.
fn is_label(text: &str, label: &str) -> bool {
    let trimmed = text.trim();
    let Some(rest) = trimmed.strip_prefix(':') else {
        return false;
    };
    rest.trim().eq_ignore_ascii_case(label)
}

/// Keywords that are control flow rather than commands, so they are never echoed
/// as if they were about to run something.
fn is_control(text: &str) -> bool {
    matches!(
        first_word(text).to_ascii_uppercase().as_str(),
        "GOTO" | "IF" | "CALL" | ":" | "REM" | "::"
    )
}

/// The first whitespace separated word of a line.
fn first_word(text: &str) -> &str {
    text.split_whitespace().next().unwrap_or("")
}

/// Evaluate an `IF` and return the command to run, if the condition holds.
///
/// Two forms are supported, which are the ones batch files use:
///
/// ```text
/// IF EXIST file command
/// IF NOT EXIST file command
/// ```
///
/// String comparison (`IF "%1"=="x"`) needs environment variables, which KOSMOS
/// does not have yet, so it is not accepted rather than silently mis-evaluated.
fn evaluate_if(body: &str) -> Option<String> {
    let rest = body[2..].trim();
    let (negate, rest) = match rest.strip_prefix("NOT ") {
        Some(rest) => (true, rest.trim()),
        None => match rest.strip_prefix("not ") {
            Some(rest) => (true, rest.trim()),
            None => (false, rest),
        },
    };
    let upper = rest.to_ascii_uppercase();
    let Some(after) = upper.strip_prefix("EXIST ") else {
        return None;
    };
    // Recover the original spelling of the path: the upper case copy was only
    // used to find the keyword.
    let path = rest[rest.len() - after.len()..].trim();
    let (path, command) = split_path_and_command(path);
    let exists = files::exists(path) || files::is_directory(path);
    if exists != negate {
        Some(command.to_string())
    } else {
        None
    }
}

/// Split `path command` at the first space that ends an existing path.
///
/// A path may contain spaces, so the split cannot simply be at the first space.
/// Trying successively longer prefixes and keeping the first that exists is
/// cheap and handles every path a batch file is likely to name.
fn split_path_and_command(text: &str) -> (&str, &str) {
    let mut end = text.len();
    while let Some(space) = text[..end].rfind(' ') {
        let candidate = text[..space].trim_end();
        if files::exists(candidate) || files::is_directory(candidate) {
            return (candidate, text[space + 1..].trim());
        }
        end = space;
    }
    // No existing path: the whole thing is the path and there is nothing to run.
    (text.trim(), "")
}

/// Split a file into lines, dropping the terminator and any byte order mark.
fn parse(text: &str) -> Vec<Line> {
    text.lines()
        .enumerate()
        .map(|(index, line)| Line { number: index + 1, text: line.trim_end_matches('\r').to_string() })
        .collect()
}

/// Decode a batch file.
///
/// Batch files are ASCII in practice; anything that is not valid UTF-8 is
/// decoded as Latin-1 so a stray byte does not discard the whole file.
fn decode(bytes: &[u8]) -> String {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    match core::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => bytes.iter().map(|&byte| byte as char).collect(),
    }
}
