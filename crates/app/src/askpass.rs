//! Obtaining a passkey from an external program, so a password manager can supply it.
//!
//! The program named by [`ASKPASS_ENV`] is run with no arguments and no stdin; the prompt to show
//! the user is in `ADAMANTINE_ASKPASS_PROMPT`. What it prints to stdout is the passkey.

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use thiserror::Error;
use zeroize::Zeroizing;

pub const ASKPASS_ENV: &str = "ADAMANTINE_ASKPASS";

const PROMPT_ENV: &str = "ADAMANTINE_ASKPASS_PROMPT";

pub const PASSKEY_PROMPT: &str = "Adamantine Chat passkey";
pub const ARCHIVED_PASSKEY_PROMPT: &str = "Adamantine Chat archived passkey";

/// The longest stderr, in characters, that an error carries.
const STDERR_LIMIT: usize = 400;

#[derive(Debug, Error)]
pub enum AskpassError {
    #[error("{} could not be run", .program.display())]
    Spawn {
        program: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{} failed ({status}){}", .program.display(), stderr_suffix(.stderr))]
    Failed {
        program: PathBuf,
        status: ExitStatus,
        stderr: String,
    },
    #[error("{} printed an empty passkey ({status}){}", .program.display(), stderr_suffix(.stderr))]
    Empty {
        program: PathBuf,
        status: ExitStatus,
        stderr: String,
    },
    #[error("{} printed output that is not valid UTF-8 ({status}){}", .program.display(), stderr_suffix(.stderr))]
    NotUtf8 {
        program: PathBuf,
        status: ExitStatus,
        stderr: String,
    },
}

fn stderr_suffix(stderr: &str) -> String {
    if stderr.is_empty() {
        String::new()
    } else {
        format!(": {stderr}")
    }
}

/// Reads [`ASKPASS_ENV`] from the process environment. An empty value counts as unset.
pub fn program_from_env() -> Option<PathBuf> {
    std::env::var_os(ASKPASS_ENV)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Runs `program` with `prompt` in `ADAMANTINE_ASKPASS_PROMPT` and returns what it printed to
/// stdout minus one trailing `\n` (and a `\r` before it). Everything else, spaces included, is the
/// passkey.
///
/// Blocks until the program exits, so call it off the UI thread. Errors with
/// [`AskpassError::Spawn`] when it cannot be started, [`AskpassError::Failed`] for a non-zero
/// exit, [`AskpassError::NotUtf8`] for output that is not UTF-8, and [`AskpassError::Empty`]
/// when nothing is left after the line ending is removed. The last three carry the exit status
/// and a trimmed, truncated copy of stderr.
pub fn run_askpass(program: &Path, prompt: &str) -> Result<Zeroizing<String>, AskpassError> {
    let mut command = Command::new(program);
    command.env(PROMPT_ENV, prompt).stdin(Stdio::null());
    #[cfg(windows)]
    open_no_console_window(&mut command);
    let output = command.output().map_err(|source| AskpassError::Spawn {
        program: program.to_path_buf(),
        source,
    })?;
    // Pipe reads may have grown the buffer by reallocation, leaving earlier copies of a partial
    // read behind unzeroed; only the final buffer is wiped.
    let stdout = Zeroizing::new(output.stdout);
    let status = output.status;
    let stderr = summarize_stderr(&output.stderr);
    if !status.success() {
        return Err(AskpassError::Failed {
            program: program.to_path_buf(),
            status,
            stderr,
        });
    }
    let Ok(text) = std::str::from_utf8(&stdout) else {
        return Err(AskpassError::NotUtf8 {
            program: program.to_path_buf(),
            status,
            stderr,
        });
    };
    let passkey = strip_one_line_ending(text);
    if passkey.is_empty() {
        return Err(AskpassError::Empty {
            program: program.to_path_buf(),
            status,
            stderr,
        });
    }
    Ok(Zeroizing::new(passkey.to_owned()))
}

/// Keeps Windows from opening a console window for `command` when this process has no console, as
/// the desktop app has none. A console this process does have, as `admc` does, stays shared with
/// `command`, which may ask the user there.
#[cfg(windows)]
fn open_no_console_window(command: &mut Command) {
    use std::os::windows::process::CommandExt as _;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    if crate::os_reauth::console_window().is_none() {
        command.creation_flags(CREATE_NO_WINDOW);
    }
}

fn strip_one_line_ending(text: &str) -> &str {
    match text.strip_suffix('\n') {
        Some(line) => line.strip_suffix('\r').unwrap_or(line),
        None => text,
    }
}

fn summarize_stderr(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let trimmed = text.trim();
    match trimmed.char_indices().nth(STDERR_LIMIT) {
        Some((cut, _)) => format!("{}...", &trimmed[..cut]),
        None => trimmed.to_owned(),
    }
}
