//! Set-up shared by the tests of the crates that turn `test-support` on.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Writes an executable `/bin/sh` script named `name` that runs `body` into `dir` and returns
/// its path.
///
/// A child process does the writing. Were this process to hold a writable descriptor to the
/// script, a test forking on another thread would inherit it, and executing the script would
/// fail with "Text file busy" until that fork had run its own program.
///
/// # Panics
///
/// When the script cannot be written.
#[track_caller]
#[expect(
    clippy::expect_used,
    reason = "a test whose script cannot be written fails"
)]
pub fn executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    let output = Command::new("/bin/sh")
        .args([
            "-c",
            r#"printf '#!/bin/sh\n%s\n' "$2" > "$1" && chmod 755 "$1""#,
            "sh",
        ])
        .arg(&path)
        .arg(body)
        .output()
        .expect("failed to run the script writer");
    assert!(
        output.status.success(),
        "could not write {}: {output:?}",
        path.display()
    );
    path
}
