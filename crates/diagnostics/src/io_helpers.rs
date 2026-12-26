//! Creation of the diagnostics output files, readable by their owner alone.

use std::fs::{File, OpenOptions};
use std::path::Path;

pub(super) fn create_output_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}
