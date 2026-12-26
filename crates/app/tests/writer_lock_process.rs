//! Releasing the writer lock by exiting the process.

use std::fs;
use std::path::Path;
use std::process::Command;

use adamantine_app::writer_lock::WriterLock;

const CHILD_DATA_DIR: &str = "ADAMANTINE_WRITER_LOCK_TEST_CHILD_DATA_DIR";

#[test]
fn exiting_the_process_releases_the_writer_lock() {
    if let Some(data_dir) = std::env::var_os(CHILD_DATA_DIR) {
        let _guard = WriterLock::acquire(Path::new(&data_dir)).unwrap();
        std::process::exit(0);
    }

    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "exiting_the_process_releases_the_writer_lock"])
        .env(CHILD_DATA_DIR, dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let exited_pid: u32 = fs::read_to_string(dir.path().join(".lock.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_ne!(exited_pid, std::process::id());
    let _guard = WriterLock::acquire(dir.path()).unwrap();
}
