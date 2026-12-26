//! Re-encrypting a database under another key: one key opens it afterwards, whatever goes wrong, and
//! the handle works under that key.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers: a failed setup step should panic at its call site"
)]

use std::path::{Path, PathBuf};

use adamantine_core::crypto::{DerivedKey, SALT_LEN, derive_key, with_suffix};
use adamantine_core::text::error_chain;
use adamantine_storage::db::Database;
use adamantine_storage::db::migrations::stamp::stamp_newer_schema;
use adamantine_storage::error::DbError;
use tempfile::TempDir;

fn keys() -> [DerivedKey; 2] {
    ["old", "new"].map(|passkey| derive_key(passkey, &[7; SALT_LEN]).unwrap())
}

/// Bytes in the table `pad`, more than SQLite caches of a database, so that a change of every page
/// does not fit there.
const PAD: usize = 4 << 20;

/// A closed database in `dir` under `key`, whose last pages belong to the table `pad`.
fn padded_database(dir: &Path, key: &DerivedKey) -> PathBuf {
    let path = dir.join("data.db");
    Database::open(&path, Some(key))
        .unwrap()
        .execute_batch(&format!(
            "CREATE TABLE pad(v); INSERT INTO pad VALUES (randomblob({PAD}));"
        ))
        .unwrap();
    path
}

/// Asserts that `database` writes what `key` opens.
fn assert_works_under(key: &DerivedKey, database: Database, path: &Path) {
    database
        .execute_batch("CREATE TABLE written_after(x); INSERT INTO written_after VALUES (1)")
        .unwrap();
    drop(database);
    let reopened = Database::open_current(path, Some(key)).unwrap();
    let written = reopened.execute_query("SELECT x FROM written_after");
    assert_eq!(written.unwrap().rows.len(), 1);
}

/// What the rekey of the database at `path` fails with, once the old key still works.
fn failure_that_keeps_the_old_key(path: &Path) -> DbError {
    let [old, new] = keys();
    let mut database = Database::open_current(path, Some(&old)).unwrap();

    let error = database.rekey(&old, &new).unwrap_err();

    assert_works_under(&old, database, path);
    error
}

#[test]
fn a_rekey_while_another_connection_writes_names_the_lock() {
    let dir = TempDir::new().unwrap();
    let [old, new] = keys();
    let path = dir.path().join("data.db");
    let mut database = Database::open(&path, Some(&old)).unwrap();
    database.execute_batch("PRAGMA busy_timeout = 0").unwrap();
    let writer = Database::open_current(&path, Some(&old)).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();

    let error = database.rekey(&old, &new).unwrap_err();

    drop(writer);
    assert_works_under(&old, database, &path);
    let said = error_chain(&error);
    assert!(said.contains("database is locked"), "{said}");
}

/// SQLCipher stops at a page that it cannot read, and reports success.
#[test]
fn a_rekey_that_sqlcipher_gives_up_is_reported() {
    let dir = TempDir::new().unwrap();
    let path = padded_database(dir.path(), &keys()[0]);
    let mut bytes = std::fs::read(&path).unwrap();
    let last_page = bytes.len() - 4096;
    bytes[last_page..].fill(0);
    std::fs::write(&path, bytes).unwrap();

    let error = failure_that_keeps_the_old_key(&path);

    assert!(
        matches!(error, DbError::RekeyUnconfirmed { .. }),
        "{error:?}"
    );
}

#[cfg(target_os = "linux")]
const FULL_DISK_DATABASE: &str = "ADAMANTINE_TEST_REKEY_ON_A_FULL_DISK";

/// A limit on the size of a file stands in for the full disk. It holds for a whole process, so the
/// rekey runs in one of its own.
#[cfg(target_os = "linux")]
#[test]
fn a_rekey_on_a_full_disk_names_the_failed_write() {
    if let Some(path) = std::env::var_os(FULL_DISK_DATABASE) {
        let error = failure_that_keeps_the_old_key(Path::new(&path));
        let said = error_chain(&error);
        assert!(said.contains("disk I/O error"), "{said}");
        return;
    }
    let dir = TempDir::new().unwrap();
    let path = padded_database(dir.path(), &keys()[0]);

    // In blocks of 512 bytes: half of what the write-ahead log needs.
    let run = std::process::Command::new("sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 4096; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "a_rekey_on_a_full_disk_names_the_failed_write"])
        .arg("--nocapture")
        .env(FULL_DISK_DATABASE, &path)
        .output()
        .unwrap();

    let said = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success() && said.contains("1 passed"),
        "{said}{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// The rollback journal, which a database with a write-ahead log has no use for, keeps the read-only
/// open that confirms the rekey from reading anything.
#[test]
fn a_rekey_whose_confirmation_fails_goes_on_under_the_key_that_opens_the_database() {
    let dir = TempDir::new().unwrap();
    let [old, new] = keys();
    let path = dir.path().join("data.db");
    let mut database = Database::open(&path, Some(&old)).unwrap();
    std::fs::write(with_suffix(&path, "-journal"), "not empty").unwrap();

    database.rekey(&old, &new).unwrap();

    assert_works_under(&new, database, &path);
}

/// A database that a newer version wrote opens with no key.
#[test]
fn a_rekey_after_which_neither_key_opens_the_database_says_so() {
    let dir = TempDir::new().unwrap();
    let [old, new] = keys();
    let path = dir.path().join("data.db");
    let mut database = Database::open(&path, Some(&old)).unwrap();
    let newer = rusqlite::Connection::open(&path).unwrap();
    newer.execute_batch(&old.key_pragma()).unwrap();
    stamp_newer_schema(&newer).unwrap();
    drop(newer);

    let error = database.rekey(&old, &new).unwrap_err();

    assert!(
        matches!(error, DbError::RekeyOutcomeUnknown { .. }),
        "{error:?}"
    );
}
