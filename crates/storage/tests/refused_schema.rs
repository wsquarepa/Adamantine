//! Databases this build does not open, because an earlier version or a newer build wrote them:
//! refused by every way of opening them, and left as they were.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers: a failed setup step should panic at its call site"
)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::path::{Path, PathBuf};

use adamantine_core::crypto::{DerivedKey, SALT_LEN, derive_key};
use adamantine_storage::db::export::{ExportCancel, export_database};
use adamantine_storage::db::migrations::stamp::{stamp_newer_schema, stamp_older_schema};
use adamantine_storage::db::{CURRENT_VERSION, Database};
use adamantine_storage::error::{DbError, Result};
use rusqlite::{Connection, ErrorCode};

type Opener = fn(&Path, Option<&DerivedKey>) -> Result<()>;
type Stamp = fn(&Connection) -> rusqlite::Result<()>;
type Writer = fn(&Path, Option<&DerivedKey>, Stamp) -> PathBuf;

const OPENERS: [(&str, Opener); 6] = [
    ("open", |path, key| Database::open(path, key).map(drop)),
    ("open_current", |path, key| {
        Database::open_current(path, key).map(drop)
    }),
    ("open_for_reading", |path, key| {
        Database::open_for_reading(path, key).map(drop)
    }),
    ("open_read_only", |path, key| {
        Database::open_read_only(path, key).map(drop)
    }),
    ("open_read_only_allowing_older", |path, key| {
        Database::open_read_only_allowing_older(path, key).map(drop)
    }),
    ("export_database", |path, key| {
        let copies = tempfile::tempdir().unwrap();
        let copy = copies.path().join("copy.db");
        let exported = export_database(path, key, &copy, &ExportCancel::default());
        assert_eq!(fs::read_dir(copies.path()).unwrap().count(), 0);
        exported
    }),
];

const WRITERS: [(&str, Writer); 2] = [("closed", closed), ("killed", killed)];

fn write_ahead_log(database: &Path) -> PathBuf {
    database.with_extension("db-wal")
}

fn rollback_journal(database: &Path) -> PathBuf {
    database.with_extension("db-journal")
}

fn connect(path: &Path, key: Option<&DerivedKey>) -> Connection {
    let connection = Connection::open(path).unwrap();
    if let Some(key) = key {
        connection.execute_batch(&key.key_pragma()).unwrap();
    }
    connection
}

/// A database in `dir` that `stamp` marked, as its writer leaves it on a clean exit.
fn closed(dir: &Path, key: Option<&DerivedKey>, stamp: Stamp) -> PathBuf {
    let path = dir.join("data.db");
    drop(Database::open(&path, key).unwrap());
    stamp(&connect(&path, key)).unwrap();
    assert!(!write_ahead_log(&path).exists());
    path
}

/// A database in `dir` whose mark by `stamp` is still in its write-ahead log, as a writer that
/// was killed leaves it.
fn killed(dir: &Path, key: Option<&DerivedKey>, stamp: Stamp) -> PathBuf {
    let running_dir = tempfile::tempdir().unwrap();
    let running = running_dir.path().join("data.db");
    drop(Database::open(&running, key).unwrap());
    let connection = connect(&running, key);
    stamp(&connection).unwrap();
    let killed = dir.join("data.db");
    fs::copy(&running, &killed).unwrap();
    fs::copy(write_ahead_log(&running), write_ahead_log(&killed)).unwrap();
    killed
}

/// Replaces the database at `path`, which has no write-ahead log, with what a writer leaves that
/// was killed in the middle of a transaction of `stamp`: the change is in the file, and what was
/// there before is in the rollback journal.
fn interrupt(path: &Path, key: Option<&DerivedKey>, stamp: Stamp) {
    let running_dir = tempfile::tempdir().unwrap();
    let running = running_dir.path().join("data.db");
    fs::copy(path, &running).unwrap();
    let connection = connect(&running, key);
    connection
        .execute_batch("BEGIN; PRAGMA user_version = 1;")
        .unwrap();
    stamp(&connection).unwrap();
    connection.cache_flush().unwrap();
    fs::copy(&running, path).unwrap();
    fs::copy(rollback_journal(&running), rollback_journal(path)).unwrap();
}

/// Every file of `dir` with its permissions and bytes.
fn files(dir: &Path) -> BTreeMap<OsString, (Permissions, Vec<u8>)> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let permissions = entry.metadata().unwrap().permissions();
            (
                entry.file_name(),
                (permissions, fs::read(entry.path()).unwrap()),
            )
        })
        .collect()
}

/// Lets others read the file at `path`, which opening a database takes away.
#[cfg(unix)]
fn let_others_read(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    fs::set_permissions(path, Permissions::from_mode(0o644)).unwrap();
}

#[cfg(not(unix))]
fn let_others_read(_path: &Path) {}

/// Asserts that every way of opening a database `stamp` marked fails with `message` of its path,
/// and changes and leaves behind nothing.
fn assert_refused(stamp: Stamp, message: impl Fn(&Path) -> String) {
    let key = derive_key("a passkey", &[3; SALT_LEN]).unwrap();
    for (opener, open) in OPENERS {
        for (writer, write) in WRITERS {
            for key in [None, Some(&key)] {
                let case = format!("{opener}, {writer}, encrypted: {}", key.is_some());
                let dir = tempfile::tempdir().unwrap();
                let path = write(dir.path(), key, stamp);
                let_others_read(&path);
                let before = files(dir.path());

                let Err(error) = open(&path, key) else {
                    panic!("{case}: the database was opened");
                };

                assert_eq!(error.to_string(), message(&path), "{case}");
                let after = files(dir.path());
                assert_eq!(
                    after.keys().collect::<Vec<_>>(),
                    before.keys().collect::<Vec<_>>(),
                    "{case}"
                );
                assert!(after == before, "{case}: a file was changed");
            }
        }
    }
}

fn made_before_4_0_0(path: &Path) -> String {
    format!(
        "the database {} was made by a version before 4.0.0 and cannot be opened",
        path.display()
    )
}

#[test]
fn a_newer_schema_is_refused_and_left_as_it_was() {
    assert_refused(stamp_newer_schema, |path| {
        format!(
            "the database {} has schema version {}, newer than the {CURRENT_VERSION} this version \
             of the app knows; update the app to open it",
            path.display(),
            CURRENT_VERSION + 1
        )
    });
}

#[test]
fn an_older_schema_is_refused_and_left_as_it_was() {
    assert_refused(stamp_older_schema, made_before_4_0_0);
}

#[test]
fn a_database_with_tables_and_no_version_is_refused_as_older() {
    assert_refused(
        |connection| connection.execute_batch("DROP TABLE schema_version"),
        made_before_4_0_0,
    );
}

#[test]
fn a_database_that_cannot_be_read_is_left_as_it_was() {
    let [key, wrong_key] =
        ["a passkey", "a typo"].map(|passkey| derive_key(passkey, &[3; SALT_LEN]).unwrap());
    for (opener, open) in OPENERS {
        for (reason, key, tried, damaged, code) in [
            (
                "wrong key",
                Some(&key),
                Some(&wrong_key),
                0..0,
                ErrorCode::NotADatabase,
            ),
            ("damaged header", None, None, 0..16, ErrorCode::NotADatabase),
            (
                "damaged schema",
                None,
                None,
                100..4096,
                ErrorCode::DatabaseCorrupt,
            ),
        ] {
            let case = format!("{opener}, {reason}");
            let dir = tempfile::tempdir().unwrap();
            let path = killed(dir.path(), key, stamp_older_schema);
            let mut bytes = fs::read(&path).unwrap();
            bytes[damaged].fill(0);
            fs::write(&path, bytes).unwrap();
            let before = files(dir.path());

            let error = open(&path, tried).expect_err(&case);

            let DbError::Query { source, .. } = &error else {
                panic!("{case}: {error:?}");
            };
            assert_eq!(source.sqlite_error_code(), Some(code), "{case}");
            assert!(files(dir.path()) == before, "{case}: a file was changed");
        }
    }
}

#[test]
fn a_writer_judges_a_database_by_what_its_rollback_journal_restores() {
    let writers = &OPENERS[..2];
    let upgrade: Stamp =
        |connection| connection.execute_batch("UPDATE schema_version SET version = version + 1");
    let key = derive_key("a passkey", &[3; SALT_LEN]).unwrap();
    for (opener, open) in writers {
        for key in [None, Some(&key)] {
            for first_page_damaged in [false, true] {
                let interrupted = |committed, uncommitted| {
                    let dir = tempfile::tempdir().unwrap();
                    let path = closed(dir.path(), key, committed);
                    connect(&path, key)
                        .execute_batch("PRAGMA journal_mode = DELETE;")
                        .unwrap();
                    let_others_read(&path);
                    let before = files(dir.path());
                    interrupt(&path, key, uncommitted);
                    if first_page_damaged {
                        let mut bytes = fs::read(&path).unwrap();
                        bytes[..4096].fill(0);
                        fs::write(&path, bytes).unwrap();
                    }
                    (dir, path, before)
                };
                let case = format!(
                    "{opener}, encrypted: {}, first page damaged: {first_page_damaged}",
                    key.is_some()
                );

                let (_dir, current, _) = interrupted(|_| Ok(()), stamp_older_schema);
                open(&current, key).unwrap_or_else(|error| panic!("{case}: {error:?}"));

                let (dir, older, committed) = interrupted(stamp_older_schema, upgrade);
                let error = open(&older, key).expect_err(&case);
                assert!(
                    matches!(error, DbError::OlderDatabase(_)),
                    "{case}: {error:?}"
                );
                let mut restored = files(dir.path());
                if key.is_some() {
                    // SQLCipher encrypts the pages of a rollback journal anew.
                    for (name, (_, bytes)) in &mut restored {
                        bytes.clone_from(&committed[name].1);
                    }
                }
                assert!(restored == committed, "{case}: a file was changed");
            }
        }
    }
}

/// A database in `dir` whose file says it is older, by a transaction that never ended and that the
/// rollback journal beside it undoes.
fn interrupted(dir: &Path, key: Option<&DerivedKey>) -> PathBuf {
    let path = closed(dir, key, |_| Ok(()));
    connect(&path, key)
        .execute_batch("PRAGMA journal_mode = DELETE;")
        .unwrap();
    interrupt(&path, key, stamp_older_schema);
    path
}

#[test]
fn a_reader_says_who_can_undo_an_interrupted_change() {
    let readers = &OPENERS[2..];
    let key = derive_key("a passkey", &[3; SALT_LEN]).unwrap();
    for (opener, open) in readers {
        for key in [None, Some(&key)] {
            let case = format!("{opener}, encrypted: {}", key.is_some());
            let dir = tempfile::tempdir().unwrap();
            let path = interrupted(dir.path(), key);
            let before = files(dir.path());

            let error = open(&path, key).expect_err(&case);

            assert_eq!(
                error.to_string(),
                format!(
                    "a change to the database {} was interrupted, and a read-only command cannot \
                     undo it; run any writing admc command or open the desktop app once to repair \
                     it",
                    path.display()
                ),
                "{case}"
            );
            assert!(files(dir.path()) == before, "{case}: a file was changed");
        }
    }
}

#[test]
fn a_database_is_not_judged_past_a_rollback_journal_that_cannot_be_read() {
    for (opener, open) in OPENERS {
        let dir = tempfile::tempdir().unwrap();
        let path = interrupted(dir.path(), None);
        let journal = rollback_journal(&path);
        fs::remove_file(&journal).unwrap();
        fs::create_dir(&journal).unwrap();
        let before = fs::read(&path).unwrap();

        let error = open(&path, None).expect_err(opener);

        assert!(
            !matches!(error, DbError::OlderDatabase(_)),
            "{opener}: {error:?}"
        );
        assert!(fs::read(&path).unwrap() == before, "{opener}");
    }
}

#[test]
fn an_older_database_its_writer_still_has_open_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.db");
    drop(Database::open(&path, None).unwrap());
    let running = connect(&path, None);
    stamp_older_schema(&running).unwrap();

    for (opener, open) in OPENERS {
        let error = open(&path, None).expect_err(opener);

        assert!(
            matches!(error, DbError::OlderDatabase(_)),
            "{opener}: {error:?}"
        );
    }
}

#[test]
fn a_version_still_in_the_write_ahead_log_counts() {
    let dir = tempfile::tempdir().unwrap();
    let path = closed(dir.path(), None, stamp_older_schema);
    let running = connect(&path, None);
    running
        .execute("UPDATE schema_version SET version = version + 1", [])
        .unwrap();
    let killed_dir = tempfile::tempdir().unwrap();
    let killed = killed_dir.path().join("data.db");
    fs::copy(&path, &killed).unwrap();
    fs::copy(write_ahead_log(&path), write_ahead_log(&killed)).unwrap();

    Database::open(&killed, None).unwrap();
}

#[test]
fn a_database_that_holds_nothing_yet_is_created_only_through_open() {
    let key = derive_key("a passkey", &[3; SALT_LEN]).unwrap();
    let contents: [(&str, &str); 3] = [
        ("an empty file", ""),
        ("no tables", "PRAGMA journal_mode = WAL; VACUUM;"),
        (
            "an empty version table",
            "CREATE TABLE schema_version (version INTEGER NOT NULL);",
        ),
    ];
    for (content, sql) in contents {
        for key in [None, Some(&key)] {
            let case = format!("{content}, encrypted: {}", key.is_some());
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("data.db");
            fs::write(&path, b"").unwrap();
            connect(&path, key).execute_batch(sql).unwrap();

            let error = Database::open_for_reading(&path, key).err().expect(&case);
            assert!(
                matches!(error, DbError::SchemaOutdated { .. }),
                "{case}: {error:?}"
            );

            drop(Database::open(&path, key).unwrap_or_else(|error| panic!("{case}: {error:?}")));
            Database::open_for_reading(&path, key).unwrap();
        }
    }
}

#[test]
fn a_first_set_up_killed_at_any_point_can_be_started_again() {
    let key = derive_key("a passkey", &[3; SALT_LEN]).unwrap();
    for key in [None, Some(&key)] {
        let running_dir = tempfile::tempdir().unwrap();
        let running = running_dir.path().join("data.db");
        let _writer = Database::open(&running, key).unwrap();
        let log = fs::read(write_ahead_log(&running)).unwrap();
        for written in [0, 32, log.len() / 2, log.len() - 1, log.len()] {
            let case = format!(
                "{written} of {} bytes, encrypted: {}",
                log.len(),
                key.is_some()
            );
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("data.db");
            fs::copy(&running, &path).unwrap();
            fs::write(write_ahead_log(&path), &log[..written]).unwrap();

            let database = Database::open(&path, key).unwrap_or_else(|e| panic!("{case}: {e:?}"));

            assert_eq!(database.list_system_prompts().unwrap().len(), 2, "{case}");
        }
    }
}
