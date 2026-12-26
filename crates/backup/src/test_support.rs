//! Set-up and steps that the tests of this crate share.

#![expect(
    clippy::unwrap_used,
    reason = "test support: a failed step fails the test"
)]

use std::path::{Path, PathBuf};

use adamantine_core::config::BackupConfig;
use adamantine_core::crypto::{KeySet, derive_key_set, load_or_create_salt};
use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::index::load_index;
use crate::rekey::prepare_rekey;
use crate::restore::restore_to_point;
use crate::snapshot::create_snapshot;

/// The keys of `passkey` with the salt of `data_dir`, which is made if there is none.
#[track_caller]
pub fn key_set(data_dir: &Path, passkey: &str) -> KeySet {
    let salt = load_or_create_salt(&data_dir.join(".salt")).unwrap();
    derive_key_set(Zeroizing::new(passkey.to_owned()), &salt).unwrap()
}

/// Opens `database`, with the database key of `keys` when it is encrypted.
#[track_caller]
pub fn open_database(database: &Path, keys: Option<&KeySet>) -> Connection {
    let conn = Connection::open(database).unwrap();
    if let Some(keys) = keys {
        conn.execute_batch(&keys.db_key().key_pragma()).unwrap();
    }
    conn
}

/// Makes `dir/data.db`, a table `test` with the one row "initial", and returns its path.
#[track_caller]
pub fn setup_test_db(dir: &Path, keys: Option<&KeySet>) -> PathBuf {
    let database = dir.join("data.db");
    open_database(&database, keys)
        .execute_batch(
            "CREATE TABLE test (id INTEGER PRIMARY KEY, value TEXT);
             INSERT INTO test (value) VALUES ('initial');",
        )
        .unwrap();
    database
}

/// Adds a row to the table of [`setup_test_db`].
#[track_caller]
pub fn add_row(database: &Path, keys: Option<&KeySet>, value: &str) {
    open_database(database, keys)
        .execute("INSERT INTO test (value) VALUES (?1)", [value])
        .unwrap();
}

/// Re-keys the database of `data_dir` the way the app does, after `prepare_rekey`.
#[track_caller]
pub fn rekey_database(data_dir: &Path, old: &KeySet, new: &KeySet) {
    open_database(&data_dir.join("data.db"), Some(old))
        .execute_batch(&new.db_key().rekey_pragma())
        .unwrap();
}

/// Checks that `opening`, the keys of the passkey that opens the database of `data_dir`, can take
/// a backup, restore it and change the passkey, after which the next passkey can do so too.
#[track_caller]
pub fn assert_not_locked_out(data_dir: &Path, opening: &KeySet, state: &str) {
    #[track_caller]
    fn back_up_and_restore(data_dir: &Path, keys: &KeySet, state: &str) {
        // Continues the newest chain however small the database is, unless the chain is not usable.
        let continuing = BackupConfig {
            rebase_threshold_percent: u32::MAX,
            ..BackupConfig::default()
        };
        if let Err(error) = create_snapshot(data_dir, Some(keys), &continuing) {
            panic!("{state}: no backup: {error:?}");
        }
        let index = load_index(&data_dir.join("backups/index.json")).unwrap();
        let newest = &index.entries.last().unwrap().id;
        if let Err(error) = restore_to_point(data_dir, newest, Some(keys), None) {
            panic!("{state}: no restore: {error:?}");
        }
    }

    let next = key_set(data_dir, "the next passkey");
    back_up_and_restore(data_dir, opening, state);
    if let Err(error) = prepare_rekey(data_dir, opening, &next) {
        panic!("{state}: no passkey change: {error:?}");
    }
    rekey_database(data_dir, opening, &next);
    back_up_and_restore(data_dir, &next, state);
}
