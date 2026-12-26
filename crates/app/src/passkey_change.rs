//! Changing the passkey of an encrypted data directory: re-keys the database and re-wraps the backup
//! chain, in an order that keeps the directory openable.
//!
//! The directory's salt is not replaced (3.x kept it too): keys are derived from the new
//! passkey and the existing salt, so `.salt` is never written here.
//!
//! Steps, and what a kill or a power cut after each one leaves:
//!
//! 1. Derive the new key set, and stop when a full backup would be left under the old passkey: its
//!    file is missing, or the index does not know it or that it is under that passkey. Stop too when
//!    a copy that an index rebuild left cannot be read ([`require_full_backups`]). Nothing is
//!    written; the old passkey opens everything.
//! 2. Take a backup point with the old key set, as `backup` asks (ADR-0024). If it fails the
//!    change stops there and the error is returned; nothing else was written.
//! 3. Write a journal naming both backup keys, then re-wrap each chain's key under the new one in
//!    its base file's header (the backup crate's [`prepare_rekey`]). The index keeps every key
//!    as it was. The old passkey opens the database, and the next backup operation puts the old
//!    wraps back from the index.
//! 4. Re-key the database (`PRAGMA rekey`, one SQLCipher write transaction). It either commits
//!    or leaves the old key in place, so the old passkey opens the directory until it commits,
//!    and only the new one from then on. If it fails the headers are put back and the error is
//!    returned. SQLCipher does not report every failure itself; `Database::rekey` confirms the
//!    new key and, when it cannot, reopens the lent connection with the key that opens the
//!    database. When neither does, as when the disk fails at that moment, either passkey may apply:
//!    the journal stays, and the next backup operation settles the backups under the right one.
//! 5. Take the new wraps from the headers into the index, and from there into the copies that index
//!    rebuilds left, and remove the journal (the backup crate's [`settle_rekey`]). Until that is
//!    done, the next backup operation does it.
//! 6. The caller goes on with the new keys, says that the passkey is changed, and only then deletes
//!    the remembered device ([`crate::remembered_device::forget`]) and clears
//!    `[unlock] remember_device` ([`crate::remembered_device::set_enabled`]), in this order. The
//!    credential store can wait for the user without a limit, and the salt stays, so nothing else
//!    marks the entry as one of the old keys. A kill before this leaves that entry, whose keys no
//!    longer open the database; the next launch reports it as stale and asks for the passkey.
//!
//! The safety copies that restores left keep the passkey they have. They are named beside the new
//! keys ([`PasskeyChange::safety_files`]) and not deleted, as they are kept until the next restore.
//!
//! Failures after step 4 are returned as [`CleanupFailure`]s beside the new keys, because the
//! passkey has changed by then and the caller needs the new key set to keep working.
//!
//! "The next backup operation" is any that opens the backup index for writing: the desktop app's
//! (right after unlock, on close, hourly, Back up now, or before the next passkey change) as well
//! as the command line's. It settles the change whichever of the steps it was stopped at, and a
//! kill while it does leaves it to the next one.
//!
//! The caller must hold the writer lock, must have no other connection to the database open
//! (a connection opened with the old key stops working at step 4, and one that is writing makes
//! step 4 fail).

use std::path::{Path, PathBuf};

use adamantine_backup::BackupError;
use adamantine_backup::kill_point;
use adamantine_backup::rekey::{prepare_rekey, require_full_backups, settle_rekey};
use adamantine_backup::restore::safety_files;
use adamantine_backup::snapshot::{Snapshot, create_snapshot};
use adamantine_core::config::BackupConfig;
use adamantine_core::crypto::{CryptoError, KeySet};
use adamantine_core::text::error_chain;
use adamantine_storage::DbError;
use adamantine_storage::db::Database;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::data_dir::{self, DataDirError, DataDirState};
use adamantine_core::crypto::derive_key_set;

#[derive(Debug, Error)]
pub enum PasskeyChangeError {
    #[error("The data directory is not encrypted, so it has no passkey to change")]
    NotEncrypted,
    #[error("The current passkey is wrong")]
    WrongCurrentPasskey,
    #[error("The new passkey is empty")]
    EmptyNewPasskey,
    #[error("The new passkey is the same as the current one")]
    UnchangedPasskey,
    #[error(transparent)]
    Directory(#[from] DataDirError),
    #[error("Failed to derive the encryption keys")]
    KeyDerivation(#[source] CryptoError),
    #[error("The backup taken before changing the passkey failed, so nothing was changed")]
    Backup(#[source] Box<BackupError>),
    #[error("The backups could not be re-wrapped, so nothing was changed")]
    BackupRewrap(#[source] Box<BackupError>),
    #[error("The database could not be re-keyed, so the old passkey still applies")]
    DatabaseRekey {
        #[source]
        source: DbError,
    },
    #[error(
        "The database did not open after the passkey change, so either passkey may apply. Restart \
         the app and try the new passkey first, then the old one"
    )]
    OutcomeUnknown {
        #[source]
        source: DbError,
    },
}

/// Something that could not be tidied up after the passkey had already changed.
#[derive(Debug, Error)]
pub enum CleanupFailure {
    #[error(
        "The backups are not all moved to the new passkey yet. Each backup first tries again, and is \
         taken only when that works"
    )]
    BackupsUnsettled(#[source] BackupError),
    #[error("A safety copy that a restore left may still open with the old passkey")]
    SafetyCopiesUnknown(#[source] BackupError),
}

/// A passkey that has been changed.
pub struct PasskeyChange {
    /// The key set derived from the new passkey; the open session must use it from now on.
    pub keys: KeySet,
    /// The backup taken before the change.
    pub backup: Snapshot,
    /// The files of the safety copies that restores left. The change leaves them as they are, so each
    /// opens with the passkey it had when it was made, which can be an earlier one than the old one,
    /// or with none.
    pub safety_files: Vec<PathBuf>,
    pub cleanup_failures: Vec<CleanupFailure>,
}

/// Checks that `typed` is the passkey the open directory was unlocked with, by deriving its keys
/// from the directory's salt and comparing them with `current`. Slow (Argon2): call it off the
/// UI thread.
///
/// Errors with [`PasskeyChangeError::NotEncrypted`] for a directory without a passkey and
/// [`PasskeyChangeError::WrongCurrentPasskey`] when the keys differ.
pub fn verify_current_passkey(
    path: &Path,
    current: &KeySet,
    typed: Zeroizing<String>,
) -> Result<(), PasskeyChangeError> {
    let derived = derive_for_directory(path, typed)?;
    if derived.to_bytes() == current.to_bytes() {
        Ok(())
    } else {
        Err(PasskeyChangeError::WrongCurrentPasskey)
    }
}

fn derive_for_directory(
    path: &Path,
    passkey: Zeroizing<String>,
) -> Result<KeySet, PasskeyChangeError> {
    if data_dir::classify(path)? != DataDirState::Encrypted {
        return Err(PasskeyChangeError::NotEncrypted);
    }
    let salt = data_dir::read_salt(path)?;
    derive_key_set(passkey, &salt).map_err(PasskeyChangeError::KeyDerivation)
}

/// Changes the passkey of the encrypted directory `path`, whose open database is `db` and whose
/// keys are `current`, to `new_passkey`, in the order described in the module documentation.
/// The backup point taken first, whatever `backup.enabled` says, thins the points as the
/// retention settings of `backup` ask. Slow (Argon2, and a read of the whole database): call it off
/// the UI thread.
///
/// Errors with [`PasskeyChangeError::NotEncrypted`], [`PasskeyChangeError::EmptyNewPasskey`],
/// [`PasskeyChangeError::UnchangedPasskey`], [`PasskeyChangeError::Backup`],
/// [`PasskeyChangeError::BackupRewrap`] and
/// [`PasskeyChangeError::DatabaseRekey`]; in each case the old passkey still opens the
/// directory. Errors with [`PasskeyChangeError::OutcomeUnknown`] when no key opened the database
/// after the re-key; `db` then reaches no database and must not be used.
pub fn change_passkey(
    path: &Path,
    db: &mut Database,
    current: &KeySet,
    new_passkey: Zeroizing<String>,
    backup: &BackupConfig,
) -> Result<PasskeyChange, PasskeyChangeError> {
    if new_passkey.is_empty() {
        return Err(PasskeyChangeError::EmptyNewPasskey);
    }
    let new_keys = derive_for_directory(path, new_passkey)?;
    if new_keys.to_bytes() == current.to_bytes() {
        return Err(PasskeyChangeError::UnchangedPasskey);
    }

    require_full_backups(path, current)
        .map_err(|source| PasskeyChangeError::BackupRewrap(Box::new(source)))?;
    let backup = create_snapshot(path, Some(current), backup)
        .map_err(|source| PasskeyChangeError::Backup(Box::new(source)))?;
    if let Err(source) = prepare_rekey(path, current, &new_keys) {
        undo_rewrap(path, current);
        return Err(PasskeyChangeError::BackupRewrap(Box::new(source)));
    }
    if let Err(source) = db.rekey(current.db_key(), new_keys.db_key()) {
        undo_rewrap(path, current);
        return Err(match source {
            source @ DbError::RekeyOutcomeUnknown { .. } => {
                PasskeyChangeError::OutcomeUnknown { source }
            }
            source => PasskeyChangeError::DatabaseRekey { source },
        });
    }
    kill_point::reached("database");

    let mut cleanup_failures = Vec::new();
    if let Err(error) = settle_rekey(path, Some(&new_keys)) {
        cleanup_failures.push(CleanupFailure::BackupsUnsettled(error));
    }
    let safety_files = safety_files(path).unwrap_or_else(|error| {
        cleanup_failures.push(CleanupFailure::SafetyCopiesUnknown(error));
        Vec::new()
    });
    Ok(PasskeyChange {
        keys: new_keys,
        backup,
        safety_files,
        cleanup_failures,
    })
}

/// Puts the backup chains back under `current`, unless the database does not open with it. A
/// failure is logged, not raised: the caller is already reporting why the change failed, and the
/// next backup operation finishes this from the journal, with whichever passkey opens the
/// database.
fn undo_rewrap(path: &Path, current: &KeySet) {
    if let Err(error) = settle_rekey(path, Some(current)) {
        tracing::error!(error = %error_chain(&error), path = %path.display(), "passkey_change.rollback");
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::path::{Path, PathBuf};

    use adamantine_backup::crypto::{compute_kek_fingerprint, unwrap_dek};
    use adamantine_backup::index::{
        BackupEntry, BackupIndex, KeyStatus, chain_root, key_status, load_index, save_index,
    };
    use adamantine_backup::kill_point::recording::{State, states_during};
    use adamantine_backup::rekey::journal_path;
    use adamantine_backup::snapshot::{create_snapshot, rebuild_index};
    use adamantine_backup::verify::verify_chain;
    use adamantine_core::config::BackupConfig;
    use adamantine_core::crypto::KeySet;
    use adamantine_core::text::error_chain;

    use super::{CleanupFailure, PasskeyChangeError, change_passkey, verify_current_passkey};
    use crate::backup_points::list_backup_points;
    use crate::backup_rebuild::{Rebuild, rebuild_backup_index};
    use crate::backup_restore::restore_backup;
    use crate::data_dir::{self, UnlockError, set_up_passkey, set_up_plaintext};
    use crate::operation_progress::OperationProgress;
    use adamantine_storage::db::Database;
    use adamantine_storage::db::migrations::stamp::stamp_newer_schema;

    const OLD: &str = "correct horse battery staple";
    const NEW: &str = "a different passkey entirely";
    const BACKUP: BackupConfig = BackupConfig {
        enabled: true,
        keep_all_days: 7,
        keep_daily_days: 30,
        keep_weekly_days: 90,
        rebase_threshold_percent: 50,
        rebase_hard_ceiling: 10,
    };

    fn passkey(text: &str) -> zeroize::Zeroizing<String> {
        zeroize::Zeroizing::new(text.to_owned())
    }

    fn encrypted_dir() -> (tempfile::TempDir, Database, super::KeySet) {
        let dir = tempfile::tempdir().unwrap();
        let (database, keys) = set_up_passkey(dir.path(), passkey(OLD)).unwrap();
        (dir, database, keys)
    }

    #[test]
    fn existing_backups_open_with_the_new_keys_and_no_longer_with_the_old() {
        let (dir, mut db, keys) = encrypted_dir();
        create_snapshot(dir.path(), Some(&keys), &BackupConfig::default()).unwrap();

        let changed = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP).unwrap();

        let with_new = verify_chain(dir.path(), Some(&changed.keys), None, true).unwrap();
        // The earlier point and the one taken before the change.
        assert_eq!(with_new.checked_count, 2);
        assert!(with_new.errors.is_empty(), "{:?}", with_new.errors);
        let with_old = verify_chain(dir.path(), Some(&keys), None, true).unwrap();
        assert!(!with_old.errors.is_empty());
    }

    #[test]
    fn an_empty_or_unchanged_new_passkey_is_refused_and_the_old_one_still_works() {
        let (dir, mut db, keys) = encrypted_dir();

        assert!(matches!(
            change_passkey(dir.path(), &mut db, &keys, passkey(""), &BACKUP),
            Err(PasskeyChangeError::EmptyNewPasskey)
        ));
        assert!(matches!(
            change_passkey(dir.path(), &mut db, &keys, passkey(OLD), &BACKUP),
            Err(PasskeyChangeError::UnchangedPasskey)
        ));
        drop(db);
        assert!(data_dir::unlock(dir.path(), passkey(OLD)).is_ok());
    }

    #[test]
    fn a_failed_rekey_leaves_the_old_passkey_opening_the_database_and_the_backups() {
        let (dir, mut db, keys) = encrypted_dir();
        create_snapshot(dir.path(), Some(&keys), &BackupConfig::default()).unwrap();
        db.execute_batch("PRAGMA busy_timeout = 0").unwrap();
        let writer =
            Database::open_current(&dir.path().join("data.db"), Some(keys.db_key())).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();

        let error = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP)
            .err()
            .expect("a database another connection is writing cannot be re-keyed");

        assert!(
            matches!(error, PasskeyChangeError::DatabaseRekey { .. }),
            "{error}"
        );
        drop(writer);
        // The lent connection is still usable, and what it writes is under the old key.
        db.execute_batch("CREATE TABLE written_after(x)").unwrap();
        drop(db);
        assert!(data_dir::unlock(dir.path(), passkey(OLD)).is_ok());
        assert!(matches!(
            data_dir::unlock(dir.path(), passkey(NEW)),
            Err(UnlockError::WrongPasskey)
        ));
        let backups = verify_chain(dir.path(), Some(&keys), None, true).unwrap();
        // The earlier point and the one taken before the change.
        assert_eq!(backups.checked_count, 2);
        assert!(backups.errors.is_empty(), "{:?}", backups.errors);
    }

    #[test]
    fn a_rewrap_that_fails_at_the_second_chain_puts_the_first_back() {
        let (dir, mut db, keys) = encrypted_dir();
        let config = BackupConfig {
            rebase_hard_ceiling: 0,
            ..BACKUP
        };
        for table in ["one", "two"] {
            db.execute_batch(&format!("CREATE TABLE {table}(x)"))
                .unwrap();
            create_snapshot(dir.path(), Some(&keys), &config).unwrap();
        }
        // Its file can be read, but the name of the temporary file of a write is too long.
        let backups = dir.path().join("backups");
        let mut index = load_index(&backups.join("index.json")).unwrap();
        let [_, second] = index.entries.as_mut_slice() else {
            panic!("two full backups: {index:?}");
        };
        let long = format!("{}-base.bak", "x".repeat(220));
        std::fs::rename(backups.join(&second.filename), backups.join(&long)).unwrap();
        second.filename = long;
        save_index(&backups.join("index.json"), &index).unwrap();

        let (error, states) = states_during(dir.path(), || {
            change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP)
                .err()
                .expect("the second chain cannot be re-wrapped")
        });

        assert!(
            matches!(error, PasskeyChangeError::BackupRewrap(_)),
            "{error}"
        );
        assert!(
            changes(&states).ends_with(&[
                "journal",
                "base header",
                "base header",
                "journal removed"
            ]),
            "one chain is re-wrapped and put back"
        );
        assert!(!journal_path(&backups).exists());
        let verified = verify_chain(dir.path(), Some(&keys), None, true).unwrap();
        // The two chains and the point taken before the change.
        assert_eq!(verified.checked_count, 3);
        assert_eq!(verified.errors, Vec::<String>::new());
        drop(db);
        assert!(data_dir::unlock(dir.path(), passkey(OLD)).is_ok());
    }

    #[test]
    fn a_database_that_opens_with_neither_key_afterwards_is_not_said_to_keep_the_old_passkey() {
        let (dir, mut db, keys) = encrypted_dir();
        // No version of the app opens a database of a newer one, whatever the key.
        let newer = rusqlite::Connection::open(dir.path().join("data.db")).unwrap();
        newer.execute_batch(&keys.db_key().key_pragma()).unwrap();
        stamp_newer_schema(&newer).unwrap();
        drop(newer);

        let error = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP)
            .err()
            .expect("the database opens with neither key");

        assert!(
            matches!(error, PasskeyChangeError::OutcomeUnknown { .. }),
            "{error}"
        );
    }

    /// What a kill leaves, after the change it is named for, of a passkey change over two chains
    /// with a diff each, the last of which is the point taken before the change. An index rebuild
    /// left a copy of the index that lists the other three.
    struct Stop {
        after: &'static str,
        opens_with: &'static str,
        points: usize,
        /// The changes the next backup operation makes on disk to settle it.
        recovery: &'static [&'static str],
    }

    const STOPS: [Stop; 9] = {
        const fn stop(
            after: &'static str,
            opens_with: &'static str,
            points: usize,
            recovery: &'static [&'static str],
        ) -> Stop {
            Stop {
                after,
                opens_with,
                points,
                recovery,
            }
        }
        const HEADER: &str = "base header";
        const COPY: &str = "index copy";
        const DONE: &str = "journal removed";
        [
            stop("backup point file", OLD, 3, &[]),
            stop("backup point index", OLD, 4, &[]),
            stop("journal", OLD, 4, &[DONE]),
            stop(HEADER, OLD, 4, &[HEADER, DONE]),
            stop(HEADER, OLD, 4, &[HEADER, HEADER, DONE]),
            stop("database", NEW, 4, &["index", COPY, DONE]),
            stop("index", NEW, 4, &[COPY, DONE]),
            stop(COPY, NEW, 4, &[DONE]),
            stop(DONE, NEW, 4, &[]),
        ]
    };

    /// Checks that only the passkey `stop` names opens `dir`, and that every backup point is
    /// listed, verifies and restores with it. Returns the changes made on disk to get there,
    /// with what a kill after each of them would leave.
    fn assert_recovers(dir: &Path, stop: &Stop, state: &str) -> Vec<State> {
        // A kill in the middle of an atomic write leaves its temporary file.
        let torn_write = dir.join("backups/.index.json.00000000.tmp");
        std::fs::write(torn_write, "{ \"version\": ").unwrap();
        let other = if stop.opens_with == OLD { NEW } else { OLD };
        assert!(
            matches!(
                data_dir::unlock(dir, passkey(other)),
                Err(UnlockError::WrongPasskey)
            ),
            "{state}: the other passkey opens the database"
        );
        let (_, keys) = data_dir::unlock(dir, passkey(stop.opens_with))
            .unwrap_or_else(|error| panic!("{state}: {error:?}"));

        let (points, recovery) =
            states_during(dir, || list_backup_points(dir, Some(&keys)).unwrap());

        assert_eq!(points.len(), stop.points, "{state}");
        assert!(
            points
                .iter()
                .all(|point| point.key_status == KeyStatus::Current),
            "{state}: {points:?}"
        );
        assert!(!journal_path(&dir.join("backups")).exists(), "{state}");
        for (path, copy) in index_copies(dir) {
            let current = compute_kek_fingerprint(keys.backup_key());
            let is_current =
                |entry| key_status(chain_root(&copy, entry), Some(&current)) == KeyStatus::Current;
            assert!(copy.entries.iter().all(is_current), "{state}: {path:?}");
        }
        // The hash of each file, and the content each chain replays to.
        let verified = verify_chain(dir, Some(&keys), None, true).unwrap();
        assert_eq!(verified.errors, Vec::<String>::new(), "{state}");
        for point in &points {
            restore_backup(dir, &point.id, Some(&keys), None)
                .unwrap_or_else(|error| panic!("{state}: {error:?}"));
            assert!(
                data_dir::unlock_with_keys(dir, keys.clone()).is_ok(),
                "{state}: {point:?}"
            );
        }
        assert_not_locked_out(dir, &keys, state);
        recovery
    }

    /// Checks that the passkey of `keys` can take a backup, restore it and change the passkey.
    fn assert_not_locked_out(dir: &Path, keys: &KeySet, state: &str) {
        let back_up_and_restore = |keys: &KeySet| {
            create_snapshot(dir, Some(keys), &BACKUP)
                .unwrap_or_else(|error| panic!("{state}: no backup: {error:?}"));
            let newest = &list_backup_points(dir, Some(keys)).unwrap()[0];
            restore_backup(dir, &newest.id, Some(keys), None)
                .unwrap_or_else(|error| panic!("{state}: no restore: {error:?}"));
        };
        back_up_and_restore(keys);
        let mut db = Database::open(&dir.join("data.db"), Some(keys.db_key())).unwrap();
        let next = change_passkey(dir, &mut db, keys, passkey("the next one"), &BACKUP)
            .unwrap_or_else(|error| panic!("{state}: no passkey change: {error:?}"));
        assert!(next.cleanup_failures.is_empty(), "{state}");
        drop(db);
        back_up_and_restore(&next.keys);
    }

    /// The copies of earlier indexes that rebuilds left in `dir`, with their paths.
    fn index_copies(dir: &Path) -> Vec<(PathBuf, BackupIndex)> {
        files(&dir.join("backups"))
            .into_iter()
            .map(|(path, _)| path)
            .filter(|path| {
                let name = path.file_name().unwrap().to_string_lossy();
                name.starts_with("index.json.") && name.ends_with(".bak")
            })
            .map(|path| (path.clone(), load_index(&path).unwrap()))
            .collect()
    }

    #[test]
    fn a_copy_of_the_index_moves_to_the_new_passkey_and_keeps_the_keys_of_other_chains() {
        let (dir, mut db, old) = encrypted_dir();
        create_snapshot(dir.path(), Some(&old), &BACKUP).unwrap();
        let backups = dir.path().join("backups");
        rebuild_and_save(dir.path(), &old);
        let (path, mut copy) = index_copies(dir.path()).remove(0);
        // A chain whose files were moved away, so that the index does not list it any more.
        copy.entries.push(BackupEntry {
            id: "20200101T000000.000Z".to_owned(),
            ..copy.entries[0].clone()
        });
        save_index(&path, &copy).unwrap();
        let damaged = backups.join("index.json.20200101T000000.000Z.bak");
        std::fs::write(&damaged, "damaged").unwrap();
        let wrap_opens_with = |entry: &BackupEntry, keys: &KeySet| {
            unwrap_dek(entry.wrapped_dek.as_ref().unwrap(), keys.backup_key()).is_ok()
        };

        let changed = change_passkey(dir.path(), &mut db, &old, passkey(NEW), &BACKUP).unwrap();

        assert!(changed.cleanup_failures.is_empty());
        let copy = load_index(&path).unwrap();
        let [listed, elsewhere] = copy.entries.as_slice() else {
            panic!("{copy:?}");
        };
        assert!(wrap_opens_with(listed, &changed.keys) && !wrap_opens_with(listed, &old));
        assert!(wrap_opens_with(elsewhere, &old), "its only key is kept");
        assert_eq!(std::fs::read(&damaged).unwrap(), b"damaged");
    }

    fn changes(states: &[State]) -> Vec<&'static str> {
        states.iter().map(|state| state.change).collect()
    }

    #[test]
    fn a_kill_after_any_step_leaves_one_passkey_that_opens_the_database_and_every_backup() {
        let (dir, mut db, old) = encrypted_dir();
        let config = BackupConfig {
            rebase_hard_ceiling: 1,
            ..BACKUP
        };
        for table in ["one", "two", "three"] {
            db.execute_batch(&format!("CREATE TABLE {table}(x)"))
                .unwrap();
            create_snapshot(dir.path(), Some(&old), &config).unwrap();
        }
        rebuild_and_save(dir.path(), &old);
        assert_eq!(index_copies(dir.path()).len(), 1);

        let (changed, states) = states_during(dir.path(), || {
            change_passkey(dir.path(), &mut db, &old, passkey(NEW), &config)
        });

        assert!(changed.unwrap().cleanup_failures.is_empty());
        assert_eq!(changes(&states), STOPS.map(|stop| stop.after));
        for (stop, state) in STOPS.iter().zip(&states) {
            let recovery = assert_recovers(state.dir.path(), stop, stop.after);
            assert_eq!(changes(&recovery), stop.recovery, "after {}", stop.after);
            for again in recovery {
                let state = format!("{}, then recovery up to {}", stop.after, again.change);
                assert_recovers(again.dir.path(), stop, &state);
            }
        }
    }

    #[test]
    fn a_kill_in_the_middle_of_the_database_rekey_leaves_the_old_passkey() {
        let (dir, mut db, old) = encrypted_dir();
        let (_, states) = states_during(dir.path(), || {
            change_passkey(dir.path(), &mut db, &old, passkey(NEW), &BACKUP).unwrap()
        });
        let rekeyed = states
            .iter()
            .find(|state| state.change == "database")
            .unwrap();
        // The rekey is one transaction, which counts only once its last frame is whole.
        let wal = File::options()
            .write(true)
            .open(rekeyed.dir.path().join("data.db-wal"))
            .unwrap();
        wal.set_len(wal.metadata().unwrap().len() - 1).unwrap();
        drop(wal);

        let stop = Stop {
            after: "database",
            opens_with: OLD,
            points: 1,
            recovery: &["base header", "journal removed"],
        };
        let recovery = assert_recovers(rekeyed.dir.path(), &stop, "torn rekey");
        assert_eq!(changes(&recovery), stop.recovery);
    }

    #[test]
    fn a_failed_backup_aborts_the_change_and_the_old_passkey_still_applies() {
        let (dir, mut db, keys) = encrypted_dir();
        // A file where the backups directory belongs cannot hold backup points.
        std::fs::write(dir.path().join("backups"), "").unwrap();

        let error = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP)
            .err()
            .expect("the change is aborted");

        assert!(matches!(error, PasskeyChangeError::Backup(_)), "{error}");
        assert!(
            error_chain(&error).starts_with(
                "The backup taken before changing the passkey failed, so nothing was changed: "
            ),
            "{error}"
        );
        drop(db);
        assert!(data_dir::unlock(dir.path(), passkey(OLD)).is_ok());
    }

    /// The files of `dir` and what they hold; a folder in place of a file holds nothing.
    fn files(dir: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .map(|path| (path.clone(), std::fs::read(path).ok()))
            .collect();
        files.sort();
        files
    }

    #[test]
    fn a_missing_full_backup_stops_the_change_before_it_writes_until_the_index_is_rebuilt() {
        let (dir, mut db, keys) = encrypted_dir();
        create_snapshot(dir.path(), Some(&keys), &BACKUP).unwrap();
        let backups = dir.path().join("backups");
        let index = load_index(&backups.join("index.json")).unwrap();
        let full = backups.join(&index.entries[0].filename);
        std::fs::remove_file(&full).unwrap();
        let before = files(&backups);

        let error = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP)
            .err()
            .expect("the full backup is missing");

        assert!(files(&backups) == before, "the backups are as they were");
        assert_eq!(
            error_chain(&error),
            format!(
                "The backups could not be re-wrapped, so nothing was changed: the full backup {} \
                 is missing; put it back, or use Rebuild index (`admc recover rebuild-index`) to \
                 go on without it, then try again",
                full.display()
            )
        );

        rebuild_and_save(dir.path(), &keys);
        change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP).unwrap();
    }

    /// Rebuilds the backup index of `dir` with `keys` and saves it.
    fn rebuild_and_save(dir: &Path, keys: &KeySet) {
        let progress = OperationProgress::default();
        let Rebuild::Ready(rebuilt) = rebuild_backup_index(dir, Some(keys), &progress).unwrap()
        else {
            panic!("the rebuild was not cancelled");
        };
        rebuilt.save().unwrap();
    }

    #[test]
    fn a_full_backup_the_index_does_not_list_stops_the_change_until_the_index_is_rebuilt() {
        let (dir, mut db, keys) = encrypted_dir();
        create_snapshot(dir.path(), Some(&keys), &BACKUP).unwrap();
        let backups = dir.path().join("backups");
        let index = backups.join("index.json");
        let lost = load_index(&index).unwrap().entries.remove(0);
        // The index was lost, then one of another chain took its place, or none.
        for with_another_chain in [false, true] {
            let mut other = BackupIndex::new();
            if with_another_chain {
                other.entries.push(BackupEntry {
                    id: "another".to_owned(),
                    encrypted: false,
                    kek_fingerprint: None,
                    ..lost.clone()
                });
                save_index(&index, &other).unwrap();
            } else {
                std::fs::remove_file(&index).unwrap();
            }
            let before = files(&backups);

            let error = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP)
                .err()
                .expect("the full backup is not listed");

            assert!(files(&backups) == before, "the backups are as they were");
            assert_eq!(
                error_chain(&error),
                format!(
                    "The backups could not be re-wrapped, so nothing was changed: the full backup \
                     {} is not in the backup index; use Rebuild index (`admc recover \
                     rebuild-index`), then try again",
                    backups.join(&lost.filename).display()
                )
            );
        }

        rebuild_and_save(dir.path(), &keys);
        let changed = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP).unwrap();
        let points = list_backup_points(dir.path(), Some(&changed.keys)).unwrap();
        assert!(
            points
                .iter()
                .all(|point| point.key_status == KeyStatus::Current),
            "{points:?}"
        );
    }

    #[test]
    fn a_full_backup_the_index_wrongly_calls_one_of_an_earlier_passkey_stops_the_change() {
        let (dir, mut db, keys) = encrypted_dir();
        create_snapshot(dir.path(), Some(&keys), &BACKUP).unwrap();
        db.execute_batch("CREATE TABLE second(x)").unwrap();
        create_snapshot(dir.path(), Some(&keys), &BACKUP).unwrap();
        let backups = dir.path().join("backups");
        // What a rebuild under another passkey makes of the index.
        let another = super::derive_for_directory(dir.path(), passkey("another")).unwrap();
        std::fs::remove_file(backups.join("index.json")).unwrap();
        let (index, _) = rebuild_index(dir.path(), Some(&another)).unwrap();
        save_index(&backups.join("index.json"), &index).unwrap();
        let before = files(&backups);

        let error = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP)
            .err()
            .expect("the current passkey opens the full backup");

        assert!(files(&backups) == before, "the backups are as they were");
        assert_eq!(
            error_chain(&error),
            format!(
                "The backups could not be re-wrapped, so nothing was changed: the current passkey \
                 opens the full backup {}, but the backup index does not say so; use Rebuild index \
                 (`admc recover rebuild-index`), then try again",
                index.entries[0].id
            )
        );
        rebuild_and_save(dir.path(), &keys);
        let changed = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP).unwrap();
        drop(db);
        for entry in &index.entries {
            restore_backup(dir.path(), &entry.id, Some(&changed.keys), None).unwrap();
        }
    }

    #[test]
    fn a_damaged_full_backup_that_a_rebuild_left_out_does_not_stop_the_change() {
        let (dir, mut db, keys) = encrypted_dir();
        create_snapshot(dir.path(), Some(&keys), &BACKUP).unwrap();
        let backups = dir.path().join("backups");
        let index = load_index(&backups.join("index.json")).unwrap();
        let full = backups.join(&index.entries[0].filename);
        let mut damaged = std::fs::read(&full).unwrap();
        *damaged.last_mut().unwrap() ^= 1;
        std::fs::write(&full, damaged).unwrap();
        rebuild_and_save(dir.path(), &keys);
        let rebuilt = load_index(&backups.join("index.json")).unwrap();
        assert_eq!(rebuilt.unusable, [index.entries[0].id.as_str()]);

        let changed = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP).unwrap();

        assert!(changed.cleanup_failures.is_empty());
    }

    #[test]
    fn a_full_backup_that_is_there_and_cannot_be_read_is_not_called_missing() {
        let (dir, mut db, keys) = encrypted_dir();
        create_snapshot(dir.path(), Some(&keys), &BACKUP).unwrap();
        let backups = dir.path().join("backups");
        let index = load_index(&backups.join("index.json")).unwrap();
        let full = backups.join(&index.entries[0].filename);
        std::fs::remove_file(&full).unwrap();
        std::fs::create_dir(&full).unwrap();

        let error = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP)
            .err()
            .expect("the full backup cannot be read");

        let said = error_chain(&error);
        assert!(
            said.contains(&format!(
                "a backup file could not be read: {}",
                full.display()
            )),
            "{said}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_copy_of_the_index_that_cannot_be_read_stops_the_change_before_it_writes() {
        use std::os::unix::fs::PermissionsExt;

        let (dir, mut db, keys) = encrypted_dir();
        create_snapshot(dir.path(), Some(&keys), &BACKUP).unwrap();
        rebuild_and_save(dir.path(), &keys);
        let (copy, _) = index_copies(dir.path()).remove(0);
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o000)).unwrap();
        let backups = dir.path().join("backups");
        let before = files(&backups);

        let error = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP)
            .err()
            .expect("the copy cannot be read");

        assert!(files(&backups) == before, "the backups are as they were");
        let said = error_chain(&error);
        assert!(
            said.starts_with(&format!(
                "The backups could not be re-wrapped, so nothing was changed: {}, a copy of an \
                 earlier backup index, could not be read",
                copy.display()
            )),
            "{said}"
        );
        std::fs::rename(&copy, dir.path().join("aside")).unwrap();
        let changed = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP).unwrap();
        assert!(changed.cleanup_failures.is_empty());
        create_snapshot(dir.path(), Some(&changed.keys), &BACKUP).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn backups_that_cannot_be_moved_after_the_change_are_said_to_hold_up_the_next_ones() {
        use std::os::unix::fs::PermissionsExt;

        use adamantine_backup::kill_point::recording::doing_after;

        let (dir, mut db, keys) = encrypted_dir();
        create_snapshot(dir.path(), Some(&keys), &BACKUP).unwrap();
        rebuild_and_save(dir.path(), &keys);
        let (copy, _) = index_copies(dir.path()).remove(0);
        let set_mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let unreadable = copy.clone();

        let changed = doing_after(
            "database",
            move || set_mode(&unreadable, 0o000),
            || change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP).unwrap(),
        );

        let [failure] = changed.cleanup_failures.as_slice() else {
            panic!("{:?}", changed.cleanup_failures);
        };
        let said = error_chain(failure);
        assert!(
            said.starts_with(&format!(
                "The backups are not all moved to the new passkey yet. Each backup first tries \
                 again, and is taken only when that works: {}, a copy of an earlier backup index, \
                 could not be read",
                copy.display()
            )),
            "{said}"
        );
        let back_up = || create_snapshot(dir.path(), Some(&changed.keys), &BACKUP);
        assert!(back_up().is_err());
        set_mode(&copy, 0o600);
        back_up().unwrap();
        assert!(!journal_path(&dir.path().join("backups")).exists());
    }

    #[test]
    fn safety_copies_that_cannot_be_listed_are_reported_after_the_change() {
        let (dir, mut db, keys) = encrypted_dir();
        std::fs::write(dir.path().join("pre_restore"), "not a folder").unwrap();

        let changed = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP).unwrap();

        assert!(
            matches!(
                changed.cleanup_failures.as_slice(),
                [CleanupFailure::SafetyCopiesUnknown(_)]
            ),
            "{:?}",
            changed.cleanup_failures
        );
        drop(db);
        data_dir::unlock(dir.path(), passkey(NEW)).unwrap();
    }

    #[test]
    fn a_plaintext_directory_has_no_passkey_to_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = set_up_plaintext(dir.path()).unwrap();
        let (_other, _db, keys) = encrypted_dir();

        let error = change_passkey(dir.path(), &mut db, &keys, passkey(NEW), &BACKUP)
            .err()
            .expect("a plaintext directory refuses");

        assert!(matches!(error, PasskeyChangeError::NotEncrypted), "{error}");
    }

    #[test]
    fn the_typed_current_passkey_is_checked_against_the_open_keys() {
        let (dir, _db, keys) = encrypted_dir();

        assert!(verify_current_passkey(dir.path(), &keys, passkey(OLD)).is_ok());
        assert!(matches!(
            verify_current_passkey(dir.path(), &keys, passkey(NEW)),
            Err(PasskeyChangeError::WrongCurrentPasskey)
        ));
    }
}
