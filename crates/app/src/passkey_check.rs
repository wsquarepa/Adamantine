//! Whether the keys of a passkey belong to a data directory whose database may be lost or damaged.
//! `admc recover restore`, Rebuild index and `admc db import` ask before they write under keys that no
//! open of the database has proved: a mistyped passkey would lock out the right one.

use std::path::{Path, PathBuf};

use adamantine_backup::crypto::{compute_kek_fingerprint, unwrap_dek};
use adamantine_backup::index::{BackupIndex, KeyStatus, holds_encrypted_base, load_index};
use adamantine_core::crypto::{DerivedKey, KeySet};
use adamantine_core::text::MOVE_DATABASE_OUT;
use adamantine_storage::DbError;
use adamantine_storage::db::migrations::schema_version;
use adamantine_storage::db::{
    Database, connect_to_file_alone, connect_without_a_trace, suppress_sqlcipher_log,
};
use rusqlite::ErrorCode;
use thiserror::Error;

use crate::backup_points::backup_points;
use crate::data_dir::{BACKUP_INDEX_FILE, DATABASE_FILE, DatabaseLost, InspectError, has_database};

#[derive(Debug, Error)]
pub enum PasskeyCheckError {
    /// There is no database, and the keys open none of its encrypted backups.
    #[error(
        "wrong passkey: it opens no backup of this directory. If the backups were made under an \
         earlier passkey, give that one as the current passkey"
    )]
    OpensNoBackup,
    #[error(
        "wrong passkey: it opens neither {database} nor an encrypted backup. If you are sure that \
         it is right, the database may be damaged: {MOVE_DATABASE_OUT}"
    )]
    OpensNothing { database: PathBuf },
    #[error(
        "{database} could not be read to see whether the passkey opens it. If no program can read \
         it, {MOVE_DATABASE_OUT}"
    )]
    ReadDatabase {
        database: PathBuf,
        #[source]
        source: Box<DbError>,
    },
    #[error(transparent)]
    Inspect(#[from] InspectError),
}

/// Refuses `keys` unless they open an encrypted backup of `index` or the database of `data_dir`.
/// Without a database, unencrypted backups and those whose base is missing cannot tell, so with only
/// such backups any keys pass. A database whose first page is damaged looks as if it had another key.
///
/// Writes nothing. The caller holds the writer lock.
pub fn require_right_passkey(
    data_dir: &Path,
    keys: &KeySet,
    index: &BackupIndex,
) -> Result<(), PasskeyCheckError> {
    let points = backup_points(index, Some(&compute_kek_fingerprint(keys.backup_key())));
    // One whose key the index does not know, as a rebuild under another passkey leaves it, is tried.
    let opens_a_backup = points
        .iter()
        .any(|point| point.key_status == KeyStatus::Current)
        || index
            .entries
            .iter()
            .filter_map(|entry| entry.wrapped_dek.as_ref())
            .any(|wrapped| unwrap_dek(wrapped, keys.backup_key()).is_ok());
    if opens_a_backup {
        return Ok(());
    }
    if !has_database(data_dir)? {
        return if lists_an_encrypted_backup(index) {
            Err(PasskeyCheckError::OpensNoBackup)
        } else {
            Ok(())
        };
    }
    let database = data_dir.join(DATABASE_FILE);
    match require_key_opens(&database, keys.db_key()) {
        // The right keys, as they read the version.
        Ok(()) | Err(DbError::OlderDatabase(_) | DbError::SchemaNewer { .. }) => Ok(()),
        Err(error) => match error.sqlite_error_code() {
            Some(ErrorCode::DatabaseCorrupt) => Ok(()),
            Some(ErrorCode::NotADatabase) => Err(PasskeyCheckError::OpensNothing { database }),
            _ => Err(PasskeyCheckError::ReadDatabase {
                database,
                source: Box::new(error),
            }),
        },
    }
}

/// Whether something in `data_dir` tells a wrong passkey from the right one: its database, or without
/// one an encrypted full backup that its index lists, as [`require_right_passkey`] judges. If not, a
/// passkey typed there becomes that of a new database. Where the index is lost or cannot be read, the
/// full backup files tell, as an index rebuilt from them does.
///
/// Writes nothing. Errors as [`DatabaseLost::find`] and [`holds_encrypted_base`] do.
pub fn can_check_passkey(data_dir: &Path) -> Result<bool, InspectError> {
    if has_database(data_dir)? {
        return Ok(true);
    }
    if DatabaseLost::find(data_dir)?.is_none() {
        return Ok(false);
    }
    let backups_dir = data_dir.join("backups");
    match load_index(&data_dir.join(BACKUP_INDEX_FILE)) {
        Ok(index) if !index.lost_its_entries(&backups_dir)? => {
            Ok(lists_an_encrypted_backup(&index))
        }
        _ => Ok(holds_encrypted_base(&backups_dir)?),
    }
}

/// Whether `index` lists an encrypted backup whose base it knows, which only the right passkey opens.
fn lists_an_encrypted_backup(index: &BackupIndex) -> bool {
    backup_points(index, None)
        .iter()
        .any(|point| point.key_status.is_archived())
}

/// Proves that `key` opens the database at `path` by reading its schema version, which only the right
/// key does, and errors with why it could not. The ordinary open leaves the files of a write-ahead log
/// behind, so it is used only when another program has the database open, and to say better why it
/// cannot be read. It says nothing of the key while an interrupted change waits to be undone, so the
/// file is then read as it is. `SQLite` may find it malformed in that state, which still takes the
/// right key.
pub fn require_key_opens(path: &Path, key: &DerivedKey) -> Result<(), DbError> {
    suppress_sqlcipher_log();
    let version_in = |connection| schema_version(&connection).map(drop);
    connect_without_a_trace(path, Some(key))
        .and_then(version_in)
        .or_else(
            |_| match Database::open_for_reading_before_migration(path, Some(key)) {
                Err(DbError::InterruptedChange { .. }) => {
                    match connect_to_file_alone(path, Some(key)).and_then(version_in) {
                        Err(error)
                            if error.sqlite_error_code() == Some(ErrorCode::DatabaseCorrupt) =>
                        {
                            Ok(())
                        }
                        read => read,
                    }
                }
                opened => opened.map(drop),
            },
        )
}
