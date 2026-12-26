//! Chain replay and database restoration from backup points.

use std::borrow::Cow;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use adamantine_core::crypto::{
    DerivedKey, KeySet, holds_database, sqlite_sidecars, sync_dir, with_suffix,
};
use adamantine_core::text::error_chain;
use chrono::{DateTime, Utc};
use rusqlite::{ErrorCode, OpenFlags};
use tempfile::TempPath;
use zeroize::Zeroizing;

use crate::crypto::{compute_kek_fingerprint, decrypt_payload, require_salt, unwrap_dek};
use crate::diff::{apply_patch, decompress};
use crate::error::{BackupError, Result};
use crate::format::decode_base_blob;
use crate::hash::hash_bytes;
use crate::index::{
    BackupEntry, FingerprintField, Point, chain_key, expected_plaintext_hash, open_index,
};
use crate::kill_point;

/// The plaintext database `point` holds: its base, decrypted under the chain's key and
/// decompressed, with its diff applied. `backup_key` opens the chain, see [`crate::index::chain_key`].
/// A [`ChainReplayer`] replays several points faster.
///
/// Errors with [`BackupError::SaltMissing`] or [`BackupError::EncryptedWithoutPasskey`] when an
/// encrypted chain is given no key, and with [`BackupError::DamagedFile`] when `backup_key` opens
/// the chain and a file still does not decrypt. When it does not open the chain, errors with
/// [`BackupError::WrongArchivedPasskey`], [`BackupError::ArchivedPasskeyRefused`] or, for the
/// passkey the index names, [`BackupError::ChainLocked`].
pub(crate) fn replay(
    backups_dir: &Path,
    point: Point<'_>,
    backup_key: Option<&[u8; 32]>,
) -> Result<Vec<u8>> {
    require_key(backups_dir, point, backup_key)?;
    let base = OpenedBase::open(backups_dir, point, backup_key)?;
    match point.diff {
        None => Ok(base.plaintext),
        Some(diff) => base.apply(backups_dir, diff),
    }
}

/// Replays backup points one after another. It keeps the last base it opened, so the points of a
/// chain that follow each other, as they do in the index, read and unpack their base once.
pub struct ChainReplayer<'a> {
    backups_dir: &'a Path,
    opened: Option<OpenedBase>,
}

impl<'a> ChainReplayer<'a> {
    pub fn new(backups_dir: &'a Path) -> Self {
        Self {
            backups_dir,
            opened: None,
        }
    }

    /// What [`replay`] returns for `point`, with the same errors. A base that does not open is
    /// tried again for every point that needs it, so each gets its own error.
    pub(crate) fn replay(
        &mut self,
        point: Point<'_>,
        backup_key: Option<&[u8; 32]>,
    ) -> Result<Cow<'_, [u8]>> {
        require_key(self.backups_dir, point, backup_key)?;
        // The filter drops another chain's base before this one is unpacked, so that the replayer
        // never holds two.
        let reusable = self.opened.take().filter(|opened| {
            opened.base_id == point.base.id && opened.key.as_deref() == backup_key
        });
        let base = match reusable {
            Some(opened) => opened,
            None => OpenedBase::open(self.backups_dir, point, backup_key)?,
        };
        let base = self.opened.insert(base);
        match point.diff {
            None => Ok(Cow::Borrowed(&base.plaintext)),
            Some(diff) => base.apply(self.backups_dir, diff).map(Cow::Owned),
        }
    }
}

fn require_key(backups_dir: &Path, point: Point<'_>, backup_key: Option<&[u8; 32]>) -> Result<()> {
    if backup_key.is_none()
        && let Some(encrypted) = point.entries().find(|entry| entry.encrypted)
    {
        require_salt(backups_dir)?;
        return Err(BackupError::EncryptedWithoutPasskey {
            id: encrypted.id.clone(),
        });
    }
    Ok(())
}

/// The base of a chain, unpacked, with what its diffs need.
pub(crate) struct OpenedBase {
    pub(crate) base_id: String,
    /// The backup key it was opened with.
    key: Option<Zeroizing<[u8; 32]>>,
    pub(crate) plaintext: Vec<u8>,
    /// The key of the chain's files, or `None` when they are not encrypted.
    pub(crate) chain_dek: Option<Zeroizing<[u8; 32]>>,
}

impl OpenedBase {
    /// Opens the base of `point`, which errors name.
    pub(crate) fn open(
        backups_dir: &Path,
        point: Point<'_>,
        backup_key: Option<&[u8; 32]>,
    ) -> Result<Self> {
        let path = backups_dir.join(&point.base.filename);
        let file = read_backup_file(&path)?;
        let (plaintext, chain_dek) = match backup_key {
            Some(kek) if point.base.encrypted => {
                let (compressed, dek) = open_base(point, &file, &path, kek)?;
                (decompress(&compressed)?, Some(Zeroizing::new(dek)))
            }
            _ => (decompress(&file)?, None),
        };
        Ok(Self {
            base_id: point.base.id.clone(),
            key: backup_key.copied().map(Zeroizing::new),
            plaintext,
            chain_dek,
        })
    }

    /// The plaintext database that `diff`, taken against this base, restores to.
    fn apply(&self, backups_dir: &Path, diff: &BackupEntry) -> Result<Vec<u8>> {
        let path = backups_dir.join(&diff.filename);
        let file = read_backup_file(&path)?;
        let patch = match &self.chain_dek {
            Some(dek) => decompress(&decrypt_file(&file, dek, &path)?)?,
            None => decompress(&file)?,
        };
        apply_patch(&self.plaintext, &patch)
    }
}

pub(crate) fn read_backup_file(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(BackupError::io("a backup file could not be read", path))
}

/// What the encrypted base file `file` of `point`, read from `path`, holds, still compressed, and
/// the key of its chain: the one in its header, else, for a header that `kek` does not open, the one
/// in the index.
fn open_base(
    point: Point<'_>,
    file: &[u8],
    path: &Path,
    kek: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 32])> {
    let base = point.base;
    let locked = |source| locked_chain_error(point, kek, source);
    let split = decode_base_blob(file);
    let in_header = split
        .as_ref()
        .and_then(|(wrapped, _)| unwrap_dek(wrapped, kek).ok());
    let dek = match (in_header, &base.wrapped_dek) {
        (Some(dek), _) => dek,
        (None, Some(wrapped)) => unwrap_dek(wrapped, kek).map_err(locked)?,
        (None, None) => {
            return Err(BackupError::MissingWrappedDek {
                id: base.id.clone(),
            });
        }
    };
    let (_, payload) = split.ok_or_else(|| BackupError::DamagedFile {
        path: path.to_owned(),
        source: Box::new(BackupError::NoBaseHeader),
    })?;
    Ok((decrypt_file(payload, &dek, path)?, dek))
}

/// `payload` of the file at `path`, decrypted with the key of its chain.
fn decrypt_file(payload: &[u8], dek: &[u8; 32], path: &Path) -> Result<Vec<u8>> {
    decrypt_payload(payload, dek).map_err(|source| BackupError::DamagedFile {
        path: path.to_owned(),
        source: Box::new(source),
    })
}

/// A backup point replayed into memory and verified, with the live database still untouched.
pub struct ReplayedPoint {
    data_dir: PathBuf,
    plaintext: Vec<u8>,
}

/// Replays the backup point `target_id` and verifies the result against the stored plaintext hash
/// (see [`crate::index::expected_plaintext_hash`]). Writes nothing, so the caller can inspect the
/// database before [`ReplayedPoint::restore`] puts it in place.
///
/// `keys` supplies the current backup key. Archived chains require `archived_keys`, derived using
/// their originating salt. Returns an error for unavailable keys or invalid chain content, and
/// [`BackupError::WrongArchivedPasskey`] or [`BackupError::ArchivedPasskeyRefused`] when
/// `archived_keys` do not open the chain.
pub fn replay_point(
    data_dir: &Path,
    target_id: &str,
    keys: Option<&KeySet>,
    archived_keys: Option<&KeySet>,
) -> Result<ReplayedPoint> {
    let backups_dir = data_dir.join("backups");
    let index = open_index(data_dir, keys)?;
    let point = index.point(target_id)?;
    let key = chain_key(point.base, keys, archived_keys)
        .map_err(|made_with| archived_chain_error(target_id, made_with))?;

    let plaintext = replay(&backups_dir, point, key)?;

    check_content(point, &plaintext)?;

    Ok(ReplayedPoint {
        data_dir: data_dir.to_path_buf(),
        plaintext,
    })
}

/// Errors with [`BackupError::RestoreHashMismatch`] when `plaintext`, what `point` was replayed to,
/// is not what the index recorded for it (see [`expected_plaintext_hash`]).
pub(crate) fn check_content(point: Point<'_>, plaintext: &[u8]) -> Result<()> {
    let actual = hash_bytes(plaintext);
    match expected_plaintext_hash(point.base, point.entry()) {
        Some(expected) if actual != expected => Err(BackupError::RestoreHashMismatch {
            expected: expected.to_owned(),
            actual,
        }),
        _ => Ok(()),
    }
}

impl ReplayedPoint {
    /// Opens the database read-only from memory. Errors when it is not a `SQLite` database.
    pub fn open(&self) -> rusqlite::Result<rusqlite::Connection> {
        open_in_memory(&self.plaintext)
    }

    /// Writes the replayed database to a file beside the live one, makes a safety copy of the live
    /// database, renames the file over `data_dir/data.db`, then removes the earlier safety copies.
    /// A failure before that rename leaves the live database and the earlier safety copies in place.
    ///
    /// The live database is copied byte for byte without opening `SQLite`, so corrupt or
    /// differently encrypted databases can be restored over. Any WAL or rollback journal is copied
    /// beside the safety database under its suffix, so `SQLite` can replay or undo what it holds
    /// when the safety copy is opened. Each safety file is staged to `.tmp`, then renamed to
    /// `data_dir/pre_restore/pre-restore-<timestamp>.db` (or `.db-wal`, `.db-journal`). A name
    /// already taken within the same second gets a `-2`, `-3` and so on before the extension.
    ///
    /// `keys` supplies the database key for the restored file; `None` writes plaintext `SQLite`.
    /// Returns an error for failed file operations or database writes. The backup is restored all the
    /// same when that is [`BackupError::FlushReplacedDatabase`] or
    /// [`BackupError::EarlierSafetyCopyKept`].
    pub fn restore(self, keys: Option<&KeySet>) -> Result<()> {
        self.restore_at(keys, Utc::now())
    }

    /// A kill or a power cut leaves the old live database, whole and with its latest changes, or the
    /// restored one. An empty live database replaces no earlier safety copy, and is copied only with
    /// a log that still holds something.
    fn restore_at(self, keys: Option<&KeySet>, time: DateTime<Utc>) -> Result<()> {
        let data_dir = &self.data_dir;
        let db_path = data_dir.join("data.db");
        let replacement = build_replacement(data_dir, &self.plaintext, keys)?;
        kill_point::reached("replacement");
        let has_database = holds_database(&db_path).map_err(BackupError::io(
            "the database could not be looked for",
            &db_path,
        ))?;
        let earlier = if has_database || is_emptied_beside_a_log(&db_path) {
            make_safety_copy(&data_dir.join(PRE_RESTORE_DIR), &db_path, time)?
        } else {
            Vec::new()
        };
        replace_live_database(data_dir, keys, replacement)?;
        if has_database {
            remove_safety_files(earlier)?;
        }
        Ok(())
    }
}

/// Whether an empty file is at `db_path`, with a log beside it that is not empty or cannot be looked
/// at.
fn is_emptied_beside_a_log(db_path: &Path) -> bool {
    db_path.exists()
        && LOG_SUFFIXES
            .iter()
            .any(|suffix| !matches!(holds_database(&with_suffix(db_path, suffix)), Ok(false)))
}

/// Moves the database at `replacement` over the live one of `data_dir`, which `keys` open. The
/// caller holds the writer lock and has a copy of the live database: one that is damaged, or that
/// `keys` do not open, loses the changes that are only in its WAL.
///
/// A kill, a power cut or an error leaves the old live database, whole and with its latest changes,
/// or the new one, and only [`BackupError::FlushReplacedDatabase`] means the new one. Errors
/// without a change when another connection keeps the changes in the WAL from being moved into the
/// database file. `replacement` is removed again unless it is moved into place.
pub fn replace_live_database(
    data_dir: &Path,
    keys: Option<&KeySet>,
    replacement: TempPath,
) -> Result<()> {
    File::options()
        .write(true)
        .open(&replacement)
        .and_then(|file| file.sync_all())
        .map_err(BackupError::io(
            "the new database could not be flushed to disk",
            &replacement,
        ))?;
    let db_path = data_dir.join("data.db");
    if db_path.exists() {
        settle_live_database(&db_path, keys)?;
    }
    remove_database_sidecars(&db_path)?;
    // A WAL that outlived the rename would be replayed into the new database, and a rollback
    // journal rolled back into it.
    sync(data_dir)?;
    replacement
        .persist(&db_path)
        .map_err(|failure| failure.error)
        .map_err(BackupError::io(
            "the new database could not be put in place",
            &db_path,
        ))?;
    kill_point::reached("database");
    sync_dir(data_dir).map_err(BackupError::FlushReplacedDatabase)
}

/// Writes `plaintext` as a database under `keys` into a new file in `data_dir`, beside the live
/// database, which is removed again unless it is moved into place. One that a killed restore
/// left there is replaced.
fn build_replacement(data_dir: &Path, plaintext: &[u8], keys: Option<&KeySet>) -> Result<TempPath> {
    let path = data_dir.join(REPLACEMENT_FILENAME);
    let write_error = BackupError::io("the restored database could not be written", &path);
    match std::fs::remove_file(&path) {
        Ok(()) => kill_point::reached("stale replacement removed"),
        Err(source) if source.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(write_error(source)),
    }
    let mut replacement = tempfile::Builder::new()
        .prefix(REPLACEMENT_FILENAME)
        .rand_bytes(0)
        .tempfile_in(data_dir)
        .map_err(&write_error)?;
    match keys {
        None => replacement.write_all(plaintext).map_err(&write_error)?,
        Some(keys) => open_in_memory(plaintext)
            .and_then(|source| encrypt_into(&path, &source, keys.db_key()))
            .map_err(|source| BackupError::Sqlite {
                action: "failed to encrypt the restored database",
                source,
            })?,
    }
    Ok(replacement.into_temp_path())
}

const REPLACEMENT_FILENAME: &str = "data.db.restore.tmp";

/// Copies the plaintext main database of `source` into the empty file `to`, encrypted with `key`.
/// A failure part-way leaves a file that is not usable. Errors with
/// [`rusqlite::Error::InvalidPath`] when `to` is not valid UTF-8.
fn encrypt_into(
    to: &Path,
    source: &rusqlite::Connection,
    key: &DerivedKey,
) -> rusqlite::Result<()> {
    let path = to
        .to_str()
        .ok_or_else(|| rusqlite::Error::InvalidPath(to.to_owned()))?;
    let key = Zeroizing::new(format!("x'{}'", *key.hex()));
    source.execute("ATTACH DATABASE ?1 AS copy KEY ?2", [path, &key])?;
    source.execute_batch(
        "PRAGMA copy.journal_mode = OFF; SELECT sqlcipher_export('copy'); DETACH DATABASE copy;",
    )
}

/// Opens the plaintext `SQLite` file `plaintext` read-only from memory, so it is never written to
/// disk.
fn open_in_memory(plaintext: &[u8]) -> rusqlite::Result<rusqlite::Connection> {
    // Header bytes 18 and 19 say whether the file uses a WAL. SQLite opens no such file from
    // memory, and asks for both to be set to 1 (no WAL) first.
    let (Some(before), Some(after)) = (plaintext.get(..18), plaintext.get(20..)) else {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_NOTADB),
            None,
        ));
    };
    let without_wal = before.chain([1, 1].as_slice()).chain(after);
    let mut connection = rusqlite::Connection::open_in_memory()?;
    connection.deserialize_read_exact("main", without_wal, plaintext.len(), true)?;
    Ok(connection)
}

/// The files beside a database without which it is not whole: the changes in its WAL are missing
/// from it, and those its rollback journal undoes were never committed.
const LOG_SUFFIXES: [&str; 2] = ["-wal", "-journal"];

/// Lets `SQLite` write what the live WAL holds into the database file and undo what the rollback
/// journal is there for, so that removing the two leaves the last committed state. A database that
/// does not open with `keys` keeps them only in the copy the caller has: nothing could read them in
/// place.
fn settle_live_database(db_path: &Path, keys: Option<&KeySet>) -> Result<()> {
    if !LOG_SUFFIXES
        .iter()
        .any(|suffix| with_suffix(db_path, suffix).exists())
    {
        return Ok(());
    }
    match checkpoint(db_path, keys) {
        Ok(()) => {}
        Err(error)
            if matches!(
                error.sqlite_error_code(),
                Some(ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt)
            ) =>
        {
            tracing::warn!(error = %error_chain(&error), "backup.replace.live_log_unreadable");
        }
        Err(source) => {
            return Err(BackupError::Sqlite {
                action: "failed to finish or undo the live database's latest changes before it is replaced",
                source,
            });
        }
    }
    kill_point::reached("live database settled");
    Ok(())
}

/// The first read that this starts with also undoes what a rollback journal is there for.
fn checkpoint(db_path: &Path, keys: Option<&KeySet>) -> rusqlite::Result<()> {
    let connection =
        rusqlite::Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    if let Some(keys) = keys {
        connection.execute_batch(&keys.db_key().key_pragma())?;
    }
    let blocked: bool =
        connection.query_row("PRAGMA wal_checkpoint(FULL)", [], |row| row.get(0))?;
    if blocked {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            Some("another connection is using the database".to_owned()),
        ));
    }
    Ok(())
}

pub(crate) fn sync(dir: &Path) -> Result<()> {
    sync_dir(dir).map_err(BackupError::io(
        "a change could not be flushed to disk",
        dir,
    ))?;
    kill_point::flushed(dir);
    Ok(())
}

/// Removes the file at `path` if there is one. `action` is what an error says, and `change` names
/// the removal to [`kill_point`].
pub(crate) fn remove(path: &Path, action: &'static str, change: &'static str) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            kill_point::reached(change);
            Ok(())
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(BackupError::io(action, path)(source)),
    }
}

/// [`replay_point`] followed at once by [`ReplayedPoint::restore`], so a test restores a point in
/// one call. Test support only: an application restores through `adamantine_app::backup_restore`,
/// which refuses a backup this build does not open.
#[cfg(any(test, feature = "test-support"))]
pub fn restore_to_point(
    data_dir: &Path,
    target_id: &str,
    keys: Option<&KeySet>,
    archived_keys: Option<&KeySet>,
) -> Result<()> {
    replay_point(data_dir, target_id, keys, archived_keys)?.restore(keys)
}

fn remove_database_sidecars(db_path: &Path) -> Result<()> {
    for path in sqlite_sidecars(db_path) {
        remove(
            &path,
            "a file of the old database could not be removed",
            "live sidecar removed",
        )?;
    }
    Ok(())
}

const PRE_RESTORE_DIR: &str = "pre_restore";
const SAFETY_COPY_PREFIX: &str = "pre-restore-";

/// What a restore says when it stops because it could not keep the live database.
pub const SAFETY_COPY_FAILED: &str = "the safety copy of your data could not be made";

/// Copies the database at `db_path`, with any WAL and rollback journal, into `pre_restore_dir`.
/// Returns every earlier safety file there, a stray `.tmp` from a failed copy included.
fn make_safety_copy(
    pre_restore_dir: &Path,
    db_path: &Path,
    time: DateTime<Utc>,
) -> Result<Vec<SafetyEntry>> {
    std::fs::create_dir_all(pre_restore_dir).map_err(BackupError::io(
        "the folder for the safety copy could not be created",
        pre_restore_dir,
    ))?;
    let mut earlier = safety_entries(pre_restore_dir)?;
    let timestamp = time.format("%Y%m%dT%H%M%SZ");
    let (safety_path, mut staged_db) = reserve_safety_name(
        pre_restore_dir,
        &format!("{SAFETY_COPY_PREFIX}{timestamp}"),
        &earlier,
    )?;
    let staged_path = staged_db.path().to_path_buf();
    let stage_error = BackupError::io(SAFETY_COPY_FAILED, &staged_path);
    let permissions = File::open(db_path)
        .and_then(|mut original| {
            io::copy(&mut original, staged_db.as_file_mut())?;
            Ok(original.metadata()?.permissions())
        })
        .map_err(|source| BackupError::CopyLiveDatabase {
            path: db_path.to_owned(),
            source,
        })?;
    staged_db
        .as_file()
        .set_permissions(permissions)
        .map_err(&stage_error)?;
    staged_db.as_file().sync_all().map_err(&stage_error)?;
    kill_point::reached("safety copy staged");

    let staged_logs = stage_safety_logs(db_path, &safety_path)?;
    let safety_logs = LOG_SUFFIXES.map(|suffix| with_suffix(&safety_path, suffix));
    for orphan in &safety_logs {
        match std::fs::remove_file(orphan) {
            Ok(()) => kill_point::reached("orphaned safety log removed"),
            Err(source) if source.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(BackupError::io(
                    "a file of an earlier safety copy could not be removed",
                    orphan,
                )(source));
            }
        }
    }
    for (staged, committed) in staged_logs {
        std::fs::rename(&staged, &committed)
            .map_err(BackupError::io(SAFETY_COPY_FAILED, &committed))?;
        kill_point::reached("safety log");
    }
    staged_db
        .persist_noclobber(&safety_path)
        .map_err(|failure| failure.error)
        .map_err(BackupError::io(SAFETY_COPY_FAILED, &safety_path))?;
    kill_point::reached("safety copy");
    sync(pre_restore_dir)?;
    earlier.retain(|entry| !safety_logs.contains(&entry.path));
    Ok(earlier)
}

/// Removes the safety files that a finished restore has replaced. An entry that is not a regular
/// file, such as a folder, is left alone. Errors with [`BackupError::EarlierSafetyCopyKept`].
fn remove_safety_files(earlier: Vec<SafetyEntry>) -> Result<()> {
    for SafetyEntry { path, is_file } in earlier {
        if !is_file {
            tracing::warn!(path = %path.display(), "backup.restore.safety_entry_not_a_file");
            continue;
        }
        if let Err(source) = std::fs::remove_file(&path) {
            return Err(BackupError::EarlierSafetyCopyKept { path, source });
        }
        kill_point::reached("earlier safety file removed");
    }
    Ok(())
}

/// The files of the safety copies that restores left in `data_dir`, each a database, its log or an
/// unfinished copy, under the passkey the replaced database had. Errors with [`BackupError::Io`] when
/// their folder cannot be read.
pub fn safety_files(data_dir: &Path) -> Result<Vec<PathBuf>> {
    let entries = match safety_entries(&data_dir.join(PRE_RESTORE_DIR)) {
        Ok(entries) => entries,
        Err(BackupError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };
    let mut files: Vec<_> = entries
        .into_iter()
        .filter(|entry| entry.is_file)
        .map(|entry| entry.path)
        .collect();
    files.sort();
    Ok(files)
}

/// An entry of the pre-restore directory named like a safety file.
struct SafetyEntry {
    path: PathBuf,
    /// Whether it is a regular file, which a safety file always is.
    is_file: bool,
}

/// Every entry of `pre_restore_dir` whose name starts with [`SAFETY_COPY_PREFIX`].
fn safety_entries(pre_restore_dir: &Path) -> Result<Vec<SafetyEntry>> {
    let list_error = BackupError::io("the safety copies could not be listed", pre_restore_dir);
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(pre_restore_dir).map_err(&list_error)? {
        let entry = entry.map_err(&list_error)?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(SAFETY_COPY_PREFIX)
        {
            entries.push(SafetyEntry {
                path: entry.path(),
                is_file: entry.file_type().map_err(&list_error)?.is_file(),
            });
        }
    }
    Ok(entries)
}

/// Reserves a staged database name without making an incomplete safety database visible.
fn reserve_safety_name(
    directory: &Path,
    prefix: &str,
    earlier: &[SafetyEntry],
) -> Result<(PathBuf, tempfile::NamedTempFile)> {
    let mut number = 1;
    loop {
        let stem = if number == 1 {
            prefix.to_owned()
        } else {
            format!("{prefix}-{number}")
        };
        number += 1;
        let database = directory.join(format!("{stem}.db"));
        let logs = LOG_SUFFIXES.map(|suffix| with_suffix(&database, suffix));
        let filename_prefix = format!("{stem}.");
        // An orphaned regular WAL or journal can be cleared as part of publishing this copy.
        if earlier.iter().any(|entry| {
            !(logs.contains(&entry.path) && entry.is_file)
                && entry
                    .path
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(&filename_prefix))
        }) {
            continue;
        }
        let staged = with_suffix(&database, ".tmp");
        match tempfile::Builder::new()
            .prefix(&stem)
            .suffix(".db.tmp")
            .rand_bytes(0)
            .tempfile_in(directory)
        {
            Ok(file) => return Ok((database, file)),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(BackupError::io(SAFETY_COPY_FAILED, &staged)(source)),
        }
    }
}

/// Copies the WAL and the rollback journal of `db_path`, those it has, flushed to disk, to staging
/// paths beside `safety_path`. Returns each staging path with the path it is to be renamed to.
fn stage_safety_logs(db_path: &Path, safety_path: &Path) -> Result<Vec<(PathBuf, PathBuf)>> {
    let mut staged = Vec::new();
    for suffix in LOG_SUFFIXES {
        let log_path = with_suffix(db_path, suffix);
        let safety_log_path = with_suffix(safety_path, suffix);
        let tmp_path = with_suffix(&safety_log_path, ".tmp");
        match std::fs::copy(&log_path, &tmp_path) {
            Ok(_) => {}
            Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(BackupError::CopyLiveDatabase {
                    path: log_path,
                    source,
                });
            }
        }
        File::options()
            .write(true)
            .open(&tmp_path)
            .and_then(|copy| copy.sync_all())
            .map_err(BackupError::io(SAFETY_COPY_FAILED, &tmp_path))?;
        kill_point::reached("safety log staged");
        staged.push((tmp_path, safety_log_path));
    }
    Ok(staged)
}

/// Why `key`, which does not open the chain of `point`, was refused: what the index says of the
/// chain's passkey tells another passkey from a damaged chain. `source` is the error of trying it.
fn locked_chain_error(point: Point<'_>, key: &[u8; 32], source: BackupError) -> BackupError {
    let target_id = &point.entry().id;
    let given = compute_kek_fingerprint(key);
    match &point.base.kek_fingerprint {
        Some(FingerprintField::Known(needed)) if *needed != given => {
            BackupError::WrongArchivedPasskey {
                target_id: target_id.clone(),
                needed: needed.clone(),
                given,
            }
        }
        Some(FingerprintField::Unknown) => BackupError::ArchivedPasskeyRefused {
            target_id: target_id.clone(),
        },
        Some(FingerprintField::Known(_)) | None => BackupError::ChainLocked {
            id: point.base.id.clone(),
            source: Box::new(source),
        },
    }
}

/// The refusal to open `target_id`, whose chain was made under the earlier passkey `fingerprint`
/// names, without that passkey.
pub(crate) fn archived_chain_error(target_id: &str, fingerprint: &FingerprintField) -> BackupError {
    match fingerprint {
        FingerprintField::Known(fp) => BackupError::ArchivedChainKnown {
            target_id: target_id.to_owned(),
            fingerprint: fp.clone(),
        },
        FingerprintField::Unknown => BackupError::ArchivedChainUnknown {
            target_id: target_id.to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    use adamantine_core::config::BackupConfig;

    use super::*;
    use crate::index::load_index;
    use crate::kill_point::recording::{doing_after, states_during};
    use crate::test_support::key_set;

    fn setup_test_db(
        dir: &Path,
        key: Option<&adamantine_core::crypto::DerivedKey>,
    ) -> std::path::PathBuf {
        let db_path = dir.join("data.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        if let Some(key) = key {
            conn.execute_batch(&key.key_pragma()).unwrap();
        }
        conn.execute_batch("CREATE TABLE test (id INTEGER PRIMARY KEY, value TEXT);")
            .unwrap();
        conn.execute("INSERT INTO test (value) VALUES (?1)", ["initial"])
            .unwrap();
        drop(conn);
        db_path
    }

    fn add_row(db_path: &Path, value: &str) {
        let conn = rusqlite::Connection::open(db_path).unwrap();
        conn.execute("INSERT INTO test (value) VALUES (?1)", [value])
            .unwrap();
    }

    fn row_values(conn: &rusqlite::Connection) -> Vec<String> {
        conn.prepare("SELECT value FROM test ORDER BY id")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }

    fn restore_with_live_wal(passkey: Option<&str>) {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("data.db");
        let keys = passkey.map(|pk| key_set(dir.path(), pk));
        let key = keys.as_ref().map(KeySet::db_key);
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        if let Some(key) = &key {
            conn.execute_batch(&key.key_pragma()).unwrap();
        }
        conn.execute_batch(
            "CREATE TABLE test (id INTEGER PRIMARY KEY, value TEXT);
             INSERT INTO test (value) VALUES ('initial');",
        )
        .unwrap();
        drop(conn);
        crate::snapshot::create_snapshot(dir.path(), keys.as_ref(), &BackupConfig::default())
            .unwrap();
        let index = load_index(&dir.path().join("backups/index.json")).unwrap();
        let target_id = &index.entries[0].id;

        let conn = rusqlite::Connection::open(&db_path).unwrap();
        if let Some(key) = &key {
            conn.execute_batch(&key.key_pragma()).unwrap();
        }
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;")
            .unwrap();
        let main_bytes = std::fs::read(&db_path).unwrap();
        conn.execute("INSERT INTO test (value) VALUES ('wal-only')", [])
            .unwrap();
        assert_eq!(std::fs::read(&db_path).unwrap(), main_bytes);
        let wal_path = dir.path().join("data.db-wal");
        let shm_path = dir.path().join("data.db-shm");
        let wal_bytes = std::fs::read(&wal_path).unwrap();
        assert!(!wal_bytes.is_empty());
        assert!(shm_path.exists());

        restore_to_point(dir.path(), target_id, keys.as_ref(), None).unwrap();

        let safety_files = std::fs::read_dir(dir.path().join("pre_restore"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        assert_eq!(safety_files.len(), 2);
        let safety_path = safety_files
            .iter()
            .find(|path| path.extension().is_some_and(|ext| ext == "db"))
            .unwrap();
        assert_eq!(std::fs::read(safety_path).unwrap(), main_bytes);
        assert_eq!(
            std::fs::read(with_suffix(safety_path, "-wal")).unwrap(),
            wal_bytes
        );
        let safety = rusqlite::Connection::open(safety_path).unwrap();
        if let Some(key) = &key {
            safety.execute_batch(&key.key_pragma()).unwrap();
        }
        assert_eq!(row_values(&safety), ["initial", "wal-only"]);
        let wal_removed = !wal_path.exists();
        let shm_removed = !shm_path.exists();

        let restored = rusqlite::Connection::open(&db_path).unwrap();
        if let Some(key) = &key {
            restored.execute_batch(&key.key_pragma()).unwrap();
        }
        assert_eq!(row_values(&restored), ["initial"]);
        assert!(wal_removed, "pre-restore WAL must be removed");
        assert!(shm_removed, "pre-restore SHM must be removed");
        drop(restored);
        drop(conn);
    }

    #[test]
    fn restore_plaintext_removes_live_wal_and_preserves_safety_backup() {
        restore_with_live_wal(None);
    }

    #[test]
    fn restore_encrypted_removes_live_wal_and_preserves_safety_backup() {
        restore_with_live_wal(Some("test-passkey"));
    }

    fn restore_over_corrupt_live_database(passkey: Option<&str>) {
        let dir = tempfile::TempDir::new().unwrap();
        let keys = passkey.map(|pk| key_set(dir.path(), pk));
        let key = keys.as_ref().map(KeySet::db_key);
        let db_path = setup_test_db(dir.path(), key);
        crate::snapshot::create_snapshot(dir.path(), keys.as_ref(), &BackupConfig::default())
            .unwrap();
        let index = load_index(&dir.path().join("backups/index.json")).unwrap();
        let mut corrupt_bytes: [u8; 4096] = rand::random();
        corrupt_bytes[0] = 0;
        std::fs::write(&db_path, corrupt_bytes).unwrap();
        std::fs::write(dir.path().join("data.db-wal"), b"no WAL either").unwrap();

        restore_to_point(dir.path(), &index.entries[0].id, keys.as_ref(), None).unwrap();

        let safety = safety_copies(dir.path());
        assert_eq!(safety.len(), 1);
        assert_eq!(std::fs::read(&safety[0]).unwrap(), corrupt_bytes);
        assert_eq!(
            std::fs::read(with_suffix(&safety[0], "-wal")).unwrap(),
            b"no WAL either"
        );
        let restored = rusqlite::Connection::open(&db_path).unwrap();
        if let Some(key) = &key {
            restored.execute_batch(&key.key_pragma()).unwrap();
        }
        assert_eq!(row_values(&restored), ["initial"]);
    }

    /// The rows of the database in `dir`, or why it does not open with `keys`.
    fn live_rows(dir: &Path, keys: Option<&KeySet>) -> rusqlite::Result<Vec<String>> {
        rows_of(&dir.join("data.db"), keys)
    }

    fn rows_of(database: &Path, keys: Option<&KeySet>) -> rusqlite::Result<Vec<String>> {
        let conn =
            rusqlite::Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        if let Some(keys) = keys {
            conn.execute_batch(&keys.db_key().key_pragma())?;
        }
        conn.prepare("SELECT value FROM test ORDER BY id")?
            .query_map([], |row| row.get(0))?
            .collect()
    }

    /// The changes of a restore over a live database with a WAL another connection holds open, and
    /// an earlier safety copy, with the live rows a kill after each one leaves.
    const STOPS: [(&str, &[&str]); 10] = [
        ("replacement", LIVE),
        ("safety copy staged", LIVE),
        ("safety log staged", LIVE),
        ("safety log", LIVE),
        ("safety copy", LIVE),
        ("live database settled", LIVE),
        ("live sidecar removed", LIVE),
        ("live sidecar removed", LIVE),
        ("database", RESTORED),
        ("earlier safety file removed", RESTORED),
    ];
    const LIVE: &[&str] = &["initial", "only in the wal"];
    const RESTORED: &[&str] = &["initial"];

    #[test]
    fn a_kill_after_any_step_of_a_restore_leaves_the_live_database_or_the_restored_one() {
        for passkey in [None, Some("test-passkey")] {
            let dir = tempfile::TempDir::new().unwrap();
            let keys = passkey.map(|passkey| key_set(dir.path(), passkey));
            let keys = keys.as_ref();
            let db_path = setup_test_db(dir.path(), keys.map(KeySet::db_key));
            crate::snapshot::create_snapshot(dir.path(), keys, &BackupConfig::default()).unwrap();
            let index = load_index(&dir.path().join("backups/index.json")).unwrap();
            let point = &index.entries[0].id;
            restore_to_point(dir.path(), point, keys, None).unwrap();
            let live = open_live(&db_path, keys);
            live.execute_batch(
                "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
                 INSERT INTO test (value) VALUES ('only in the wal');",
            )
            .unwrap();

            let (restored, states) = states_during(dir.path(), || {
                restore_to_point(dir.path(), point, keys, None)
            });

            restored.unwrap();
            let changes: Vec<_> = states.iter().map(|state| state.change).collect();
            assert_eq!(changes, STOPS.map(|(change, _)| change));
            for (state, (change, rows)) in states.iter().zip(STOPS) {
                let dir = state.dir.path();
                assert!(
                    safety_copies(dir)
                        .iter()
                        .any(|copy| rows_of(copy, keys).is_ok()),
                    "{change}: no safety copy opens"
                );
                if keys.is_some() {
                    assert_no_plaintext_database(dir, change);
                }
                // The restore run again after the kill, which may itself be killed.
                let (restored, again) =
                    states_during(dir, || restore_to_point(dir, point, keys, None));
                restored.unwrap_or_else(|error| panic!("{change}: {error:?}"));
                assert_eq!(live_rows(dir, keys).unwrap(), RESTORED, "{change}");
                assert!(!dir.join(REPLACEMENT_FILENAME).exists(), "{change}");
                assert_eq!(safety_copies(dir).len(), 1, "{change}");
                if let Some(keys) = keys {
                    assert_not_locked_out(dir, keys, change);
                }
                for killed in again {
                    let found = live_rows(killed.dir.path(), keys);
                    let whole = match killed.change {
                        "database" | "earlier safety file removed" => RESTORED,
                        _ => rows,
                    };
                    assert_eq!(found.unwrap(), whole, "{change}, then {}", killed.change);
                    if let Some(keys) = keys {
                        assert_not_locked_out(killed.dir.path(), keys, killed.change);
                    }
                }
            }
        }
    }

    fn safety_copies(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir.join("pre_restore"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "db"))
            .collect()
    }

    /// Checks that the passkey of `keys` can take a backup, restore it and change the passkey.
    fn assert_not_locked_out(dir: &Path, keys: &KeySet, state: &str) {
        let back_up_and_restore = |keys: &KeySet| {
            crate::snapshot::create_snapshot(dir, Some(keys), &BackupConfig::default())
                .unwrap_or_else(|error| panic!("{state}: no backup: {error:?}"));
            let index = load_index(&dir.join("backups/index.json")).unwrap();
            restore_to_point(dir, &index.entries.last().unwrap().id, Some(keys), None)
                .unwrap_or_else(|error| panic!("{state}: no restore: {error:?}"));
        };
        let next = key_set(dir, "the next passkey");
        back_up_and_restore(keys);
        crate::rekey::prepare_rekey(dir, keys, &next)
            .unwrap_or_else(|error| panic!("{state}: no passkey change: {error:?}"));
        let conn = rusqlite::Connection::open(dir.join("data.db")).unwrap();
        conn.execute_batch(&keys.db_key().key_pragma()).unwrap();
        conn.execute_batch(&next.db_key().rekey_pragma()).unwrap();
        drop(conn);
        back_up_and_restore(&next);
    }

    fn assert_no_plaintext_database(dir: &Path, state: &str) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() {
                let bytes = std::fs::read(&path).unwrap();
                assert!(
                    !bytes.starts_with(b"SQLite format 3\0"),
                    "{state}: {} is plaintext",
                    path.display()
                );
            }
        }
    }

    const COMMITTED: &[&str] = &["initial", "after the backup"];

    /// A backup point holding [`RESTORED`], and a live database holding [`COMMITTED`] whose writer
    /// was killed in the middle of a transaction: part of the change is in the file, and the
    /// rollback journal beside it undoes that. Returns the id of the point.
    fn interrupted_after_a_backup(db_path: &Path, keys: Option<&KeySet>) -> String {
        let dir = db_path.parent().unwrap();
        setup_test_db(dir, keys.map(KeySet::db_key));
        crate::snapshot::create_snapshot(dir, keys, &BackupConfig::default()).unwrap();
        let running_dir = tempfile::TempDir::new().unwrap();
        let running = running_dir.path().join("data.db");
        std::fs::copy(db_path, &running).unwrap();
        let writer = open_live(&running, keys);
        writer
            .execute_batch(
                "INSERT INTO test (value) VALUES ('after the backup');
                 BEGIN; UPDATE test SET value = 'never committed';
                 CREATE TABLE never_committed AS SELECT randomblob(100000);",
            )
            .unwrap();
        writer.cache_flush().unwrap();
        for suffix in ["", "-journal"] {
            std::fs::copy(with_suffix(&running, suffix), with_suffix(db_path, suffix)).unwrap();
        }
        let index = load_index(&dir.join("backups/index.json")).unwrap();
        index.entries[0].id.clone()
    }

    fn open_live(database: &Path, keys: Option<&KeySet>) -> rusqlite::Connection {
        let conn = rusqlite::Connection::open(database).unwrap();
        if let Some(keys) = keys {
            conn.execute_batch(&keys.db_key().key_pragma()).unwrap();
        }
        conn
    }

    #[test]
    fn a_rollback_journal_undoes_the_old_database_and_not_the_restored_one() {
        for passkey in [None, Some("test-passkey")] {
            let dir = tempfile::TempDir::new().unwrap();
            let keys = passkey.map(|passkey| key_set(dir.path(), passkey));
            let keys = keys.as_ref();
            let point = interrupted_after_a_backup(&dir.path().join("data.db"), keys);

            let (restored, states) = states_during(dir.path(), || {
                restore_to_point(dir.path(), &point, keys, None)
            });

            restored.unwrap();
            assert_eq!(live_rows(dir.path(), keys).unwrap(), RESTORED);
            let safety = safety_copies(dir.path());
            assert_eq!(rows_of(&safety[0], keys).unwrap(), COMMITTED);
            for state in states.iter().filter(|state| state.change != "database") {
                let rows = live_rows(state.dir.path(), keys);
                assert_eq!(rows.unwrap(), COMMITTED, "{}", state.change);
            }
        }
    }

    #[test]
    fn a_rollback_journal_of_a_damaged_database_does_not_change_the_restored_one() {
        // How much of the file is overwritten, and how much of it is left.
        for (overwritten, left) in [(5000, usize::MAX), (0, 0)] {
            for passkey in [None, Some("test-passkey")] {
                let dir = tempfile::TempDir::new().unwrap();
                let keys = passkey.map(|passkey| key_set(dir.path(), passkey));
                let keys = keys.as_ref();
                let db_path = dir.path().join("data.db");
                let point = interrupted_after_a_backup(&db_path, keys);
                let mut damaged = std::fs::read(&db_path).unwrap();
                damaged[..overwritten].fill(0xAA);
                damaged.truncate(left);
                std::fs::write(&db_path, &damaged).unwrap();
                let journal = std::fs::read(with_suffix(&db_path, "-journal")).unwrap();

                restore_to_point(dir.path(), &point, keys, None).unwrap();

                let restored = open_live(&db_path, keys);
                assert_eq!(row_values(&restored), RESTORED);
                let checked: String = restored
                    .query_row("PRAGMA integrity_check", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(checked, "ok");
                let safety = safety_copies(dir.path());
                assert!(std::fs::read(&safety[0]).unwrap() == damaged);
                assert!(std::fs::read(with_suffix(&safety[0], "-journal")).unwrap() == journal);
            }
        }
    }

    /// The new database is in a folder that takes no change, so it cannot be moved out.
    #[cfg(unix)]
    #[test]
    fn a_failed_rename_keeps_a_change_that_was_only_in_the_wal() {
        use std::os::unix::fs::PermissionsExt as _;

        for passkey in [None, Some("test-passkey")] {
            let running = tempfile::TempDir::new().unwrap();
            let keys = passkey.map(|passkey| key_set(running.path(), passkey));
            let keys = keys.as_ref();
            let running_db = setup_test_db(running.path(), keys.map(KeySet::db_key));
            let writer = open_live(&running_db, keys);
            writer
                .execute_batch(
                    "PRAGMA journal_mode = WAL;
                     INSERT INTO test (value) VALUES ('only in the wal');",
                )
                .unwrap();
            let dir = tempfile::TempDir::new().unwrap();
            for name in ["data.db", "data.db-wal"] {
                std::fs::copy(running.path().join(name), dir.path().join(name)).unwrap();
            }
            let locked = tempfile::TempDir::new().unwrap();
            let replacement = locked.path().join("new.db");
            std::fs::write(&replacement, "the new database").unwrap();
            let set_mode = |mode| {
                let permissions = std::fs::Permissions::from_mode(mode);
                std::fs::set_permissions(locked.path(), permissions).unwrap();
            };
            set_mode(0o500);

            let replaced = replace_live_database(
                dir.path(),
                keys,
                TempPath::try_from_path(replacement).unwrap(),
            );

            set_mode(0o700);
            assert_eq!(live_rows(dir.path(), keys).unwrap(), LIVE);
            assert!(
                matches!(&replaced, Err(BackupError::Io { path, .. }) if *path == dir.path().join("data.db")),
                "{replaced:?}"
            );
        }
    }

    #[test]
    fn a_plaintext_backup_of_a_database_with_a_wal_restores_into_an_encrypted_directory() {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = setup_test_db(dir.path(), None);
        let live = rusqlite::Connection::open(&db_path).unwrap();
        live.execute_batch("PRAGMA journal_mode = WAL;").unwrap();
        crate::snapshot::create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
        drop(live);
        let index = load_index(&dir.path().join("backups/index.json")).unwrap();
        std::fs::remove_file(&db_path).unwrap();
        let keys = key_set(dir.path(), "test-passkey");

        restore_to_point(dir.path(), &index.entries[0].id, Some(&keys), None).unwrap();

        assert_eq!(live_rows(dir.path(), Some(&keys)).unwrap(), ["initial"]);
    }

    #[test]
    fn an_encrypted_restore_that_fails_while_writing_leaves_the_live_database_in_place() {
        let dir = tempfile::TempDir::new().unwrap();
        let keys = key_set(dir.path(), "test-passkey");
        setup_test_db(dir.path(), Some(keys.db_key()));
        let point = ReplayedPoint {
            data_dir: dir.path().to_path_buf(),
            plaintext: b"not a database, so it cannot be written as an encrypted one".to_vec(),
        };

        let error = point.restore(Some(&keys)).unwrap_err();

        assert_eq!(error.to_string(), "failed to encrypt the restored database");
        assert_eq!(live_rows(dir.path(), Some(&keys)).unwrap(), ["initial"]);
    }

    #[test]
    fn restore_plaintext_over_corrupt_live_database() {
        restore_over_corrupt_live_database(None);
    }

    #[test]
    fn restore_encrypted_over_corrupt_live_database() {
        restore_over_corrupt_live_database(Some("test-passkey"));
    }

    #[test]
    fn restore_reports_sidecar_removal_errors_before_creating_database() {
        for suffix in ["-wal", "-shm", "-journal"] {
            let dir = tempfile::TempDir::new().unwrap();
            let db_path = setup_test_db(dir.path(), None);
            crate::snapshot::create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
            let index = load_index(&dir.path().join("backups/index.json")).unwrap();
            std::fs::remove_file(&db_path).unwrap();
            let sidecar_path = dir.path().join(format!("data.db{suffix}"));
            std::fs::create_dir(&sidecar_path).unwrap();

            let error = restore_to_point(dir.path(), &index.entries[0].id, None, None).unwrap_err();

            match error {
                BackupError::Io { path, source, .. } => {
                    assert_eq!(path, sidecar_path);
                    assert_ne!(source.kind(), std::io::ErrorKind::NotFound);
                }
                other => panic!("expected a sidecar removal error, got {other:?}"),
            }
            assert!(!db_path.exists(), "restore must stop before replacement");
        }
    }

    #[test]
    fn restore_preserves_live_database_when_safety_wal_copy_fails() {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = setup_test_db(dir.path(), None);
        crate::snapshot::create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
        let index = load_index(&dir.path().join("backups/index.json")).unwrap();
        let db_bytes = std::fs::read(&db_path).unwrap();
        let wal_path = dir.path().join("data.db-wal");
        let shm_path = dir.path().join("data.db-shm");
        std::fs::create_dir(&wal_path).unwrap();
        std::fs::write(&shm_path, b"preserve-shm").unwrap();

        let error = restore_to_point(dir.path(), &index.entries[0].id, None, None).unwrap_err();

        match error {
            BackupError::CopyLiveDatabase { path, source } => {
                assert_eq!(path, wal_path);
                assert_ne!(source.kind(), std::io::ErrorKind::NotFound);
            }
            other => panic!("expected a safety WAL staging error, got {other:?}"),
        }
        assert_eq!(std::fs::read(&db_path).unwrap(), db_bytes);
        assert!(wal_path.is_dir());
        assert_eq!(std::fs::read(&shm_path).unwrap(), b"preserve-shm");
    }

    #[test]
    fn same_second_restores_publish_distinct_names_and_remove_earlier_files() {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = setup_test_db(dir.path(), None);
        crate::snapshot::create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
        let index = load_index(&dir.path().join("backups/index.json")).unwrap();
        let point = &index.entries[0].id;
        let time = "2026-01-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let safety_dir = dir.path().join("pre_restore");
        let first = safety_dir.join("pre-restore-20260101T000000Z.db");
        let second = safety_dir.join("pre-restore-20260101T000000Z-2.db");

        add_row(&db_path, "before first restore");
        let first_bytes = std::fs::read(&db_path).unwrap();
        std::fs::write(with_suffix(&db_path, "-wal"), b"first WAL").unwrap();
        replay_point(dir.path(), point, None, None)
            .unwrap()
            .restore_at(None, time)
            .unwrap();
        assert_eq!(std::fs::read(&first).unwrap(), first_bytes);
        assert_eq!(
            std::fs::read(with_suffix(&first, "-wal")).unwrap(),
            b"first WAL"
        );

        add_row(&db_path, "before second restore");
        let second_bytes = std::fs::read(&db_path).unwrap();
        std::fs::write(with_suffix(&second, "-wal"), b"orphaned WAL").unwrap();
        replay_point(dir.path(), point, None, None)
            .unwrap()
            .restore_at(None, time)
            .unwrap();

        assert_eq!(std::fs::read(&second).unwrap(), second_bytes);
        assert_eq!(std::fs::read_dir(safety_dir).unwrap().count(), 1);
    }

    /// A directory whose backup point was restored once, the id of that point, and the safety copy
    /// with the row "in no backup".
    fn restored_once() -> (tempfile::TempDir, String, PathBuf) {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = setup_test_db(dir.path(), None);
        crate::snapshot::create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
        let mut index = load_index(&dir.path().join("backups/index.json")).unwrap();
        let point = index.entries.remove(0).id;
        add_row(&db_path, "in no backup");
        restore_to_point(dir.path(), &point, None, None).unwrap();
        let earlier = safety_copies(dir.path()).remove(0);
        (dir, point, earlier)
    }

    #[test]
    fn a_restore_that_fails_after_its_safety_copy_keeps_the_earlier_one() {
        let (dir, point, earlier) = restored_once();
        // A folder in the place of a file that the restore removes once the safety copy is made.
        let shared_memory = with_suffix(&dir.path().join("data.db"), "-shm");
        std::fs::create_dir(&shared_memory).unwrap();

        let refused = restore_to_point(dir.path(), &point, None, None);

        assert!(
            matches!(&refused, Err(BackupError::Io { path, .. }) if *path == shared_memory),
            "{refused:?}"
        );
        assert_eq!(safety_copies(dir.path()).len(), 2);
        assert_eq!(
            rows_of(&earlier, None).unwrap(),
            ["initial", "in no backup"]
        );
        std::fs::remove_dir(&shared_memory).unwrap();
        restore_to_point(dir.path(), &point, None, None).unwrap();
        assert_eq!(safety_copies(dir.path()).len(), 1);
        assert!(!earlier.exists());
    }

    /// A power cut can still undo such a restore, and the earlier copy is then the one to go back to.
    #[cfg(unix)]
    #[test]
    fn a_restore_that_cannot_be_flushed_keeps_the_earlier_safety_copy() {
        use std::os::unix::fs::PermissionsExt as _;

        let (dir, point, earlier) = restored_once();
        let set_mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let data_dir = dir.path().to_path_buf();

        // Files in it can still be removed, but it does not open to be flushed.
        let unflushed = doing_after(
            "database",
            move || set_mode(&data_dir, 0o300),
            || restore_to_point(dir.path(), &point, None, None),
        );

        set_mode(dir.path(), 0o700);
        assert!(
            matches!(unflushed, Err(BackupError::FlushReplacedDatabase(_))),
            "{unflushed:?}"
        );
        assert_eq!(live_rows(dir.path(), None).unwrap(), RESTORED);
        assert!(earlier.exists());
    }

    #[test]
    fn a_restore_that_cannot_remove_the_earlier_safety_copy_is_done_and_names_it() {
        let (dir, point, earlier) = restored_once();
        let copy = earlier.clone();

        // A folder in its place is not removed as a file is.
        let restored = doing_after(
            "database",
            move || {
                std::fs::remove_file(&copy).unwrap();
                std::fs::create_dir(&copy).unwrap();
            },
            || restore_to_point(dir.path(), &point, None, None),
        );

        assert!(
            matches!(&restored, Err(BackupError::EarlierSafetyCopyKept { path, .. }) if *path == earlier),
            "{restored:?}"
        );
        assert_eq!(live_rows(dir.path(), None).unwrap(), RESTORED);
    }

    #[test]
    fn a_restore_over_an_emptied_database_keeps_the_earlier_safety_copy() {
        for leftover_log in [false, true] {
            let (dir, point, earlier) = restored_once();
            let db_path = dir.path().join("data.db");
            std::fs::write(&db_path, "").unwrap();
            if leftover_log {
                std::fs::write(with_suffix(&db_path, "-wal"), "the latest changes").unwrap();
            }

            restore_to_point(dir.path(), &point, None, None).unwrap();

            assert_eq!(live_rows(dir.path(), None).unwrap(), RESTORED);
            assert_eq!(
                rows_of(&earlier, None).unwrap(),
                ["initial", "in no backup"]
            );
            let logs: Vec<_> = safety_copies(dir.path())
                .iter()
                .filter(|copy| **copy != earlier)
                .map(|copy| std::fs::read_to_string(with_suffix(copy, "-wal")).unwrap())
                .collect();
            assert_eq!(logs.len(), usize::from(leftover_log), "no empty copy");
            assert!(logs.iter().all(|log| log == "the latest changes"));
        }
    }

    #[test]
    fn a_folder_named_like_a_safety_copy_is_left_alone_and_the_restore_succeeds() {
        let dir = tempfile::TempDir::new().unwrap();
        setup_test_db(dir.path(), None);
        crate::snapshot::create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
        let index = load_index(&dir.path().join("backups").join("index.json")).unwrap();
        let folder = dir.path().join("pre_restore").join("pre-restore-folder");
        std::fs::create_dir_all(&folder).unwrap();

        let restored = restore_to_point(dir.path(), &index.entries[0].id, None, None);

        assert!(restored.is_ok(), "{restored:?}");
        assert!(folder.is_dir(), "the folder is not a safety file");
    }

    #[test]
    fn a_chain_replayer_replays_every_point_as_a_single_replay_does_and_opens_a_base_once() {
        let dir = tempfile::TempDir::new().unwrap();
        let keys = key_set(dir.path(), "pw");
        let db_path = setup_test_db(dir.path(), Some(keys.db_key()));
        let two_points_per_chain = BackupConfig {
            rebase_hard_ceiling: 1,
            ..BackupConfig::default()
        };
        for _ in 0..4 {
            crate::snapshot::create_snapshot(dir.path(), Some(&keys), &two_points_per_chain)
                .unwrap();
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(&keys.db_key().key_pragma()).unwrap();
            conn.execute("INSERT INTO test (value) VALUES ('more')", [])
                .unwrap();
        }
        let backups_dir = dir.path().join("backups");
        let index = crate::index::load_index(&backups_dir.join("index.json")).unwrap();
        let points = [0, 1, 2, 3, 1].map(|at: usize| index.point(&index.entries[at].id).unwrap());
        assert_ne!(points[1].base.id, points[3].base.id, "two chains");
        let kek = Some(keys.backup_key());

        let mut replayer = ChainReplayer::new(&backups_dir);
        for point in points {
            let single = replay(&backups_dir, point, kek).unwrap();
            assert_eq!(*replayer.replay(point, kek).unwrap(), *single);
        }

        assert!(
            replayer.replay(points[1], Some(&[0; 32])).is_err(),
            "a base opened with one key is not lent to another"
        );
        replayer.replay(points[1], kek).unwrap();
        std::fs::remove_file(backups_dir.join(&points[1].base.filename)).unwrap();
        assert!(replayer.replay(points[1], kek).is_ok(), "it is still open");
    }
}

#[cfg(test)]
mod archived_tests {
    use crate::crypto::{compute_kek_fingerprint, encrypt_payload, wrap_dek};
    use crate::format::encode_base_blob;
    use crate::index::{
        BackupEntry, BackupIndex, BackupType, FingerprintField, SCHEMA_VERSION, backup_filename,
        save_index,
    };
    use crate::test_support::key_set;
    use chrono::Utc;
    use tempfile::TempDir;

    const ID: &str = "20260421T030000.000Z";

    #[test]
    fn a_refused_restore_of_an_archived_chain_says_only_what_is_known_of_the_passkey() {
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path();
        let backups_dir = data_dir.join("backups");
        std::fs::create_dir_all(&backups_dir).unwrap();
        let [current, archived, other] =
            ["current", "archived", "other"].map(|passkey| key_set(data_dir, passkey));
        let fingerprint = compute_kek_fingerprint(archived.backup_key());
        let dek = [7u8; 32];
        let filename = backup_filename(ID, &crate::index::BackupFileKind::Base);
        let path = backups_dir.join(&filename);
        let wrapped = wrap_dek(&dek, archived.backup_key()).unwrap();
        let payload = encrypt_payload(b"x", &dek).unwrap();
        let intact = encode_base_blob(&wrapped, &payload);
        let damaged = encode_base_blob(&wrapped, &vec![0; payload.len()]);
        let overwritten = vec![0; intact.len()];
        let known = || FingerprintField::Known(fingerprint.clone());

        let needs_known = format!("earlier passkey, with the fingerprint {fingerprint}. Give");
        let wrong = format!(
            "that one has the fingerprint {fingerprint}, and the one given has {}",
            compute_kek_fingerprint(other.backup_key())
        );
        let either = "this can be a wrong passkey or a damaged backup file";
        let damage = format!("the backup file {} is damaged", path.display());
        for (made_with, file, given, expected) in [
            (known(), &intact, None, needs_known.as_str()),
            (known(), &intact, Some(&other), &wrong),
            (known(), &damaged, Some(&archived), &damage),
            (known(), &overwritten, Some(&archived), &damage),
            (
                FingerprintField::Unknown,
                &intact,
                None,
                "earlier passkey, and the index does not say which. Give",
            ),
            (FingerprintField::Unknown, &intact, Some(&other), either),
            (
                FingerprintField::Unknown,
                &damaged,
                Some(&archived),
                &damage,
            ),
        ] {
            std::fs::write(&path, file).unwrap();
            let index = BackupIndex {
                version: SCHEMA_VERSION,
                unusable: Vec::new(),
                entries: vec![BackupEntry {
                    id: ID.to_owned(),
                    entry_type: BackupType::Base,
                    filename: filename.clone(),
                    base_id: None,
                    plaintext_hash: "u".into(),
                    file_hash: "u".into(),
                    plaintext_size: 1,
                    stored_size: 0,
                    encrypted: true,
                    created_at: Utc::now(),
                    wrapped_dek: Some(wrapped.clone()),
                    kek_fingerprint: Some(made_with),
                    found_damaged: None,
                }],
            };
            save_index(&backups_dir.join("index.json"), &index).unwrap();

            let error = super::restore_to_point(data_dir, ID, Some(&current), given).unwrap_err();

            assert!(error.to_string().contains(expected), "{error}");
        }
    }
}
