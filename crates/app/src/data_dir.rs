//! Opening and unlocking a data directory.
//!
//! A data directory is one of three kinds, told apart by its marker files: no `data.db` and no
//! `.salt` is a first run; `data.db` with a `.salt` is encrypted; `data.db` alone is plaintext. An
//! empty `data.db`, which `SQLite` leaves when it is killed before its first write, counts as none: it
//! would open with any passkey.
//!
//! Without a `data.db`, three more kinds are refused. A `.salt` alone is a half-finished set-up
//! ([`SaltWithoutDatabase`]). Backup files show that the database is lost ([`DatabaseLost`]), and
//! encrypted ones without a `.salt` that this file is lost with it ([`SaltLost`]).
//!
//! Opening a directory takes the writer lock, which the returned [`OpenedDataDir`] keeps until
//! dropped.
//!
//! The operations that touch the database take the directory path rather than the
//! [`OpenedDataDir`], so a caller can move them onto a worker thread: passkey derivation is
//! deliberately slow. They do not take the lock themselves; the caller must hold it.

use std::path::{Path, PathBuf};
use std::{fmt, io};

use adamantine_backup::BackupError;
use adamantine_backup::index::{
    BackupIndex, backup_file_ids, holds_encrypted_base, load_index, refuse_other_version,
};
use adamantine_core::crypto::{
    self, CryptoError, DerivedKey, KeySet, SALT_LEN, derive_key_set, holds_database,
    sqlite_sidecars,
};
use adamantine_core::text::error_chain;
use adamantine_storage::db::Database;
use adamantine_storage::{DbError, OlderDatabase};
use rusqlite::ErrorCode;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::backup_rebuild::RebuildError;
use crate::backup_restore::RestoreError;
use crate::data_dir_validation::DataDirCheckError;
use crate::database_replace::DatabaseReplaceError;
use crate::writer_lock::{WriterLock, WriterLockError};

pub(crate) const DATABASE_FILE: &str = "data.db";
pub(crate) const SALT_FILE: &str = ".salt";
pub(crate) const BACKUP_INDEX_FILE: &str = "backups/index.json";

/// The release channel of a build that was not given one: a developer build.
pub const DEV_CHANNEL: &str = "unknown";

/// Set to exactly `1` to let a developer build use the platform default data directory.
pub const DEV_DEFAULT_DATA_DIR_ENV: &str = "ADAMANTINE_DEV_DEFAULT_DATA_DIR";

/// What a data directory holds, which decides how it is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataDirState {
    FirstRun,
    Encrypted,
    Plaintext,
}

#[derive(Debug, Error)]
pub enum DataDirError {
    #[error(transparent)]
    Lock(#[from] WriterLockError),
    #[error("failed to create data directory {}", .path.display())]
    CreateDir {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Inspect(#[from] InspectError),
    #[error(transparent)]
    SaltWithoutDatabase(#[from] SaltWithoutDatabase),
    #[error(transparent)]
    DatabaseLost(#[from] DatabaseLost),
    #[error(transparent)]
    SaltLost(#[from] SaltLost),
    #[error("data directory {} is {found:?}, but this operation needs {expected:?}", .path.display())]
    UnexpectedState {
        path: PathBuf,
        expected: DataDirState,
        found: DataDirState,
    },
    #[error(transparent)]
    Salt(#[from] CryptoError),
    #[error(
        "the database in {} cannot be read as plaintext; if it is encrypted, its .salt file is missing",
        .path.display()
    )]
    PlaintextUnreadable {
        path: PathBuf,
        #[source]
        source: Box<DbError>,
    },
    #[error(transparent)]
    OlderDatabase(#[from] OlderDatabase),
    #[error("failed to open the database in {}", .path.display())]
    Storage {
        path: PathBuf,
        #[source]
        source: Box<DbError>,
    },
}

/// Why the files of a data directory do not say what it holds. It names the one that failed.
#[derive(Debug, Error)]
pub enum InspectError {
    #[error("failed to inspect {}", .path.display())]
    File {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Backups(#[from] BackupError),
    /// The database is lost (see [`DatabaseLost`]), and no backup of it can be restored, because
    /// `index` refuses the backup index for its version.
    #[error(
        "the database in {} is missing or empty, and {index}. Keep the .salt file, because no \
         backup opens without it",
        .path.display()
    )]
    DatabaseLost {
        path: PathBuf,
        index: Box<BackupError>,
    },
}

fn exists(path: &Path) -> Result<bool, InspectError> {
    path.try_exists().map_err(|source| InspectError::File {
        path: path.to_path_buf(),
        source,
    })
}

/// Whether `data.db` in the directory `path` holds a database (see [`holds_database`]).
pub(crate) fn has_database(path: &Path) -> Result<bool, InspectError> {
    let database = path.join(DATABASE_FILE);
    holds_database(&database).map_err(|source| InspectError::File {
        path: database,
        source,
    })
}

/// A data directory with a `.salt` and neither a database nor backups: a set-up that was cut short,
/// or a database that was moved away and opens only with that `.salt`.
#[derive(Debug, Error)]
#[error(
    "the data directory {} has .salt, but data.db is missing or empty and there are no backups. \
     Put data.db back if you still have it. To start fresh, {}",
    .path.display(),
    start_elsewhere(".salt and data.db")
)]
pub struct SaltWithoutDatabase {
    pub(crate) path: PathBuf,
}

/// A data directory whose database is gone while backups of it remain.
#[derive(Debug, Error)]
#[error(
    "the database in {} is missing or empty, but there are backups of it: {way_back}. {advice}",
    .path.display()
)]
pub struct DatabaseLost {
    path: PathBuf,
    way_back: RestoreCommands,
    advice: String,
}

impl DatabaseLost {
    /// Whether the directory `path` lost its database: `data.db` is missing or empty, and there are
    /// backup files. One whose `.salt` is lost as well is a [`SaltLost`] instead. Without a `.salt`
    /// the backups are not encrypted.
    ///
    /// Errors with [`InspectError::DatabaseLost`] when the backup index is of another version, or as
    /// [`SaltLost::find`] does.
    pub fn find(path: &Path) -> Result<Option<Self>, InspectError> {
        if has_database(path)? || SaltLost::find(path)?.is_some() {
            return Ok(None);
        }
        refuse_other_version(&path.join(BACKUP_INDEX_FILE)).map_err(|index| {
            InspectError::DatabaseLost {
                path: path.to_path_buf(),
                index: Box::new(index),
            }
        })?;
        let Some(way_back) = way_back(path)? else {
            return Ok(None);
        };
        // Encrypted backups open only with keys derived from the `.salt`, so nothing may suggest
        // removing it.
        let advice = if exists(&path.join(SALT_FILE))? {
            "Keep the .salt file, because no backup opens without it".to_owned()
        } else {
            format!("To start fresh, {}", start_elsewhere(BACKUPS_FOLDER))
        };
        Ok(Some(Self {
            path: path.to_path_buf(),
            way_back,
            advice,
        }))
    }
}

const BACKUPS_FOLDER: &str = "the backups folder";

/// How to begin again without `files`, which the directory must not lose. Moving only them out
/// would not do: a `--data` directory that then holds a `config.toml` and no data is refused as a
/// foreign one.
fn start_elsewhere(files: &str) -> String {
    format!(
        "use another, empty data directory, or move everything, {files} included, out of this one \
         first"
    )
}

/// A data directory that lost both its database and its `.salt` while encrypted backups of it remain.
/// It must not be set up again: beside a new `.salt`, every message about those backups would blame
/// the passkey instead of the loss.
#[derive(Debug, Error)]
#[error(
    "{cause}. If you have no copy of the .salt file, you can start fresh: {}",
    start_elsewhere(BACKUPS_FOLDER)
)]
pub struct SaltLost {
    cause: String,
}

impl SaltLost {
    /// Whether the directory `path` has encrypted backups and neither a `.salt` nor a database
    /// (`data.db` is missing or empty).
    ///
    /// The backup index says whether a backup is encrypted, and so do the full backup files, which
    /// an index rebuilt without the salt leaves out. Diffs do not tell (see
    /// [`holds_encrypted_base`]), so with only diffs that no index lists the directory still counts
    /// as one whose backups are not encrypted ([`DatabaseLost`]).
    ///
    /// Errors with the refusal of a backup index of another version, whatever is in the folder:
    /// how the backups of that version say that they are encrypted is not known here.
    pub fn find(path: &Path) -> Result<Option<Self>, InspectError> {
        if exists(&path.join(SALT_FILE))? || has_database(path)? {
            return Ok(None);
        }
        let backups_dir = path.join("backups");
        let index_path = path.join(BACKUP_INDEX_FILE);
        refuse_other_version(&index_path)?;
        let index = load_index(&index_path)
            .inspect_err(|error| {
                tracing::warn!(error = %error_chain(error), "data_dir.backup_index_unreadable");
            })
            .ok();
        let lists_an_encrypted_backup = index
            .as_ref()
            .is_some_and(|index| index.entries.iter().any(|entry| entry.encrypted));
        if !lists_an_encrypted_backup && !holds_encrypted_base(&backups_dir)? {
            return Ok(None);
        }
        let mut cause = BackupError::SaltMissing {
            path: path.join(SALT_FILE),
        }
        .to_string();
        let index = index.filter(|index| !index.entries.is_empty());
        if index.is_some() && !lists_an_encrypted_backup {
            let command = encrypted_cli_command(path, &adamantine_config::default_data_dir());
            cause.push_str(&format!(
                ". The backup index leaves the encrypted backups out, so once the file is back, \
                 first run `{command} recover rebuild-index`"
            ));
        }
        if index.is_some_and(|index| lists_an_open_point(&index, &backups_dir)) {
            // Not `cli_command`: what a restore brings back here is a plaintext directory.
            let RestoreCommands { list, restore } =
                RestoreCommands::through(&plaintext_cli_command(path));
            cause.push_str(&format!(
                ". Backups that are not encrypted open without it: `{list}` shows \"no\" \
                 under Encrypted for them, and `{restore}` brings one back"
            ));
        }
        Ok(Some(Self { cause }))
    }

    /// What is wrong, how to put it right, and how to bring back a backup that opens without the
    /// `.salt` if there is one. How to start fresh is left out.
    pub fn cause(&self) -> &str {
        &self.cause
    }
}

/// Whether `index` lists a point that opens without any key: neither it nor the base it needs is
/// encrypted, and the files of both are in `backups_dir`.
fn lists_an_open_point(index: &BackupIndex, backups_dir: &Path) -> bool {
    index
        .entries
        .iter()
        .filter_map(|entry| index.point(&entry.id).ok())
        .any(|point| {
            point
                .entries()
                .all(|entry| !entry.encrypted && backups_dir.join(&entry.filename).is_file())
        })
}

/// What to do about a database that did not open, when its file may be damaged and there are
/// backups to go back to.
#[derive(Debug)]
pub struct DamageAdvice {
    /// What is wrong, or what to do first when that may put it right.
    first: &'static str,
    /// What is wrong if `first` was of no help, for damage that shows as something else.
    otherwise: Option<&'static str>,
    /// `Err` when the backups could not be listed.
    way_back: Result<RestoreCommands, BackupError>,
}

impl DamageAdvice {
    /// The advice as sentences, for a terminal. `app` is what the reader knows the desktop app
    /// as, which has to close before a restore.
    pub fn in_sentences(&self, app: &str) -> String {
        let (first, way_back) = (self.first, self.steps(app));
        let way_back = match &self.way_back {
            Ok(commands) => format!("{way_back}, then: {commands}."),
            Err(_) => way_back,
        };
        match self.otherwise {
            Some(otherwise) => format!("{first} {otherwise} {way_back}"),
            None => format!("{first}\n{way_back}"),
        }
    }

    /// The advice as paragraphs with each command on a line of its own, for a dialog or a screen.
    /// `app` as in [`Self::in_sentences`].
    pub fn in_paragraphs(&self, app: &str) -> String {
        let otherwise = self
            .otherwise
            .map_or_else(String::new, |otherwise| format!("{otherwise} "));
        let steps = self.steps(app);
        let commands = match &self.way_back {
            Ok(RestoreCommands { list, restore }) => format!(
                ". The first command shows the backups, the second brings one back:\n{list}\n{restore}"
            ),
            Err(_) => String::new(),
        };
        format!("{}\n\n{otherwise}{steps}{commands}", self.first)
    }

    /// What comes before the commands, without a full stop, or why there are none.
    fn steps(&self, app: &str) -> String {
        match &self.way_back {
            Ok(_) => format!(
                "A restore replaces your current sessions with those of the backup. To do that, \
                 close {app}"
            ),
            Err(error) => format!("The backups could not be listed: {}.", error_chain(error)),
        }
    }
}

/// The [`DamageAdvice`] for `error`, of opening the database of `path`, or `None` when the error is
/// no sign of damage or there is no backup. Damage to the first page looks like a wrong key, so the
/// advice then is to check the passkey first.
pub fn damage_advice(
    path: &Path,
    error: &(dyn std::error::Error + 'static),
) -> Option<DamageAdvice> {
    let encrypted = path.join(SALT_FILE).exists();
    let (first, otherwise) = error_causes(error).find_map(|cause| {
        let code = cause
            .downcast_ref()
            .and_then(rusqlite::Error::sqlite_error_code);
        match (cause.downcast_ref(), code) {
            (_, Some(ErrorCode::DatabaseCorrupt)) => Some(("The database is damaged.", None)),
            (Some(UnlockError::WrongPasskey), _) => Some(CHECK_THE_PASSKEY),
            (_, Some(ErrorCode::NotADatabase)) if encrypted => Some(CHECK_THE_PASSKEY),
            (_, Some(ErrorCode::NotADatabase)) => Some(PUT_THE_SALT_BACK),
            _ => None,
        }
    })?;
    Some(DamageAdvice {
        first,
        otherwise,
        way_back: way_back(path).transpose()?,
    })
}

const CHECK_THE_PASSKEY: (&str, Option<&str>) = (
    "Check Caps Lock and the keyboard layout, and whether the passkey was changed.",
    Some("If you are sure it is right, the database or its .salt file may be damaged."),
);

const PUT_THE_SALT_BACK: (&str, Option<&str>) = (
    "If your data was encrypted, put the .salt file back first: no backup opens without it.",
    Some("If it was not, the database is damaged."),
);

fn error_causes<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> impl Iterator<Item = &'a (dyn std::error::Error + 'static)> {
    std::iter::successors(Some(error), |error| error.source())
}

/// The refusal, in `error` or its causes, of a database, a copy, a backup or a backup index that a
/// version before 4.0.0 made. No key opens what is refused, so the refusal is all there is to say.
pub fn made_before_4_0_0<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a (dyn std::error::Error + 'static)> {
    error_causes(error).find(|cause| {
        matches!(cause.downcast_ref(), Some(DbError::OlderDatabase(_)))
            || matches!(
                cause.downcast_ref(),
                Some(DatabaseReplaceError::OlderDatabase(_))
            )
            || matches!(cause.downcast_ref(), Some(RestoreError::OlderBackup))
            || matches!(
                as_backup_error(*cause),
                Some(BackupError::OlderIndex { .. })
            )
            || matches!(cause.downcast_ref(), Some(DataDirError::OlderDatabase(_)))
            || matches!(
                cause.downcast_ref(),
                Some(UnlockError::Directory(DataDirError::OlderDatabase(_)))
            )
    })
}

/// The error of the backup crate that `error` is or stands for.
fn as_backup_error<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<&'a BackupError> {
    if let Some(RebuildError::Backup(error)) = error.downcast_ref() {
        return Some(error);
    }
    let inspection = match (error.downcast_ref(), error.downcast_ref()) {
        (Some(DataDirError::Inspect(error)), _) | (_, Some(DataDirCheckError::Inspect(error))) => {
            Some(error)
        }
        _ => error.downcast_ref(),
    };
    match inspection {
        Some(InspectError::Backups(error)) => Some(error),
        Some(InspectError::DatabaseLost { index, .. }) => Some(index),
        _ => error.downcast_ref(),
    }
}

/// Whether `error` or one of its causes refuses a database, a backup or a backup index that a newer
/// version made.
pub fn made_by_newer_version(error: &(dyn std::error::Error + 'static)) -> bool {
    error_causes(error).any(|cause| {
        let database_error = cause
            .downcast_ref::<Box<DbError>>()
            .map(Box::as_ref)
            .or_else(|| cause.downcast_ref());
        matches!(database_error, Some(DbError::SchemaNewer { .. }))
            || matches!(cause.downcast_ref(), Some(RestoreError::NewerBackup { .. }))
            || matches!(as_backup_error(cause), Some(BackupError::NewerIndex { .. }))
    })
}

/// The `admc` commands that show the backups of a directory and bring one back.
#[derive(Debug)]
struct RestoreCommands {
    list: String,
    restore: String,
}

impl RestoreCommands {
    /// The commands as `command`, which is `admc` on the directory, runs them.
    fn through(command: &str) -> Self {
        Self {
            list: format!("{command} recover list"),
            restore: format!("{command} recover restore <id>"),
        }
    }
}

impl fmt::Display for RestoreCommands {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { list, restore } = self;
        write!(
            formatter,
            "`{list}` shows the backups and `{restore}` brings one back"
        )
    }
}

/// The commands that bring the chats of the directory `path` back from its backups, or `None` when
/// it has no backup files. Errors with the refusal of a backup index of another version, which both
/// commands refuse too.
fn way_back(path: &Path) -> Result<Option<RestoreCommands>, BackupError> {
    refuse_other_version(&path.join(BACKUP_INDEX_FILE))?;
    if backup_file_ids(&path.join("backups"))?.is_empty() {
        return Ok(None);
    }
    Ok(Some(RestoreCommands::through(&cli_command(path))))
}

#[derive(Debug, Error)]
pub enum UnlockError {
    /// The passkey does not decrypt the database.
    #[error("wrong passkey")]
    WrongPasskey,
    #[error(transparent)]
    Directory(#[from] DataDirError),
    #[error("failed to derive the encryption keys")]
    KeyDerivation(#[source] CryptoError),
    #[error("failed to open the database in {}", .path.display())]
    Storage {
        path: PathBuf,
        #[source]
        source: Box<DbError>,
    },
}

/// A data directory whose writer lock this process holds.
#[derive(Debug)]
pub struct OpenedDataDir {
    path: PathBuf,
    state: DataDirState,
    lock: WriterLock,
}

impl OpenedDataDir {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn state(&self) -> DataDirState {
        self.state
    }

    /// The database file inside the directory.
    pub fn database_path(&self) -> PathBuf {
        self.path.join(DATABASE_FILE)
    }

    /// Refuses the directory after all: releases the writer lock and removes the lock files
    /// that taking it created.
    pub fn discard(self) {
        self.lock.discard();
    }
}

/// Whether a developer build must refuse the platform default data directory: the channel is
/// [`DEV_CHANNEL`], no data directory was given, and [`DEV_DEFAULT_DATA_DIR_ENV`] is not exactly
/// `1`. Release builds have no gate.
pub fn dev_build_refuses_default_data_dir(
    channel: &str,
    data_given: bool,
    opt_in: Option<&str>,
) -> bool {
    channel == DEV_CHANNEL && !data_given && opt_in != Some("1")
}

/// Creates `path` when missing, takes its writer lock and classifies it.
///
/// Errors with `Lock(Held { pid, .. })` while another process writes to the directory, and with
/// [`DataDirError::SaltWithoutDatabase`] for a half-finished set-up, and with
/// [`DataDirError::DatabaseLost`] when only backups of the database remain, or with
/// [`DataDirError::SaltLost`] when their `.salt` is gone too. A directory refused
/// after the lock is taken is left without the lock files that taking it created.
pub fn open_data_dir(path: &Path) -> Result<OpenedDataDir, DataDirError> {
    std::fs::create_dir_all(path).map_err(|source| DataDirError::CreateDir {
        path: path.to_path_buf(),
        source,
    })?;
    let lock = WriterLock::acquire(path)?;
    match classify(path) {
        Ok(state) => Ok(OpenedDataDir {
            path: path.to_path_buf(),
            state,
            lock,
        }),
        Err(error) => {
            lock.discard();
            Err(error)
        }
    }
}

/// Reads the marker files of `path`.
pub fn classify(path: &Path) -> Result<DataDirState, DataDirError> {
    let has_database = has_database(path)?;
    let has_salt = exists(&path.join(SALT_FILE))?;
    if let Some(lost) = DatabaseLost::find(path)? {
        return Err(lost.into());
    }
    if let Some(lost) = SaltLost::find(path)? {
        return Err(lost.into());
    }
    match (has_database, has_salt) {
        (false, false) => Ok(DataDirState::FirstRun),
        (true, true) => Ok(DataDirState::Encrypted),
        (true, false) => Ok(DataDirState::Plaintext),
        (false, true) => Err(SaltWithoutDatabase {
            path: path.to_path_buf(),
        }
        .into()),
    }
}

/// How `admc` is called on `path` once it holds data. Plain `admc` only reaches the platform default,
/// and that one only when it is encrypted, since `--no-encrypt` needs `--data`.
///
/// Without a `.salt` the directory counts as plaintext, unless its newest backup is encrypted: then
/// it has lost that file, and `--no-encrypt` is refused once it is back. A backup index that is
/// missing, empty or unreadable does not say, so the directory still counts as plaintext.
pub fn cli_command(path: &Path) -> String {
    cli_command_unless_default(path, &adamantine_config::default_data_dir())
}

fn cli_command_unless_default(path: &Path, default: &Path) -> String {
    let plaintext =
        matches!(path.join(SALT_FILE).try_exists(), Ok(false)) && !newest_backup_is_encrypted(path);
    if plaintext {
        plaintext_cli_command(path)
    } else {
        encrypted_cli_command(path, default)
    }
}

fn encrypted_cli_command(path: &Path, default: &Path) -> String {
    if path == default {
        "admc".to_owned()
    } else {
        format!("admc {}", data_flag(path))
    }
}

fn plaintext_cli_command(path: &Path) -> String {
    format!("admc {} --no-encrypt", data_flag(path))
}

/// Whether the backup index of the directory `path` says that its newest backup is encrypted. An
/// index that cannot be read says nothing.
fn newest_backup_is_encrypted(path: &Path) -> bool {
    load_index(&path.join(BACKUP_INDEX_FILE))
        .is_ok_and(|index| index.entries.last().is_some_and(|newest| newest.encrypted))
}

/// The flag that gives `admc` the directory `path`, quoted for a shell.
pub fn data_flag(path: &Path) -> String {
    format!("--data {}", quote_path(&path.to_string_lossy()))
}

#[cfg(not(windows))]
fn quote_path(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\\''"))
}

#[cfg(windows)]
fn quote_path(path: &str) -> String {
    // Windows argv parsing doubles backslashes before a literal or closing quote.
    let mut quoted = String::from("\"");
    let mut backslashes = 0;
    for ch in path.chars() {
        match ch {
            '\\' => backslashes += 1,
            ch => {
                let escapes = if ch == '"' {
                    2 * backslashes + 1
                } else {
                    backslashes
                };
                quoted.extend(std::iter::repeat_n('\\', escapes));
                quoted.push(ch);
                backslashes = 0;
            }
        }
    }
    quoted.extend(std::iter::repeat_n('\\', 2 * backslashes));
    quoted.push('"');
    quoted
}

fn require_state(path: &Path, expected: DataDirState) -> Result<(), DataDirError> {
    let found = classify(path)?;
    if found == expected {
        Ok(())
    } else {
        Err(DataDirError::UnexpectedState {
            path: path.to_path_buf(),
            expected,
            found,
        })
    }
}

pub(crate) fn is_not_a_database(error: &DbError) -> bool {
    error.sqlite_error_code() == Some(ErrorCode::NotADatabase)
}

/// Derives the keys from `passkey` and the directory's salt and opens the encrypted database.
/// Slow by design (Argon2): call it off the UI thread.
///
/// Errors with [`UnlockError::WrongPasskey`] when the key does not decrypt the database, which
/// is kept apart from [`UnlockError::Storage`] so a typo is not reported as damage.
pub fn unlock(path: &Path, passkey: Zeroizing<String>) -> Result<(Database, KeySet), UnlockError> {
    unlock_with_keys(path, derive_keys(path, passkey)?)
}

/// Derives the keys of the encrypted directory `path` from `passkey`, without checking that they
/// open its database. Slow by design (Argon2): call it off the UI thread.
pub fn derive_keys(path: &Path, passkey: Zeroizing<String>) -> Result<KeySet, UnlockError> {
    let salt = read_salt(path)?;
    derive_key_set(passkey, &salt).map_err(UnlockError::KeyDerivation)
}

/// The salt of the encrypted directory `path`, which binds a remembered device to it.
pub fn read_salt(path: &Path) -> Result<[u8; SALT_LEN], DataDirError> {
    require_state(path, DataDirState::Encrypted)?;
    Ok(crypto::read_salt(&path.join(SALT_FILE))?)
}

/// Opens the encrypted database of `path` with keys that were derived earlier, so no Argon2 runs.
///
/// Errors with [`UnlockError::WrongPasskey`] when the keys do not decrypt the database.
pub fn unlock_with_keys(path: &Path, keys: KeySet) -> Result<(Database, KeySet), UnlockError> {
    require_state(path, DataDirState::Encrypted)?;
    match open_database(path, Some(keys.db_key())) {
        Ok(opened) => Ok((opened, keys)),
        Err(DataDirError::Storage { source, .. }) if is_not_a_database(&source) => {
            Err(UnlockError::WrongPasskey)
        }
        Err(DataDirError::Storage { path, source }) => Err(UnlockError::Storage { path, source }),
        Err(error) => Err(error.into()),
    }
}

/// Creates the salt and an encrypted database in a first-run directory. Slow by design (Argon2):
/// call it off the UI thread. A failure part-way removes what it created, so the directory is
/// a first run again instead of a refused half-finished set-up.
pub fn set_up_passkey(
    path: &Path,
    passkey: Zeroizing<String>,
) -> Result<(Database, KeySet), DataDirError> {
    require_state(path, DataDirState::FirstRun)?;
    create_encrypted(path, passkey).inspect_err(|_| discard_partial_setup(path))
}

fn create_encrypted(
    path: &Path,
    passkey: Zeroizing<String>,
) -> Result<(Database, KeySet), DataDirError> {
    let salt: [u8; SALT_LEN] = crypto::load_or_create_salt(&path.join(SALT_FILE))?;
    let keys = derive_key_set(passkey, &salt)?;
    let database = open_database(path, Some(keys.db_key()))?;
    Ok((database, keys))
}

/// Opens the database of a plaintext directory.
///
/// Errors with [`DataDirError::PlaintextUnreadable`] for a database that is not plaintext, which
/// is what an encrypted database looks like when its salt has been lost.
pub fn open_plaintext(path: &Path) -> Result<Database, DataDirError> {
    require_state(path, DataDirState::Plaintext)?;
    open_database(path, None)
}

/// Creates a plaintext database in a first-run directory.
pub fn set_up_plaintext(path: &Path) -> Result<Database, DataDirError> {
    require_state(path, DataDirState::FirstRun)?;
    open_database(path, None).inspect_err(|_| discard_partial_setup(path))
}

/// Opens the main database in a directory whose writer lock the caller holds, creating it when
/// missing.
pub fn open_database(path: &Path, key: Option<&DerivedKey>) -> Result<Database, DataDirError> {
    Database::open(&path.join(DATABASE_FILE), key)
        .map_err(|source| database_open_error(path, key, source))
}

fn database_open_error(path: &Path, key: Option<&DerivedKey>, source: DbError) -> DataDirError {
    match source {
        DbError::OlderDatabase(older) => older.into(),
        source if key.is_none() && is_not_a_database(&source) => {
            DataDirError::PlaintextUnreadable {
                path: path.to_path_buf(),
                source: Box::new(source),
            }
        }
        source => DataDirError::Storage {
            path: path.to_path_buf(),
            source: Box::new(source),
        },
    }
}

/// Removes the database files and the salt of a set-up that failed. Only called on a directory that
/// was a first run, so nothing removed here was there before, but for a `data.db` that was empty.
///
/// The salt goes last, and only once the others are gone: an encrypted database without it would be
/// taken for a plaintext one. A file that cannot be removed is logged and ends this; the directory
/// then reports [`SaltWithoutDatabase`] or an existing database next launch.
fn discard_partial_setup(path: &Path) {
    let database = path.join(DATABASE_FILE);
    let sidecars = sqlite_sidecars(&database);
    for file in std::iter::once(database)
        .chain(sidecars)
        .chain([path.join(SALT_FILE)])
    {
        if let Err(error) = std::fs::remove_file(&file)
            && error.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(path = %file.display(), error = %error_chain(&error), "data_dir.discard_partial_setup");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use adamantine_backup::index::{BackupIndex, SCHEMA_VERSION, load_index, save_index};
    use adamantine_backup::snapshot::create_snapshot;
    use adamantine_core::config::BackupConfig;
    use adamantine_core::text::error_chain;
    use adamantine_storage::db::migrations::stamp::stamp_newer_schema;
    use zeroize::Zeroizing;

    use super::{
        DataDirError, DataDirState, UnlockError, classify, cli_command_unless_default, data_flag,
        dev_build_refuses_default_data_dir, discard_partial_setup, open_data_dir, open_plaintext,
        set_up_passkey, set_up_plaintext, unlock,
    };
    use crate::data_dir_validation::{DataDirContents, validate_data_dir};
    use crate::writer_lock::{WriterLock, WriterLockError};

    const PASSKEY: &str = "correct horse battery staple";

    fn passkey(text: &str) -> Zeroizing<String> {
        Zeroizing::new(text.to_owned())
    }

    fn encrypted_directory_with_a_backup() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let (_database, keys) = set_up_passkey(dir.path(), passkey(PASSKEY)).unwrap();
        create_snapshot(dir.path(), Some(&keys), &BackupConfig::default()).unwrap();
        dir
    }

    #[test]
    fn the_cli_command_reaches_the_directory_as_it_is_encrypted() {
        let encrypted = tempfile::tempdir().unwrap();
        fs::write(encrypted.path().join(".salt"), [0; 16]).unwrap();
        let salt_lost = encrypted_directory_with_a_backup();
        fs::remove_file(salt_lost.path().join(".salt")).unwrap();
        let plaintext = tempfile::tempdir().unwrap();
        let elsewhere = Path::new("/elsewhere");
        for (directory, default, flags) in [
            (&encrypted, encrypted.path(), None),
            (&encrypted, elsewhere, Some("")),
            (&salt_lost, salt_lost.path(), None),
            (&salt_lost, elsewhere, Some("")),
            (&plaintext, plaintext.path(), Some(" --no-encrypt")),
            (&plaintext, elsewhere, Some(" --no-encrypt")),
        ] {
            let path = directory.path();
            let expected = flags.map_or_else(
                || "admc".to_owned(),
                |flags| format!("admc {}{flags}", data_flag(path)),
            );
            assert_eq!(cli_command_unless_default(path, default), expected);
        }
    }

    #[test]
    fn the_data_flag_quotes_the_path_for_a_shell() {
        #[cfg(not(windows))]
        let examples = [
            ("/elsewhere/chat files", "--data '/elsewhere/chat files'"),
            (
                "/elsewhere/ada's chat",
                r"--data '/elsewhere/ada'\''s chat'",
            ),
        ];
        #[cfg(windows)]
        let examples = [
            (r"C:\chat files\", r#"--data "C:\chat files\\""#),
            (r#"C:\ada"chat"#, r#"--data "C:\ada\"chat""#),
        ];
        for (path, flag) in examples {
            assert_eq!(data_flag(Path::new(path)), flag);
        }
    }

    #[test]
    fn a_refused_directory_keeps_no_lock_files_and_can_be_locked_again() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".salt"), [0; 16]).unwrap();

        assert!(matches!(
            open_data_dir(dir.path()),
            Err(DataDirError::SaltWithoutDatabase(_))
        ));
        assert!(!dir.path().join(".lock").exists());
        assert!(!dir.path().join(".lock.pid").exists());
        WriterLock::acquire(dir.path()).unwrap();
        assert!(!dir.path().join("data.db").exists());
    }

    #[test]
    fn a_database_is_encrypted_only_with_a_salt_beside_it() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("data.db"), "a database").unwrap();
        assert_eq!(classify(dir.path()).unwrap(), DataDirState::Plaintext);
        fs::write(dir.path().join(".salt"), "").unwrap();
        assert_eq!(classify(dir.path()).unwrap(), DataDirState::Encrypted);
    }

    /// A first set-up that is killed just after SQLite made its file leaves an empty one.
    #[test]
    fn beside_an_empty_database_file_a_directory_is_set_up_and_never_unlocked() {
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("data.db");
        fs::write(&database, "").unwrap();
        assert_eq!(classify(dir.path()).unwrap(), DataDirState::FirstRun);
        drop(set_up_passkey(dir.path(), passkey(PASSKEY)).unwrap());
        unlock(dir.path(), passkey(PASSKEY)).unwrap();

        for left in [Some(Vec::new()), None] {
            match &left {
                Some(empty) => fs::write(&database, empty).unwrap(),
                None => fs::remove_file(&database).unwrap(),
            }
            for text in [PASSKEY, "a typo", ""] {
                let Err(error) = unlock(dir.path(), passkey(text)) else {
                    panic!("{text:?} unlocked a directory without a database");
                };
                assert!(matches!(
                    error,
                    UnlockError::Directory(DataDirError::SaltWithoutDatabase(_))
                ));
                let message = error.to_string();
                let directory = dir.path().display().to_string();
                assert!(message.contains(&directory), "{message}");
                assert!(
                    message.contains(".salt and data.db included, out of this"),
                    "{message}"
                );
            }
            assert_eq!(fs::read(&database).ok(), left, "nothing was created");
        }
        assert!(dir.path().join(".salt").exists());
    }

    #[test]
    fn encrypted_backups_without_database_and_salt_are_refused_and_the_salt_is_named() {
        let dir = encrypted_directory_with_a_backup();
        let (salt, backups) = (dir.path().join(".salt"), dir.path().join("backups"));
        let (database, index) = (dir.path().join("data.db"), backups.join("index.json"));
        fs::remove_file(&salt).unwrap();
        let expected = format!(
            "{} is missing, and no encrypted backup opens without it, whatever the passkey; put it \
             back from a copy of the data directory, then try again. If you have no copy of the \
             .salt file, you can start fresh: use another, empty data directory, or move \
             everything, the backups folder included, out of this one first",
            salt.display()
        );
        let assert_refused = |state: &str| {
            let error = classify(dir.path()).expect_err(state);
            assert_eq!(error.to_string(), expected, "{state}");
        };

        fs::write(&database, "").unwrap();
        assert_refused("an empty database");
        fs::remove_file(&database).unwrap();
        assert_refused("no database");
        // The backup files say that they are encrypted when the index does not.
        save_index(&index, &BackupIndex::new()).unwrap();
        assert_refused("an empty index");
        fs::write(&index, "{").unwrap();
        assert_refused("an unreadable index");
        fs::remove_file(&index).unwrap();
        assert_refused("no index");
        // The files of another version may not say it, so its index is refused for its version.
        fs::rename(&backups, dir.path().join("moved-out")).unwrap();
        fs::create_dir(&backups).unwrap();
        for version in [SCHEMA_VERSION - 1, SCHEMA_VERSION + 1] {
            fs::write(&index, format!(r#"{{"version": {version}}}"#)).unwrap();
            let expected = load_index(&index).unwrap_err().to_string();
            assert_eq!(classify(dir.path()).unwrap_err().to_string(), expected);
            fs::write(&salt, [0; 16]).unwrap();
            let expected = format!(
                "the database in {} is missing or empty, and {expected}. Keep the .salt file, \
                 because no backup opens without it",
                dir.path().display()
            );
            assert_eq!(classify(dir.path()).unwrap_err().to_string(), expected);
            fs::remove_file(&salt).unwrap();
        }

        fs::remove_dir_all(&backups).unwrap();
        assert_eq!(classify(dir.path()).unwrap(), DataDirState::FirstRun);
    }

    #[test]
    fn a_lost_salt_names_the_way_back_only_when_a_listed_point_opens_without_it() {
        let dir = encrypted_directory_with_a_backup();
        for lost in ["data.db", ".salt"] {
            fs::remove_file(dir.path().join(lost)).unwrap();
        }
        let (backups, aside) = (dir.path().join("backups"), dir.path().join("aside"));
        fs::rename(&backups, &aside).unwrap();
        drop(set_up_plaintext(dir.path()).unwrap());
        fs::rename(&aside, &backups).unwrap();
        for _ in 0..2 {
            create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
        }
        fs::remove_file(dir.path().join("data.db")).unwrap();
        let index_path = backups.join("index.json");
        let index = || load_index(&index_path).unwrap();
        let [encrypted, base, diff] = &index().entries[..] else {
            panic!("an encrypted point and two that are not");
        };
        assert!(encrypted.encrypted && !base.encrypted && !diff.encrypted);
        assert_eq!(diff.base_id.as_ref(), Some(&base.id));
        let names_the_way_back = || {
            let message = classify(dir.path()).unwrap_err().to_string();
            let command = format!("`admc {} --no-encrypt recover", data_flag(dir.path()));
            let list = message.find(&format!("{command} list`"));
            let restore = message.find(&format!("{command} restore <id>`"));
            let fresh = message.find("start fresh");
            assert!(fresh.is_some(), "{message}");
            assert_eq!(list.is_some(), restore.is_some(), "{message}");
            assert!(list <= restore && restore < fresh, "{message}");
            list.is_some()
        };

        let names_the_rebuild = || {
            let message = classify(dir.path()).unwrap_err().to_string();
            let command = format!("`admc {} recover rebuild-index`", data_flag(dir.path()));
            message.contains(&command)
        };

        assert!(names_the_way_back() && !names_the_rebuild());
        let listed = index();
        let mut rebuilt_without_the_salt = index();
        rebuilt_without_the_salt.entries.remove(0);
        save_index(&index_path, &rebuilt_without_the_salt).unwrap();
        assert!(names_the_way_back(), "the encrypted file is not listed");
        assert!(names_the_rebuild(), "the encrypted file is not listed");
        save_index(&index_path, &listed).unwrap();

        let mut without_base = index();
        without_base.entries.remove(1);
        save_index(&index_path, &without_base).unwrap();
        assert!(!names_the_way_back(), "the diff's base is not listed");
        without_base.entries[1].base_id = Some(encrypted.id.clone());
        save_index(&index_path, &without_base).unwrap();
        assert!(!names_the_way_back(), "the diff's base is encrypted");
        without_base.entries[1] = base.clone();
        save_index(&index_path, &without_base).unwrap();
        fs::remove_file(backups.join(&base.filename)).unwrap();
        assert!(!names_the_way_back(), "the base's file is gone");
    }

    #[test]
    fn a_backups_folder_or_file_that_cannot_be_read_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let backups = dir.path().join("backups");
        // A folder in its place cannot be read as a file by any user.
        let backup = backups.join("20200101T000000.000Z-base.bak");
        let assert_names = |path: &Path| {
            let message = error_chain(&classify(dir.path()).unwrap_err());
            assert!(
                message.contains(&format!("could not be read: {}: ", path.display())),
                "{message}"
            );
        };

        fs::create_dir_all(&backup).unwrap();
        assert_names(&backup);

        fs::remove_dir_all(&backups).unwrap();
        fs::write(&backups, "").unwrap();
        assert_names(&backups);
        fs::write(dir.path().join(".salt"), [0; 16]).unwrap();
        assert_names(&backups);
    }

    #[test]
    fn unencrypted_backups_name_the_way_back_whether_or_not_the_index_lists_them() {
        let dir = tempfile::tempdir().unwrap();
        drop(set_up_plaintext(dir.path()).unwrap());
        create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
        let database = dir.path().join("data.db");
        let backups = dir.path().join("backups");
        let command = format!("admc {} --no-encrypt recover", data_flag(dir.path()));
        let expected = format!(
            "the database in {} is missing or empty, but there are backups of it: `{command} list` \
             shows the backups and `{command} restore <id>` brings one back. To start fresh, use \
             another, empty data directory, or move everything, the backups folder included, out of \
             this one first",
            dir.path().display()
        );

        fs::write(&database, "").unwrap();
        assert_eq!(classify(dir.path()).unwrap_err().to_string(), expected);
        fs::remove_file(&database).unwrap();
        assert_eq!(classify(dir.path()).unwrap_err().to_string(), expected);
        fs::remove_file(backups.join("index.json")).unwrap();
        assert_eq!(classify(dir.path()).unwrap_err().to_string(), expected);

        fs::remove_dir_all(&backups).unwrap();
        assert_eq!(classify(dir.path()).unwrap(), DataDirState::FirstRun);
    }

    /// With only the named files out, what is left would be refused as a foreign directory.
    #[test]
    fn a_directory_emptied_as_each_refusal_says_can_be_set_up_again() {
        let salt_alone = tempfile::tempdir().unwrap();
        fs::write(salt_alone.path().join(".salt"), [0; 16]).unwrap();
        fs::write(salt_alone.path().join("data.db"), "").unwrap();
        let database_lost = tempfile::tempdir().unwrap();
        drop(set_up_plaintext(database_lost.path()).unwrap());
        create_snapshot(database_lost.path(), None, &BackupConfig::default()).unwrap();
        fs::remove_file(database_lost.path().join("data.db")).unwrap();
        let salt_lost = encrypted_directory_with_a_backup();
        for lost in ["data.db", ".salt"] {
            fs::remove_file(salt_lost.path().join(lost)).unwrap();
        }

        for (dir, named) in [
            (salt_alone, ".salt and data.db"),
            (database_lost, "the backups folder"),
            (salt_lost, "the backups folder"),
        ] {
            fs::write(dir.path().join("config.toml"), "").unwrap();
            let message = open_data_dir(dir.path()).unwrap_err().to_string();
            let advice = format!("or move everything, {named} included, out of this one first");
            assert!(message.contains(&advice), "{message}");

            let aside = tempfile::tempdir().unwrap();
            for entry in fs::read_dir(dir.path()).unwrap() {
                let entry = entry.unwrap();
                fs::rename(entry.path(), aside.path().join(entry.file_name())).unwrap();
            }

            assert_eq!(
                validate_data_dir(dir.path(), false).unwrap(),
                DataDirContents::Fresh,
                "{named}"
            );
            set_up_passkey(dir.path(), passkey(PASSKEY)).unwrap();
        }
    }

    #[test]
    fn opening_creates_a_missing_directory_and_holds_the_writer_lock() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("nested").join("data");

        let opened = open_data_dir(&path).unwrap();

        assert_eq!(opened.state(), DataDirState::FirstRun);
        assert_eq!(opened.path(), path);
        assert!(matches!(
            WriterLock::acquire(&path),
            Err(WriterLockError::Held { pid: Some(pid), .. }) if pid == std::process::id()
        ));
        drop(opened);
        WriterLock::acquire(&path).unwrap();
    }

    #[test]
    fn a_wrong_passkey_is_reported_as_such_and_a_retry_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        set_up_passkey(dir.path(), passkey(PASSKEY)).unwrap();

        let wrong = unlock(dir.path(), passkey("not the passkey"));
        assert!(matches!(wrong, Err(UnlockError::WrongPasskey)));

        unlock(dir.path(), passkey(PASSKEY)).unwrap();
    }

    #[test]
    fn unlocking_a_directory_that_is_not_encrypted_is_refused_without_creating_a_salt() {
        let dir = tempfile::tempdir().unwrap();
        let error = unlock(dir.path(), passkey(PASSKEY)).err().unwrap();
        assert!(matches!(
            error,
            UnlockError::Directory(DataDirError::UnexpectedState {
                found: DataDirState::FirstRun,
                ..
            })
        ));
        assert!(!dir.path().join(".salt").exists());
    }

    #[test]
    fn setting_up_over_existing_data_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        set_up_passkey(dir.path(), passkey(PASSKEY)).unwrap();
        assert!(matches!(
            set_up_passkey(dir.path(), passkey("another")),
            Err(DataDirError::UnexpectedState { .. })
        ));
        assert!(matches!(
            set_up_plaintext(dir.path()),
            Err(DataDirError::UnexpectedState { .. })
        ));
        unlock(dir.path(), passkey(PASSKEY)).unwrap();
    }

    #[test]
    fn opening_an_encrypted_database_as_plaintext_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        set_up_passkey(dir.path(), passkey(PASSKEY)).unwrap();
        fs::remove_file(dir.path().join(".salt")).unwrap();

        let error = open_plaintext(dir.path()).err().unwrap();

        assert!(matches!(error, DataDirError::PlaintextUnreadable { .. }));
    }

    #[test]
    fn a_directory_a_newer_build_wrote_is_refused_and_left_as_it_was() {
        for passkey_text in [None, Some(PASSKEY)] {
            let dir = tempfile::tempdir().unwrap();
            let connection = match passkey_text {
                None => {
                    set_up_plaintext(dir.path()).unwrap();
                    rusqlite::Connection::open(dir.path().join("data.db")).unwrap()
                }
                Some(text) => {
                    let (_, keys) = set_up_passkey(dir.path(), passkey(text)).unwrap();
                    let connection =
                        rusqlite::Connection::open(dir.path().join("data.db")).unwrap();
                    connection
                        .execute_batch(&keys.db_key().key_pragma())
                        .unwrap();
                    connection
                }
            };
            stamp_newer_schema(&connection).unwrap();
            drop(connection);
            let stored = || fs::read(dir.path().join("data.db")).unwrap();
            let before = stored();

            let message = match passkey_text {
                None => open_plaintext(dir.path())
                    .err()
                    .map(|error| error_chain(&error)),
                Some(text) => unlock(dir.path(), passkey(text))
                    .err()
                    .map(|error| error_chain(&error)),
            }
            .expect("a newer schema is refused");

            assert!(message.contains("update the app to open it"), "{message}");
            assert!(stored() == before, "encrypted: {}", passkey_text.is_some());
        }
    }

    #[test]
    fn discarding_a_partial_set_up_removes_the_salt_and_database() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".salt"), "").unwrap();
        fs::write(dir.path().join("data.db"), "").unwrap();
        fs::write(dir.path().join("config.toml"), "").unwrap();

        discard_partial_setup(dir.path());

        assert_eq!(classify(dir.path()).unwrap(), DataDirState::FirstRun);
        assert!(dir.path().join("config.toml").exists());
    }

    /// A database left without its salt would be taken for a plaintext one.
    #[test]
    fn a_discard_that_stops_part_way_keeps_the_salt() {
        for (kept, left) in [
            ("data.db", ["data.db", "data.db-wal"].as_slice()),
            ("data.db-wal", &["data.db-wal"]),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let salt = dir.path().join(".salt");
            for file in [".salt", "data.db", "data.db-wal"] {
                fs::write(dir.path().join(file), "").unwrap();
            }
            // A folder in its place cannot be removed as a file by any user.
            fs::remove_file(dir.path().join(kept)).unwrap();
            fs::create_dir(dir.path().join(kept)).unwrap();

            discard_partial_setup(dir.path());

            assert!(salt.exists(), "{kept} could not be removed");
            for file in left {
                assert!(dir.path().join(file).exists(), "{kept}: {file}");
            }
        }
    }

    #[test]
    fn dev_gate_opens_only_for_data_flag_or_exact_opt_in() {
        assert!(dev_build_refuses_default_data_dir("unknown", false, None));
        assert!(dev_build_refuses_default_data_dir(
            "unknown",
            false,
            Some("true")
        ));
        assert!(dev_build_refuses_default_data_dir(
            "unknown",
            false,
            Some("")
        ));
        assert!(!dev_build_refuses_default_data_dir(
            "unknown",
            false,
            Some("1")
        ));
        assert!(!dev_build_refuses_default_data_dir("unknown", true, None));
        assert!(!dev_build_refuses_default_data_dir("stable", false, None));
    }
}
