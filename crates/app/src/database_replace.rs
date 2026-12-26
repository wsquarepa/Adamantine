//! Replacing the live database with a plaintext `SQLite` copy, as Export database or
//! `admc db dump` writes it (ADR-0003, ADR-0024). `admc db import` and Replace database in the
//! desktop app both go through [`replace_database`].

use std::io;
use std::path::{Path, PathBuf};

use adamantine_backup::BackupError;
use adamantine_backup::index::refuse_other_version;
use adamantine_backup::restore::replace_live_database;
use adamantine_backup::snapshot::{Snapshot, create_snapshot};
use adamantine_core::config::BackupConfig;
use adamantine_core::crypto::{DerivedKey, KeySet, holds_database, sqlite_sidecars};
use adamantine_storage::db::migrations::schema_version;
use adamantine_storage::db::{
    BASE_VERSION, CURRENT_VERSION, Database, connect_without_a_trace, file_uri,
};
use adamantine_storage::{DbError, OlderDatabase};
use rusqlite::{Connection, OpenFlags};
use thiserror::Error;

use crate::backup_points::IndexUnavailable;
use crate::data_dir::{BACKUP_INDEX_FILE, DATABASE_FILE, is_not_a_database};

/// The copy as it is staged beside the live database. A kill leaves it, and the next replacement
/// removes it.
pub(crate) const REPLACEMENT_FILE: &str = "data.db.import.tmp";

#[derive(Debug, Error)]
pub enum DatabaseReplaceError {
    #[error("failed to read the schema version of {}", .path.display())]
    ReadCopyVersion {
        path: PathBuf,
        #[source]
        source: Box<DbError>,
    },
    #[error("{} has no tables of an Adamantine database", .path.display())]
    AnotherDatabase { path: PathBuf },
    #[error(
        "the copy has schema version {found} and this version of the app uses {expected}, so it \
         cannot replace the database"
    )]
    SchemaMismatch { found: i64, expected: i64 },
    /// The copy, or the database it was to replace.
    #[error(transparent)]
    OlderDatabase(#[from] OlderDatabase),
    #[error("failed to look for the database {}", .path.display())]
    FindDatabase {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to read the database {} that is to be replaced", .path.display())]
    ReadDatabase {
        path: PathBuf,
        #[source]
        source: Box<DbError>,
    },
    #[error("the mandatory backup failed")]
    Backup(#[source] BackupError),
    #[error("the mandatory backup could not run")]
    IndexUnavailable(#[source] IndexUnavailable),
    #[error("failed to remove the stale file {}", .path.display())]
    RemoveStale {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// `damage` is the first thing that `SQLite` found.
    #[error("the copy {} is damaged ({damage}); use another copy", .path.display())]
    DamagedCopy { path: PathBuf, damage: String },
    #[error("failed to {action}")]
    BuildReplacement {
        action: &'static str,
        #[source]
        source: Box<DbError>,
    },
    #[error("failed to create the new database {}", .path.display())]
    CreateReplacement {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// The new database could not take the place of the live one, or only the flush after that
    /// failed, see [`DatabaseReplaceError::is_replaced`].
    #[error(transparent)]
    PutInPlace(BackupError),
}

/// Why a file that was read is no copy that could replace the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotACopy {
    /// `SQLite` does not take it for a database without a key: it is encrypted, as the safety
    /// copy of an encrypted directory is, or it is no database at all.
    EncryptedOrNoDatabase,
    /// It opens, and is empty or the database of another program.
    AnotherDatabase,
}

impl DatabaseReplaceError {
    /// Whether the new database is the live one all the same, and only flushing it to disk failed.
    /// Every other error leaves the old one, whole and with its latest changes.
    pub fn is_replaced(&self) -> bool {
        matches!(
            self,
            Self::PutInPlace(BackupError::FlushReplacedDatabase(_))
        )
    }

    /// What the chosen file was found to be, when it was read and is no copy. `None` for a file
    /// that could not be read, and for every other error.
    pub fn not_a_copy(&self) -> Option<NotACopy> {
        match self {
            Self::AnotherDatabase { .. } => Some(NotACopy::AnotherDatabase),
            Self::ReadCopyVersion { source, .. } if is_not_a_database(source) => {
                Some(NotACopy::EncryptedOrNoDatabase)
            }
            _ => None,
        }
    }
}

/// A table of every version of the app since its first database, which no other program is likely
/// to have.
const OWN_TABLE: &str = "session_worldbooks";

/// The schema version of the database `connection` reads, or `None` when it is another program's:
/// many have a `schema_version` table, so a version says nothing by itself.
fn own_schema_version(connection: &Connection) -> Result<Option<i64>, DbError> {
    let found = schema_version(connection)?.unwrap_or(0);
    Ok(connection.table_exists(None, OWN_TABLE)?.then_some(found))
}

/// The [`own_schema_version`] of the copy, which is opened read-only, so a missing file is an error
/// rather than a new empty database.
fn copy_schema_version(copy: &Path) -> Result<Option<i64>, DatabaseReplaceError> {
    // The ordinary open below would leave the files of a write-ahead log beside a database that
    // has one, and says better why a copy cannot be read.
    if let Ok(connection) = connect_without_a_trace(copy, None)
        && let Ok(version) = own_schema_version(&connection)
    {
        return Ok(version);
    }
    Connection::open_with_flags(
        copy,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(DbError::from)
    .and_then(|connection| own_schema_version(&connection))
    .map_err(|source| DatabaseReplaceError::ReadCopyVersion {
        path: copy.to_path_buf(),
        source: Box::new(source),
    })
}

/// That `copy` is an Adamantine database of this build's schema version, see
/// [`check_copy_and_index`] for its errors. Nothing is written to it.
pub fn check_copy_version(copy: &Path) -> Result<(), DatabaseReplaceError> {
    require_current_version(copy_schema_version(copy)?, copy)
}

/// The checks of [`check_copy_version`] on `found`, what [`own_schema_version`] gives for `copy`.
fn require_current_version(found: Option<i64>, copy: &Path) -> Result<(), DatabaseReplaceError> {
    let path = || copy.to_path_buf();
    match found {
        None => Err(DatabaseReplaceError::AnotherDatabase { path: path() }),
        Some(CURRENT_VERSION) => Ok(()),
        Some(..BASE_VERSION) => Err(OlderDatabase { path: path() }.into()),
        Some(found) => Err(DatabaseReplaceError::SchemaMismatch {
            found,
            expected: CURRENT_VERSION,
        }),
    }
}

/// Refuses to replace the database at `live` when a version before 4.0.0 made it: no version of the
/// app restores the backup that would be taken of it. Errors as well when `key` does not open it or
/// it is damaged, because the backup would then fail only after it changed the file. Any other
/// database that cannot be opened here, such as one of a newer build, is left to the backup.
///
/// The caller holds the writer lock: this opens the database as a writer does, because only a
/// writer can undo a transaction that never ended, which may hide the version.
fn refuse_older_database(
    live: &Path,
    key: Option<&DerivedKey>,
) -> Result<(), DatabaseReplaceError> {
    match Database::open_current(live, key) {
        Err(DbError::OlderDatabase(older)) => Err(older.into()),
        Err(source) if source.is_unreadable_database() => Err(DatabaseReplaceError::ReadDatabase {
            path: live.to_path_buf(),
            source: Box::new(source),
        }),
        _ => Ok(()),
    }
}

fn has_database(live: &Path) -> Result<bool, DatabaseReplaceError> {
    holds_database(live).map_err(|source| DatabaseReplaceError::FindDatabase {
        path: live.to_path_buf(),
        source,
    })
}

/// The checks of [`check_replacement`] that do not open the live database, for a caller that has it
/// open while it asks. Nothing is written.
///
/// Errors with [`DatabaseReplaceError::OlderDatabase`] when a version before 4.0.0 made the
/// plaintext copy at `copy`, and with [`DatabaseReplaceError::SchemaMismatch`] when it was not
/// written at this build's schema version for another reason. A copy with tables and no version
/// counts as older. Errors with [`DatabaseReplaceError::AnotherDatabase`] for the database of
/// another program or an empty one, and with [`DatabaseReplaceError::ReadCopyVersion`] for a file
/// that is missing or is not a plaintext `SQLite` database. Then errors with
/// [`DatabaseReplaceError::Backup`] when the backup index is of another version, unless the live
/// database is missing or empty and needs no backup.
pub fn check_copy_and_index(data_dir: &Path, copy: &Path) -> Result<(), DatabaseReplaceError> {
    check_copy_version(copy)?;
    if has_database(&data_dir.join(DATABASE_FILE))? {
        refuse_other_version(&data_dir.join(BACKUP_INDEX_FILE))
            .map_err(DatabaseReplaceError::Backup)?;
    }
    Ok(())
}

/// The checks [`replace_database`] starts with, for a caller that asks before it replaces:
/// [`check_copy_and_index`], then that of the live database, whose file may be missing or empty. It
/// is refused with [`DatabaseReplaceError::OlderDatabase`] when a version before 4.0.0 made it, and
/// with [`DatabaseReplaceError::ReadDatabase`] when `keys` do not open it or it is damaged. It
/// comes last, because opening the database can change its file. The caller holds the writer lock.
pub fn check_replacement(
    data_dir: &Path,
    keys: Option<&KeySet>,
    copy: &Path,
) -> Result<(), DatabaseReplaceError> {
    check_copy_and_index(data_dir, copy)?;
    let live = data_dir.join(DATABASE_FILE);
    if has_database(&live)? {
        refuse_older_database(&live, keys.map(KeySet::db_key))?;
    }
    Ok(())
}

/// Replaces the database of `data_dir` with the plaintext copy at `copy`, stored under `keys`
/// (`None` keeps a plaintext data directory plaintext). The caller holds the writer lock and has
/// no connection to the database open.
///
/// In order: the copy and the live database are checked ([`check_replacement`]); a backup of the
/// live one is taken with `backup_config`, whatever its `enabled` says (ADR-0003), which fails with
/// [`DatabaseReplaceError::IndexUnavailable`] when a journal that matches neither passkey keeps the
/// backup index from opening; the copy is looked through for damage, which refuses it with
/// [`DatabaseReplaceError::DamagedCopy`], and exported into a new file beside the live database; and
/// that file takes the place of the live one ([`replace_live_database`]), which is refused while
/// another program keeps changes in the WAL from being moved into the live database. A live database
/// whose file is missing or empty is neither checked nor backed up. After an error, a kill or a power
/// cut the live database is the old one, whole and with its latest changes, or the new one: which of
/// them after an error, [`DatabaseReplaceError::is_replaced`] tells.
///
/// Returns the backup, or `None` when there was no database to back up.
pub fn replace_database(
    data_dir: &Path,
    keys: Option<&KeySet>,
    copy: &Path,
    backup_config: &BackupConfig,
) -> Result<Option<Snapshot>, DatabaseReplaceError> {
    check_replacement(data_dir, keys, copy)?;
    let live = data_dir.join(DATABASE_FILE);
    let backup = has_database(&live)?
        .then(|| create_snapshot(data_dir, keys, backup_config))
        .transpose()
        .map_err(|error| match IndexUnavailable::from_backup_error(error) {
            Ok(unavailable) => DatabaseReplaceError::IndexUnavailable(unavailable),
            Err(other) => DatabaseReplaceError::Backup(other),
        })?;
    let replacement = data_dir.join(REPLACEMENT_FILE);
    database_files(&replacement).try_for_each(|path| remove_if_present(&path))?;
    // Private to the owner, and removed again unless it is moved into place.
    let replacement = tempfile::Builder::new()
        .prefix(REPLACEMENT_FILE)
        .rand_bytes(0)
        .tempfile_in(data_dir)
        .map_err(|source| DatabaseReplaceError::CreateReplacement {
            path: replacement,
            source,
        })?
        .into_temp_path();
    build_replacement(&replacement, copy, keys.map(KeySet::db_key))?;
    replace_live_database(data_dir, keys, replacement).map_err(DatabaseReplaceError::PutInPlace)?;
    Ok(backup)
}

fn failed_to<E: Into<DbError>>(action: &'static str) -> impl FnOnce(E) -> DatabaseReplaceError {
    move |source| DatabaseReplaceError::BuildReplacement {
        action,
        source: Box::new(source.into()),
    }
}

/// Writes the plaintext copy at `copy` into the empty file `replacement` as a database, encrypted
/// with `key` when there is one.
///
/// The copy was checked before the backup, which can take long, and another program can change it
/// meanwhile. So it is attached in a way that creates no file, looked through and read in one
/// transaction, and what was written must have the version of this build. Errors with
/// [`DatabaseReplaceError::DamagedCopy`] for a copy that is not whole.
fn build_replacement(
    replacement: &Path,
    copy: &Path,
    key: Option<&DerivedKey>,
) -> Result<(), DatabaseReplaceError> {
    let mut connection =
        Connection::open(replacement).map_err(failed_to("open the new database"))?;
    if let Some(key) = key {
        connection
            .execute_batch(&key.key_pragma())
            .map_err(failed_to("set the key of the new database"))?;
    }
    // Closing a database does not report that its write-ahead log could not be moved into its file,
    // as on a full disk. Without a journal, every page is in the file once the copy succeeds, and a
    // copy that fails is discarded.
    connection
        .execute_batch("PRAGMA journal_mode = OFF; PRAGMA foreign_keys = ON;")
        .map_err(failed_to("set up the new database"))?;
    let uri = file_uri(copy, "mode=ro").map_err(failed_to("find the copy"))?;
    connection
        .execute("ATTACH DATABASE ?1 AS plain KEY ''", [uri])
        .map_err(failed_to("open the copy"))?;
    let read = connection
        .transaction()
        .map_err(failed_to("begin to read the copy"))?;
    require_undamaged(&read, copy)?;
    read.execute_batch("SELECT sqlcipher_export('main', 'plain');")
        .and_then(|()| read.commit())
        .map_err(failed_to("write the copy into the new database"))?;
    let written = own_schema_version(&connection).map_err(failed_to("read the new database"))?;
    require_current_version(written, copy)
}

/// Errors with [`DatabaseReplaceError::DamagedCopy`] when `SQLite` finds damage in the copy, attached
/// to `connection` as `plain`. Reading a damaged table can leave out rows without an error.
fn require_undamaged(connection: &Connection, copy: &Path) -> Result<(), DatabaseReplaceError> {
    let found: String = connection
        .query_row("PRAGMA plain.integrity_check(1)", [], |row| row.get(0))
        .map_err(failed_to("look for damage in the copy"))?;
    if found == "ok" {
        return Ok(());
    }
    // The line before it says only which attached database is meant.
    let damage = found.lines().last().unwrap_or_default().to_owned();
    Err(DatabaseReplaceError::DamagedCopy {
        path: copy.to_path_buf(),
        damage,
    })
}

/// The database at `path`, then the files `SQLite` keeps beside it.
fn database_files(path: &Path) -> impl Iterator<Item = PathBuf> {
    std::iter::once(path.to_path_buf()).chain(sqlite_sidecars(path))
}

fn remove_if_present(path: &Path) -> Result<(), DatabaseReplaceError> {
    match std::fs::remove_file(path) {
        Err(source) if source.kind() != io::ErrorKind::NotFound => {
            Err(DatabaseReplaceError::RemoveStale {
                path: path.to_path_buf(),
                source,
            })
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use adamantine_backup::index::load_index;
    use adamantine_backup::kill_point::recording::states_during;
    use adamantine_core::crypto::with_suffix;
    use adamantine_core::persona::PersonaFile;
    use adamantine_core::text::error_chain;
    use adamantine_storage::db::migrations::stamp::{stamp_newer_schema, stamp_older_schema};

    use super::*;

    fn add_persona(database: &Database, name: &str) {
        database
            .insert_persona(&PersonaFile {
                name: name.to_owned(),
                persona: "a persona".to_owned(),
            })
            .expect("a persona is stored");
    }

    /// The names of the personas in the database of `data_dir`.
    fn live_personas(data_dir: &Path) -> Vec<String> {
        let live = Database::open(&data_dir.join(DATABASE_FILE), None).expect("it opens");
        let personas = live.list_personas().expect("personas are listed");
        personas.into_iter().map(|(_, name)| name).collect()
    }

    /// A plaintext copy at this build's schema version holding one persona, `name`.
    fn plaintext_copy(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join("copy.db");
        let database = Database::open(&path, None).expect("the copy is created");
        add_persona(&database, name);
        path
    }

    #[test]
    fn a_file_that_was_read_and_is_no_copy_is_told_from_one_that_could_not_be_read() {
        let dir = tempfile::tempdir().expect("temp dir");
        let text = dir.path().join("notes.md");
        std::fs::write(&text, "not a database ".repeat(20)).expect("a text file");
        let other = dir.path().join("other.db");
        Connection::open(&other)
            .and_then(|database| database.execute_batch("CREATE TABLE t (v TEXT);"))
            .expect("another database");
        let other_versioned = dir.path().join("other-versioned.db");
        Connection::open(&other_versioned)
            .and_then(|database| {
                database.execute_batch(
                    "CREATE TABLE schema_version (version INTEGER);
                     INSERT INTO schema_version (version) VALUES (3);",
                )
            })
            .expect("another database");
        let other_as_new = dir.path().join("other-as-new.db");
        std::fs::copy(&other_versioned, &other_as_new).expect("another database");
        Connection::open(&other_as_new)
            .and_then(|database| {
                database.execute("UPDATE schema_version SET version = ?1", [CURRENT_VERSION])
            })
            .expect("the version is stored");
        let encrypted = dir.path().join("encrypted.db");
        Connection::open(&encrypted)
            .and_then(|database| {
                database.execute_batch("PRAGMA key = 'secret'; CREATE TABLE t (v TEXT);")
            })
            .expect("an encrypted database");
        let missing = dir.path().join("missing.db");

        for (copy, expected) in [
            (text, Some(NotACopy::EncryptedOrNoDatabase)),
            (encrypted, Some(NotACopy::EncryptedOrNoDatabase)),
            (other, Some(NotACopy::AnotherDatabase)),
            (other_versioned, Some(NotACopy::AnotherDatabase)),
            (other_as_new, Some(NotACopy::AnotherDatabase)),
            (missing, None),
        ] {
            let error = check_copy_version(&copy).expect_err("it cannot replace the database");

            assert_eq!(error.not_a_copy(), expected, "{}", error_chain(&error));
        }
    }

    fn replacement_files(data_dir: &Path) -> Vec<PathBuf> {
        database_files(&data_dir.join(REPLACEMENT_FILE)).collect()
    }

    #[test]
    fn files_a_stopped_replace_left_behind_do_not_get_into_the_next_one() {
        let dir = tempfile::tempdir().expect("temp dir");
        let source = tempfile::tempdir().expect("temp dir");
        let copy = plaintext_copy(source.path(), "from-the-copy");
        drop(Database::open(&dir.path().join(DATABASE_FILE), None).expect("a live database"));
        for stale in replacement_files(dir.path()) {
            std::fs::write(stale, b"left by a replace that stopped").expect("a stale file");
        }

        replace_database(dir.path(), None, &copy, &BackupConfig::default())
            .expect("the database is replaced");

        for stale in replacement_files(dir.path()) {
            assert!(!stale.exists(), "{}", stale.display());
        }
        assert_eq!(live_personas(dir.path()), ["from-the-copy"]);
    }

    #[test]
    fn the_backup_is_flushed_to_disk_before_the_live_database_is_replaced() {
        let dir = tempfile::tempdir().expect("temp dir");
        let source = tempfile::tempdir().expect("temp dir");
        let copy = plaintext_copy(source.path(), "from-the-copy");
        drop(Database::open(&dir.path().join(DATABASE_FILE), None).expect("a live database"));

        let (replaced, states) = states_during(dir.path(), || {
            replace_database(dir.path(), None, &copy, &BackupConfig::default())
        });

        replaced.expect("the database is replaced");
        let backups = dir.path().join("backups");
        let changes: Vec<_> = states.iter().map(|state| state.change).collect();
        let position = |change| changes.iter().position(|made| *made == change);
        let (index, database) = position("backup point index")
            .zip(position("database"))
            .expect("both changes are made");
        let mut between = states[index + 1..=database].iter();
        assert!(
            between.any(|state| state.flushed.contains(&backups)),
            "{changes:?}"
        );
    }

    /// The reader keeps `SQLite` from moving the latest change out of the WAL.
    #[test]
    fn a_database_another_program_is_reading_is_not_replaced_and_keeps_its_latest_change() {
        let dir = tempfile::tempdir().expect("temp dir");
        let source = tempfile::tempdir().expect("temp dir");
        let copy = plaintext_copy(source.path(), "from-the-copy");
        let path = dir.path().join(DATABASE_FILE);
        let live = Database::open(&path, None).expect("a database");
        let reader = Connection::open(&path).expect("it opens");
        reader
            .execute_batch("BEGIN; SELECT count(*) FROM personas;")
            .expect("a read is under way");
        add_persona(&live, "only-in-the-wal");

        let error = replace_database(dir.path(), None, &copy, &BackupConfig::default())
            .expect_err("the reader keeps the change in the WAL");

        assert!(!error.is_replaced(), "{error:?}");
        drop(reader);
        drop(live);
        assert_eq!(live_personas(dir.path()), ["only-in-the-wal"]);
        for left in replacement_files(dir.path()) {
            assert!(!left.exists(), "{}", left.display());
        }
    }

    /// Another program can take the copy away or empty it while the backup is made.
    #[test]
    fn a_copy_that_is_gone_or_emptied_when_it_is_read_is_an_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        let gone = dir.path().join("gone.db");
        let emptied = dir.path().join("emptied.db");
        std::fs::write(&emptied, b"").expect("an empty file");

        let build = |copy| build_replacement(&dir.path().join("replacement.db"), copy, None);
        let of_gone = build(&gone);
        let of_emptied = build(&emptied);

        assert!(
            matches!(
                of_gone,
                Err(DatabaseReplaceError::BuildReplacement {
                    action: "open the copy",
                    ..
                })
            ),
            "{of_gone:?}"
        );
        assert!(!gone.exists());
        assert!(
            matches!(&of_emptied, Err(DatabaseReplaceError::AnotherDatabase { path }) if *path == emptied),
            "{of_emptied:?}"
        );
    }

    #[test]
    fn a_damaged_copy_is_refused_and_the_database_stays() {
        let dir = tempfile::tempdir().expect("temp dir");
        let source = tempfile::tempdir().expect("temp dir");
        let live = Database::open(&dir.path().join(DATABASE_FILE), None).expect("a database");
        add_persona(&live, "live");
        drop(live);
        let copy = plaintext_copy(source.path(), "lost-with-the-damage");
        let (page, page_size): (u32, u32) = Connection::open(&copy)
            .and_then(|database| {
                database.query_row(
                    "SELECT rootpage, page_size FROM sqlite_schema, pragma_page_size
                     WHERE name = 'personas'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
            })
            .expect("the table has a page");
        let mut bytes = std::fs::read(&copy).expect("the copy");
        // The number of rows on the page: SQLite reads the table as empty without an error.
        let row_count = usize::try_from((page - 1) * page_size + 3).expect("an offset");
        bytes[row_count..][..2].fill(0);
        std::fs::write(&copy, bytes).expect("the copy is damaged");

        let error = replace_database(dir.path(), None, &copy, &BackupConfig::default())
            .expect_err("the copy is damaged");

        assert!(
            matches!(&error, DatabaseReplaceError::DamagedCopy { damage, .. } if damage.contains("on page")),
            "{error}"
        );
        assert_eq!(live_personas(dir.path()), ["live"]);
    }

    #[cfg(unix)]
    #[test]
    fn the_new_database_is_private_to_the_owner() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("temp dir");
        let source = tempfile::tempdir().expect("temp dir");
        let copy = plaintext_copy(source.path(), "from-the-copy");

        replace_database(dir.path(), None, &copy, &BackupConfig::default())
            .expect("the database is replaced");

        let live = std::fs::metadata(dir.path().join(DATABASE_FILE)).expect("the live database");
        assert_eq!(live.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn a_copy_from_a_newer_build_is_refused_for_its_version() {
        let dir = tempfile::tempdir().expect("temp dir");
        let copy = plaintext_copy(dir.path(), "from-a-newer-build");
        Connection::open(&copy)
            .and_then(|database| stamp_newer_schema(&database))
            .expect("the version is stored");

        let error = check_copy_version(&copy).expect_err("the copy is newer");

        assert!(
            matches!(error, DatabaseReplaceError::SchemaMismatch { .. }),
            "{error:?}"
        );
    }

    /// Another connection stands in for the full disk: neither lets SQLite move a write-ahead log
    /// into the file it belongs to, and closing the database reports neither.
    #[test]
    fn a_new_database_that_is_not_whole_in_its_file_is_an_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        let copy = plaintext_copy(dir.path(), "from-the-copy");
        let replacement = dir.path().join("replacement.db");
        let reader = Connection::open(&replacement).expect("the file is created");
        reader
            .execute_batch(
                "PRAGMA journal_mode = WAL; CREATE TABLE t (v); DROP TABLE t;
                 BEGIN; SELECT count(*) FROM sqlite_schema;",
            )
            .expect("a read is under way");

        let built = build_replacement(&replacement, &copy, None);

        let file_alone = dir.path().join("file-alone.db");
        std::fs::copy(&replacement, &file_alone).expect("the file is copied");
        let is_whole = check_copy_version(&file_alone).is_ok();
        assert!(built.is_err() || is_whole, "{built:?}");
    }

    #[test]
    fn a_newer_database_is_backed_up_and_replaced() {
        let dir = tempfile::tempdir().expect("temp dir");
        let source = tempfile::tempdir().expect("temp dir");
        let copy = plaintext_copy(source.path(), "from-the-copy");
        let live = dir.path().join(DATABASE_FILE);
        drop(Database::open(&live, None).expect("a live database"));
        Connection::open(&live)
            .and_then(|database| stamp_newer_schema(&database))
            .expect("the version is stored");

        let backup = replace_database(dir.path(), None, &copy, &BackupConfig::default())
            .expect("the database is replaced");

        assert!(backup.is_some());
        drop(Database::open(&live, None).expect("it opens"));
    }

    /// The files of an older database whose writer was killed after `change`, in a directory of
    /// their own, where the file `suffix` belongs to `journal_mode`.
    fn killed_older_database(journal_mode: &str, suffix: &str, change: &str) -> tempfile::TempDir {
        let running_dir = tempfile::tempdir().expect("temp dir");
        let running = running_dir.path().join(DATABASE_FILE);
        drop(Database::open(&running, None).expect("a database"));
        let connection = Connection::open(&running).expect("it opens");
        connection
            .execute_batch(&format!("PRAGMA journal_mode = {journal_mode};"))
            .and_then(|()| stamp_older_schema(&connection))
            .and_then(|()| connection.execute_batch(change))
            .and_then(|()| connection.cache_flush())
            .expect("the version is stored");
        let killed_dir = tempfile::tempdir().expect("temp dir");
        let killed = killed_dir.path().join(DATABASE_FILE);
        for suffix in ["", suffix] {
            std::fs::copy(with_suffix(&running, suffix), with_suffix(&killed, suffix))
                .expect("the file is copied");
        }
        killed_dir
    }

    #[test]
    fn a_database_with_a_damaged_schema_is_left_as_it_was() {
        let source = tempfile::tempdir().expect("temp dir");
        let copy = plaintext_copy(source.path(), "from-the-copy");
        let dir = killed_older_database("WAL", "-wal", "");
        let live = dir.path().join(DATABASE_FILE);
        let mut damaged = std::fs::read(&live).expect("the database");
        damaged[100..4096].fill(0);
        std::fs::write(&live, &damaged).expect("the schema is damaged");

        let error = replace_database(dir.path(), None, &copy, &BackupConfig::default())
            .expect_err("the database cannot be read");

        assert!(
            matches!(error, DatabaseReplaceError::ReadDatabase { .. }),
            "{error:?}"
        );
        assert!(std::fs::read(&live).expect("the database") == damaged);
    }

    #[test]
    fn an_older_database_with_a_transaction_to_undo_is_not_replaced() {
        let source = tempfile::tempdir().expect("temp dir");
        let copy = plaintext_copy(source.path(), "from-the-copy");
        let dir = killed_older_database(
            "DELETE",
            "-journal",
            "BEGIN; UPDATE schema_version SET version = version + 1;",
        );

        let error = replace_database(dir.path(), None, &copy, &BackupConfig::default())
            .expect_err("the database is older");

        assert!(
            matches!(error, DatabaseReplaceError::OlderDatabase(_)),
            "{error:?}"
        );
        assert!(!dir.path().join("backups").exists());
    }

    #[test]
    fn an_empty_database_file_is_replaced_without_becoming_the_newest_backup() {
        let dir = tempfile::tempdir().expect("temp dir");
        let source = tempfile::tempdir().expect("temp dir");
        let copy = plaintext_copy(source.path(), "from-the-copy");
        let live = dir.path().join(DATABASE_FILE);
        drop(Database::open(&live, None).expect("a live database"));
        let config = BackupConfig::default();
        create_snapshot(dir.path(), None, &config).expect("a backup of it");
        let newest_point = || {
            let index = load_index(&dir.path().join("backups").join("index.json"))
                .expect("the index is read");
            index.entries.last().expect("a point").id.clone()
        };
        let before = newest_point();
        std::fs::write(&live, b"").expect("the database is emptied");

        replace_database(dir.path(), None, &copy, &config).expect("the database is replaced");

        assert_eq!(newest_point(), before);
        assert_eq!(live_personas(dir.path()), ["from-the-copy"]);
    }

    #[test]
    fn a_rollback_journal_beside_an_emptied_database_does_not_undo_the_replace() {
        let source = tempfile::tempdir().expect("temp dir");
        let copy = plaintext_copy(source.path(), "from-the-copy");
        let dir = killed_older_database(
            "DELETE",
            "-journal",
            "BEGIN; UPDATE schema_version SET version = version + 1;",
        );
        let live = dir.path().join(DATABASE_FILE);
        std::fs::write(&live, b"").expect("the database is emptied");

        replace_database(dir.path(), None, &copy, &BackupConfig::default())
            .expect("the database is replaced");

        let checked: String = Connection::open(&live)
            .and_then(|replaced| replaced.query_row("PRAGMA integrity_check", [], |row| row.get(0)))
            .expect("it is checked");
        assert_eq!(checked, "ok");
    }

    #[test]
    fn a_sidecar_that_cannot_be_removed_stops_the_replace_and_discards_the_new_file() {
        let source = tempfile::tempdir().expect("temp dir");
        let copy = plaintext_copy(source.path(), "from-the-copy");
        for sidecar in 0..3 {
            // Without a live database no backup is taken, which could not read past a
            // sidecar that is a folder.
            let dir = tempfile::tempdir().expect("temp dir");
            let live = dir.path().join(DATABASE_FILE);
            let blocked = sqlite_sidecars(&live)[sidecar].clone();
            std::fs::create_dir(&blocked).expect("a folder blocks the sidecar");

            let error = replace_database(dir.path(), None, &copy, &BackupConfig::default())
                .expect_err("the sidecar cannot be removed");

            assert!(
                matches!(
                    &error,
                    DatabaseReplaceError::PutInPlace(BackupError::Io { path, .. })
                        if *path == blocked
                ),
                "{error:?}"
            );
            assert!(!live.exists(), "nothing is moved into place");
            for left in replacement_files(dir.path()) {
                assert!(!left.exists(), "{}", left.display());
            }
        }
    }
}
