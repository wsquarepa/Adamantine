//! Refusing a database this build does not open: one a version before 4.0.0 made, or one a newer
//! build wrote.

use std::path::Path;
use std::time::Duration;

use adamantine_core::crypto::{DerivedKey, with_suffix};
use adamantine_core::text::error_chain;
use rusqlite::{Connection, ErrorCode, OpenFlags, config::DbConfig};

use super::migrations::{BASE_VERSION, CURRENT_VERSION, schema_version};
use super::{apply_key, file_uri};
use crate::error::{DbError, OlderDatabase, Result, query_error};

/// Errors with [`DbError::OlderDatabase`] or [`DbError::SchemaNewer`] when this build does not
/// open a database of the schema version `found`, which is `None` for an empty one.
pub(super) fn refuse_unsupported(found: Option<i64>, path: &Path) -> Result<()> {
    match found {
        Some(found) if found < BASE_VERSION => Err(OlderDatabase {
            path: path.to_path_buf(),
        }
        .into()),
        Some(found) if found > CURRENT_VERSION => Err(DbError::SchemaNewer {
            path: path.to_path_buf(),
            found,
            current: CURRENT_VERSION,
        }),
        _ => Ok(()),
    }
}

/// [`refuse_unsupported`] for the database file at `path`, without changing a file or leaving one
/// behind. Call it before every ordinary open, which creates the files of the write-ahead log, also
/// when it only reads.
///
/// Errors as well when `key` does not open the database or the database is damaged: the open that
/// follows would meet the same error, and closing it would move the log into the file. A database
/// whose version cannot be read for another reason is not refused: it is missing, or another
/// process has it open and its log with it.
pub(super) fn refuse_before_opening(path: &Path, key: Option<&DerivedKey>) -> Result<()> {
    match connect_without_a_trace(path, key).and_then(|conn| schema_version(&conn)) {
        Ok(found) => refuse_unsupported(found, path),
        Err(DbError::Query { context, source })
            if matches!(
                source.sqlite_error_code(),
                Some(ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt)
            ) =>
        {
            Err(DbError::Query { context, source })
        }
        Err(error) => {
            tracing::debug!(error = %error_chain(&error), "db.version_unread");
            Ok(())
        }
    }
}

/// Connects to the existing database at `path` for reading, so that neither reading nor closing
/// changes a file or leaves one behind. Errors when the file is missing. Reading fails with a key
/// that does not open the database, and while another connection has pages in the write-ahead log.
pub fn connect_without_a_trace(path: &Path, key: Option<&DerivedKey>) -> Result<Connection> {
    // SQLite keeps the log beside the file that a symlink points to.
    let file = path.canonicalize().map_err(|source| DbError::Io {
        context: format!("failed to find the database {}", path.display()),
        source,
    })?;
    let log_holds_pages =
        std::fs::metadata(with_suffix(&file, "-wal")).is_ok_and(|log| log.len() > 0);
    if log_holds_pages {
        connect_alone(&file, key)
    } else {
        connect_to_file_alone(&file, key)
    }
}

/// Connects to the database file by itself, which holds everything while its log is empty: SQLite
/// neither looks for the log nor creates it for a file it is told cannot change.
fn connect_to_file_alone(file: &Path, key: Option<&DerivedKey>) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        file_uri(file, "immutable=1")?.as_str(),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(query_error(FAILED_TO_CONNECT))?;
    if let Some(key) = key {
        apply_key(&conn, key)?;
    }
    Ok(conn)
}

/// Connects as the only user of the database, which keeps the index of the write-ahead log in
/// memory instead of in a file, and leaves the log as it is. Reading then fails while another
/// connection is open.
fn connect_alone(file: &Path, key: Option<&DerivedKey>) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        file,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(query_error(FAILED_TO_CONNECT))?;
    leave_log_on_close(&conn)?;
    if let Some(key) = key {
        apply_key(&conn, key)?;
    }
    conn.busy_timeout(Duration::ZERO)
        .and_then(|()| conn.execute_batch("PRAGMA locking_mode = EXCLUSIVE;"))
        .map_err(query_error(FAILED_TO_CONNECT))?;
    Ok(conn)
}

const FAILED_TO_CONNECT: &str = "failed to connect to read the schema version";

/// Keeps closing `conn`, when it is the last connection, from moving the write-ahead log into the
/// database.
pub(super) fn leave_log_on_close(conn: &Connection) -> Result<()> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .map(drop)
        .map_err(query_error("failed to leave the write-ahead log as it is"))
}
