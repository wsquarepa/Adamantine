//! Stamps a current database with another schema version, for tests that need the database another
//! version of the app left behind. Its tables stay as they are, since a refusal reads nothing but
//! the version.

use rusqlite::Connection;

use super::{BASE_VERSION, CURRENT_VERSION};

/// Stamps `conn`, an open (and, when encrypted, keyed) database at [`CURRENT_VERSION`], with the
/// version after it, as a newer build's first migration would.
///
/// # Errors
///
/// When the row cannot be inserted.
pub fn stamp_newer_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        [CURRENT_VERSION + 1],
    )?;
    Ok(())
}

/// Gives `conn`, an open (and, when encrypted, keyed) database at [`CURRENT_VERSION`], the version
/// before [`BASE_VERSION`], the last one a version before 4.0.0 used.
///
/// # Errors
///
/// When the rows cannot be updated.
pub fn stamp_older_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute("UPDATE schema_version SET version = ?1", [BASE_VERSION - 1])?;
    Ok(())
}
