//! Versioned database migration runner.
//!
//! [`run_migrations`] reads the current schema version, runs every missing migration in order and
//! stamps each one as it finishes. The first one creates the schema of a new database (`base.rs`).
//! A later one lives in its own file, named after its version, with an entry in the `MIGRATIONS`
//! table below and a bump of [`CURRENT_VERSION`]. One that adds a table of the user's content comes
//! with a guard on restoring an older backup (ADR-0024).

mod base;
#[cfg(any(test, feature = "test-support"))]
pub mod stamp;

use rusqlite::{Connection, Transaction, TransactionBehavior};

use crate::error::{Result, query_error};

/// The schema version of 4.0.0. A database below it was made by an earlier version, and is refused
/// instead of migrated.
pub const BASE_VERSION: i64 = 31;

/// The schema version this build migrates a database to.
pub const CURRENT_VERSION: i64 = 31;

type Migration = fn(&Connection) -> Result<()>;

/// Every migration with the version it is stamped as, in ascending order.
const MIGRATIONS: &[(i64, Migration)] = &[(BASE_VERSION, base::create)];

pub(super) fn run_migrations(conn: &Connection) -> Result<()> {
    adamantine_core::timed_result!(tracing::Level::INFO, "db.migrate", ; {
        apply_missing(conn, MIGRATIONS)
    })
}

fn apply_missing(conn: &Connection, migrations: &[(i64, Migration)]) -> Result<()> {
    let version = schema_version(conn)?.unwrap_or(0);
    let mut applied = 0usize;
    for (target, migrate) in migrations {
        if version < *target {
            apply_migration(conn, *target, *migrate)?;
            applied += 1;
        }
    }
    tracing::info!(
        phase = "summary",
        from_version = version,
        to_version = CURRENT_VERSION,
        applied = applied,
        "db.migrate",
    );
    Ok(())
}

/// The schema version stamped in `conn`: `None` for a database that holds nothing yet, and 0 for
/// one with tables and no version. Reads only.
pub fn schema_version(conn: &Connection) -> Result<Option<i64>> {
    schema_version_in(conn, "main")
}

/// [`schema_version`] of the SQLite schema named `schema`.
pub fn schema_version_in(conn: &Connection, schema: &str) -> Result<Option<i64>> {
    let quoted_schema = schema.replace('"', "\"\"");
    let (has_version_table, has_content) = conn
        .query_row(
            &format!(
                "SELECT COALESCE(SUM(is_version_table), 0), COALESCE(SUM(NOT is_version_table), 0)
                 FROM (SELECT type = 'table' AND name = 'schema_version' AS is_version_table
                       FROM \"{quoted_schema}\".sqlite_master)"
            ),
            [],
            |row| Ok((row.get::<_, bool>(0)?, row.get::<_, bool>(1)?)),
        )
        .map_err(query_error("failed to look for the schema_version table"))?;
    let stamped = if has_version_table {
        conn.query_row(
            &format!("SELECT MAX(version) FROM \"{quoted_schema}\".schema_version"),
            [],
            |row| row.get(0),
        )
        .map_err(query_error("failed to read schema version"))?
    } else {
        None
    };
    Ok(stamped.or(has_content.then_some(0)))
}

/// Records `version` as applied, creating the version table with the first one.
fn stamp_version(conn: &Connection, version: i64) -> Result<()> {
    conn.execute_batch("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);")
        .map_err(query_error("failed to create schema_version table"))?;
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        rusqlite::params![version],
    )
    .map_err(query_error("failed to record schema version"))?;
    Ok(())
}

/// Runs one migration and records its version in a single transaction, so that a crash rolls back
/// instead of leaving a half-applied schema.
fn apply_migration(conn: &Connection, version: i64, migrate: Migration) -> Result<()> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
        .map_err(query_error("failed to begin migration transaction"))?;
    migrate(conn)?;
    stamp_version(conn, version)?;
    tx.commit()
        .map_err(query_error("failed to commit migration transaction"))
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::*;

    #[test]
    fn the_migrations_ascend_from_the_base_to_the_current_version() {
        let versions: Vec<i64> = MIGRATIONS.iter().map(|(version, _)| *version).collect();
        assert!(versions.is_sorted_by(|a, b| a < b), "{versions:?}");
        assert_eq!(versions.first(), Some(&BASE_VERSION));
        assert_eq!(versions.last(), Some(&CURRENT_VERSION));
    }

    #[test]
    fn a_later_migration_runs_once_and_leaves_nothing_when_it_or_its_stamp_fails() {
        const LATER: i64 = BASE_VERSION + 1;
        let migrate = |conn: &Connection, later: Migration| {
            apply_missing(conn, &[(BASE_VERSION, base::create), (LATER, later)])
        };
        let fails_part_way: Migration =
            |conn| Ok(conn.execute_batch("CREATE TABLE later(x); SELECT nothing;")?);
        let fails_to_be_stamped: Migration = |conn| {
            Ok(conn.execute_batch(
                "CREATE TABLE later(x);
                 CREATE TRIGGER refuse_stamp BEFORE INSERT ON schema_version
                 BEGIN SELECT RAISE(ABORT, 'no stamp'); END;",
            )?)
        };
        let conn = Connection::open_in_memory().unwrap();

        for failing in [fails_part_way, fails_to_be_stamped] {
            migrate(&conn, failing).unwrap_err();

            assert_eq!(schema_version(&conn).unwrap(), Some(BASE_VERSION));
            assert!(!conn.table_exists(None, "later").unwrap());
        }
        for _ in 0..2 {
            // Creating the table a second time would fail.
            migrate(&conn, |conn| {
                Ok(conn.execute_batch("CREATE TABLE later(x);")?)
            })
            .unwrap();
        }

        assert_eq!(schema_version(&conn).unwrap(), Some(LATER));
        assert!(conn.table_exists(None, "later").unwrap());
    }

    #[test]
    fn a_failed_first_migration_leaves_an_empty_database() {
        let conn = Connection::open_in_memory().unwrap();

        apply_migration(&conn, BASE_VERSION, |_| {
            Err(rusqlite::Error::InvalidQuery.into())
        })
        .unwrap_err();

        assert_eq!(schema_version(&conn).unwrap(), None);
    }
}
