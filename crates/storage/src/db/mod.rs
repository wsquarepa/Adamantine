//! SQLite/SQLCipher database layer with CRUD operations for all persistent entities.

use std::ffi::CString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use rusqlite::fallible_iterator::FallibleIterator as _;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{Batch, Connection, ErrorCode, OpenFlags, Row, Statement, types::Type};
use uuid::Uuid;

use crate::error::{DbError, Result, query_error};
use adamantine_core::author_note::{AuthorNote, DEFAULT_DEPTH};
use adamantine_core::crypto::{DerivedKey, chmod_0600, with_suffix};
use adamantine_core::text::error_chain;

mod characters;
mod context_presets;
mod dismissed_templates;
pub mod export;
mod file_summaries;
mod instruct_presets;
mod library;
mod macros;
pub mod migrations;
pub(crate) mod named_rows;
mod personas;
mod pictures;
mod presets;
mod prompts;
mod reasoning_presets;
mod refusal;
mod regex_rules;
mod sampling_presets;
mod session_usage;
mod sessions;
mod worldbooks;

pub use characters::ResolvedCharacter;
pub use library::LibraryEntry;
pub use migrations::{BASE_VERSION, CURRENT_VERSION};
pub use pictures::StoredPicture;
pub use presets::PresetRow;
pub use refusal::{connect_to_file_alone, connect_without_a_trace};
pub use sessions::{CharacterBinding, LastMessage, SessionChanges, SessionListEntry, Under};
pub use worldbooks::{WorldBookCounts, WorldBookListing};

use refusal::{
    leave_log_on_close, name_interrupted_change, refuse_before_opening, refuse_unsupported,
};

static CIPHER_LOG_SUPPRESSED: OnceLock<()> = OnceLock::new();

/// Silence SQLCipher's default stderr diagnostics for this process.
///
/// SQLCipher writes ERROR/WARN-level messages (e.g. `hmac check failed` on
/// wrong-passkey attempts) to `stderr` through its own log sink, independent
/// of SQLite's `sqlite3_log` callback. Suppressing them keeps CLI stderr under
/// application control.
/// The log target is a process-wide static, so a single `PRAGMA cipher_log`
/// on any connection silences every subsequent SQLCipher operation.
///
/// Idempotent; only the first call performs the PRAGMA.
pub fn suppress_sqlcipher_log() {
    CIPHER_LOG_SUPPRESSED.get_or_init(|| {
        let result = Connection::open_in_memory()
            .and_then(|conn| conn.execute_batch("PRAGMA cipher_log = off;"));
        if let Err(err) = result {
            tracing::warn!(
                phase = "suppress",
                status = "error",
                error = %error_chain(&err),
                "sqlcipher.log",
            );
        }
    });
}

/// The content key stored beside a picture, which changes whenever its bytes do.
fn picture_key(png: &[u8]) -> String {
    blake3::hash(png).to_hex().to_string()
}

/// Whether `source` is SQLite refusing a write with the constraint `extended_code`, such as
/// `SQLITE_CONSTRAINT_UNIQUE`.
fn is_constraint(source: &rusqlite::Error, extended_code: i32) -> bool {
    source
        .sqlite_error()
        .is_some_and(|error| error.extended_code == extended_code)
}

/// The text and depth columns that hold the Author's Note of a session or character.
fn author_note_columns(note: Option<&AuthorNote>) -> (Option<&str>, i64) {
    match note {
        Some(note) => (Some(note.text.as_str()), i64::from(note.depth)),
        None => (None, i64::from(DEFAULT_DEPTH)),
    }
}

/// Reads the UUID stored as text in column `index` of `row`.
fn read_uuid(row: &Row<'_>, index: usize) -> rusqlite::Result<Uuid> {
    let id: String = row.get(index)?;
    Uuid::parse_str(&id).map_err(|source| {
        rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(source))
    })
}

/// Reads the UUID stored as text in column `index` of `row`, if the column is not null.
fn read_optional_uuid(row: &Row<'_>, index: usize) -> rusqlite::Result<Option<Uuid>> {
    match row.get_ref(index)? {
        rusqlite::types::ValueRef::Null => Ok(None),
        _ => read_uuid(row, index).map(Some),
    }
}

/// The UUID in column `index` of a row listed for the session `session_id`, if it has one. One
/// that cannot be read is logged and left out, so that one damaged row does not take the whole
/// listing with it.
pub(crate) fn listed_uuid(session_id: &str, row: &Row<'_>, index: usize) -> Option<Uuid> {
    read_optional_uuid(row, index).unwrap_or_else(|error| {
        let column = row.as_ref().column_name(index).ok();
        tracing::warn!(session_id, column, error = %error_chain(&error), "db.session.list.invalid_id");
        None
    })
}

fn apply_key(conn: &Connection, key: &DerivedKey) -> Result<()> {
    conn.execute_batch(&key.key_pragma())
        .map_err(query_error("failed to set database encryption key"))
}

fn require_current_schema(found: Option<i64>, path: &Path) -> Result<()> {
    refuse_unsupported(found, path)?;
    let found = found.unwrap_or(0);
    if found < CURRENT_VERSION {
        return Err(DbError::SchemaOutdated {
            path: path.to_path_buf(),
            found,
            current: CURRENT_VERSION,
        });
    }
    Ok(())
}

/// The `file:` URI of the database at `path` with the options `query`. Its bytes are
/// percent-encoded, so a path that is not UTF-8 still names the file.
fn file_uri(path: &Path, query: &str) -> Result<url::Url> {
    let absolute = std::path::absolute(path).map_err(|source| DbError::Io {
        context: format!("failed to resolve the database {}", path.display()),
        source,
    })?;
    let mut uri = url::Url::from_file_path(&absolute).map_err(|()| DbError::Io {
        context: format!("cannot express {} as a file URI", absolute.display()),
        source: std::io::Error::from(std::io::ErrorKind::InvalidInput),
    })?;
    uri.set_query(Some(query));
    Ok(uri)
}

/// Selects SQLite's in-memory file system in a database's URI.
const IN_MEMORY: &str = "?vfs=memdb";

/// Whether `path` is the URI [`Database::open_in_memory`] gave a database, not a file.
fn is_in_memory(path: &Path) -> bool {
    path.to_str().is_some_and(|path| path.ends_with(IN_MEMORY))
}

/// Opens the connection at `path` with the key and foreign keys that every database handle uses,
/// and WAL journaling and owner-only permissions for a file, and returns it with the schema
/// version found, which is left as it is. Errors with [`DbError::OlderDatabase`] or
/// [`DbError::SchemaNewer`] before anything is written.
fn connect(path: &Path, key: Option<&DerivedKey>) -> Result<(Connection, Option<i64>)> {
    refuse_before_opening(path, key)?;
    let conn = Connection::open(path).map_err(query_error(format_args!(
        "failed to open database: {}",
        path.display()
    )))?;
    if let Some(key) = key {
        apply_key(&conn, key)?;
    }
    let version = migrations::schema_version(&conn)?;
    if let Err(refused) = refuse_unsupported(version, path) {
        leave_log_on_close(&conn)?;
        return Err(refused);
    }

    if !is_in_memory(path) {
        protect_file(&conn, path)?;
    }
    enable_foreign_keys(&conn)?;

    Ok((conn, version))
}

/// Gives the database file at `path`, open as `conn`, WAL journaling, and it and its write-ahead
/// log owner-only permissions.
fn protect_file(conn: &Connection, path: &Path) -> Result<()> {
    let restrict = |path: &Path| {
        chmod_0600(path).map_err(|source| DbError::Io {
            context: format!("failed to restrict permissions: {}", path.display()),
            source,
        })
    };
    restrict(path)?;

    conn.execute_batch("PRAGMA journal_mode = WAL;")
        .map_err(query_error("failed to enable WAL mode"))?;

    for suffix in ["-wal", "-shm"] {
        let sidecar = with_suffix(path, suffix);
        if sidecar.exists() {
            restrict(&sidecar)?;
        }
    }
    Ok(())
}

fn enable_foreign_keys(conn: &Connection) -> Result<()> {
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(query_error("failed to enable foreign keys"))
}

/// Why [`Database::lock_key`] refuses `PRAGMA name = value`, if it does.
fn key_refusal(name: &str, value: Option<&str>) -> Option<DbError> {
    let pragma = name.to_ascii_lowercase();
    let refused = match pragma.as_str() {
        "key" | "rekey" | "hexkey" | "hexrekey" | "textkey" | "textrekey" | "cipher_migrate" => {
            true
        }
        _ => pragma.starts_with("cipher_") && value.is_some(),
    };
    refused.then_some(DbError::KeyLocked { pragma })
}

/// Why [`Database::lock_query_only`] refuses `PRAGMA name = value`, if it does.
fn query_only_refusal(name: &str, value: Option<&str>) -> Option<DbError> {
    let lifts = name.eq_ignore_ascii_case("query_only")
        && value.is_some_and(|value| !value.eq_ignore_ascii_case("on"));
    if lifts {
        Some(DbError::QueryOnlyLocked)
    } else {
        key_refusal(name, value)
    }
}

/// Cuts the SQL that a syntax error quotes, all that was left of a script, to the line it is on.
fn quoting_one_line(source: rusqlite::Error) -> rusqlite::Error {
    let rusqlite::Error::SqlInputError {
        error,
        msg,
        sql,
        offset,
    } = source
    else {
        return source;
    };
    let before = usize::try_from(offset)
        .ok()
        .and_then(|offset| sql.get(..offset))
        .unwrap_or_default();
    let line_start = before.rfind('\n').map_or(0, |newline| newline + 1);
    let line = sql[line_start..].lines().next().unwrap_or_default();
    rusqlite::Error::SqlInputError {
        error,
        msg,
        sql: line.to_owned(),
        offset: i32::try_from(before.len() - line_start).unwrap_or(offset),
    }
}

/// What a statement run by `Database::execute_query` gave. Without result columns, as for a plain
/// `INSERT` or `PRAGMA name = value`, `headers` is empty.
pub struct QueryRows {
    pub headers: Vec<String>,
    pub rows: Vec<Vec<rusqlite::types::Value>>,
    /// Rows the statement inserted, updated or deleted itself, without those its triggers and
    /// foreign key actions changed.
    pub affected: u64,
}

/// Handle to an open SQLite/SQLCipher database with methods for all persistent entity operations.
pub struct Database {
    conn: Connection,
    path: PathBuf,
    /// Why a pragma was refused last. SQLite reports only that something was.
    refusal: Arc<Mutex<Option<DbError>>>,
}

impl Database {
    fn new(conn: Connection, path: &Path) -> Self {
        Self {
            conn,
            path: path.to_path_buf(),
            refusal: Arc::default(),
        }
    }

    /// Opens the database at `path`, creating it when missing, and migrates its schema to
    /// [`CURRENT_VERSION`]. Errors, as every way of opening a database does, with
    /// [`DbError::OlderDatabase`] when a version before 4.0.0 made it, also when it has tables and no
    /// version, and with [`DbError::SchemaNewer`] when a newer build wrote it. Only a writer, which
    /// holds the data directory's lock, may call this.
    pub fn open(path: &Path, key: Option<&DerivedKey>) -> Result<Self> {
        suppress_sqlcipher_log();
        let encrypted = key.is_some();
        let path_str = path.display().to_string();
        adamantine_core::timed_result!(
            tracing::Level::INFO,
            "db.open",
            path = path_str.as_str(),
            encrypted = encrypted
            ; {
                let (conn, _) = connect(path, key)?;
                migrations::run_migrations(&conn)?;
                Ok(Self::new(conn, path))
            }
        )
    }

    /// Creates an empty database of the current schema that is never written to disk. Opening its
    /// [`Self::path`] gives another connection to it, and it is gone once the last one is closed.
    /// Errors when the schema cannot be created.
    pub fn open_in_memory() -> Result<Self> {
        // The leading slash makes SQLite share the database between the connections that name it.
        Self::open(
            Path::new(&format!("file:/{}{IN_MEMORY}", Uuid::new_v4())),
            None,
        )
    }

    /// Opens an existing database read-only and requires the current schema.
    /// Returns [`DbError::Missing`] for a missing file, [`DbError::SchemaOutdated`] for a schema
    /// with migrations to apply, [`DbError::InterruptedChange`] for a transaction that only a writer
    /// can undo, and [`DbError::OlderDatabase`] or [`DbError::SchemaNewer`] as [`Self::open`] does.
    /// Other errors include failed reads and incorrect keys.
    pub fn open_for_reading(path: &Path, key: Option<&DerivedKey>) -> Result<Self> {
        Self::open_read_only(path, key)
    }

    /// Opens a connection without running migrations. The caller must hold the writer lock
    /// to write through this handle. Returns [`DbError::SchemaOutdated`] if the main connection
    /// has yet to apply the latest migration, [`DbError::OlderDatabase`] or
    /// [`DbError::SchemaNewer`] as [`Self::open`] does, plus any errors opening the connection.
    pub fn open_current(path: &Path, key: Option<&DerivedKey>) -> Result<Self> {
        suppress_sqlcipher_log();
        let encrypted = key.is_some();
        let path_str = path.display().to_string();
        adamantine_core::timed_result!(
            tracing::Level::DEBUG,
            "db.open_current",
            path = path_str.as_str(),
            encrypted = encrypted
            ; {
                let (conn, version) = connect(path, key)?;
                require_current_schema(version, path)?;
                Ok(Self::new(conn, path))
            }
        )
    }

    /// Opens an existing database through a read-only connection, for a process that holds no
    /// writer lock and must leave the directory as it found it: nothing is created or migrated and
    /// the database file is never written. SQLite may still create the WAL sidecar files beside a
    /// database that is not refused. Returns the errors of [`Self::open_for_reading`].
    pub fn open_read_only(path: &Path, key: Option<&DerivedKey>) -> Result<Self> {
        let (database, version) = Self::open_read_only_allowing_older(path, key)?;
        require_current_schema(version, path)?;
        Ok(database)
    }

    /// [`Self::open_read_only`] also for a database with migrations to apply, returning the schema
    /// version found, `None` for an empty one. The caller may only read what a database of that version
    /// holds.
    pub fn open_read_only_allowing_older(
        path: &Path,
        key: Option<&DerivedKey>,
    ) -> Result<(Self, Option<i64>)> {
        suppress_sqlcipher_log();
        let encrypted = key.is_some();
        let path_str = path.display().to_string();
        adamantine_core::timed_result!(
            tracing::Level::INFO,
            "db.open_read_only",
            path = path_str.as_str(),
            encrypted = encrypted
            ; {
                Self::require_existing(path)?;
                refuse_before_opening(path, key)?;
                let conn = Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .map_err(query_error(format_args!(
                    "failed to open database read-only: {}", path.display()
                )))?;
                if let Some(key) = key {
                    apply_key(&conn, key)?;
                }
                enable_foreign_keys(&conn)?;
                let version = migrations::schema_version(&conn)
                    .map_err(|error| name_interrupted_change(error, path))?;
                refuse_unsupported(version, path)?;
                Ok((Self::new(conn, path), version))
            }
        )
    }

    /// Checks whether a database file exists before obtaining its key.
    /// Returns [`DbError::Missing`] when absent or [`DbError::Io`] when it cannot be inspected.
    pub fn require_existing(path: &Path) -> Result<()> {
        if !path.try_exists().map_err(|source| DbError::Io {
            context: format!("failed to inspect database: {}", path.display()),
            source,
        })? {
            return Err(DbError::Missing {
                path: path.to_path_buf(),
            });
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    /// [`Self::open_in_memory`], for tests that need no file.
    #[cfg(test)]
    pub(crate) fn in_memory() -> Self {
        Self::open_in_memory().unwrap()
    }

    /// What this database was opened from: its file, or the URI of one in memory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Re-encrypts the database from `old_key`, which opened this connection, to `new_key` in one
    /// transaction, and confirms it by opening the database with `new_key`.
    ///
    /// SQLCipher reports success even when it could not write, for example while another
    /// connection holds the write lock. It then leaves this connection reading with the old key
    /// and writing with the new one, so that its next write would destroy the database. An
    /// unconfirmed rekey therefore reopens this connection with `old_key`.
    ///
    /// Errors with [`DbError::RekeyUnconfirmed`] when the database does not open with `new_key`,
    /// with the error of reopening when that fails too (this handle then reaches no database),
    /// and with [`DbError::Query`] when SQLCipher refuses the rekey outright.
    pub fn rekey(&mut self, old_key: &DerivedKey, new_key: &DerivedKey) -> Result<()> {
        adamantine_core::timed_result!(tracing::Level::INFO, "db.rekey", ; {
            self.conn
                .execute_batch(&new_key.rekey_pragma())
                .map_err(query_error("failed to rekey database"))?;
            let Err(source) = Self::open_read_only_allowing_older(&self.path, Some(new_key)) else {
                return Ok(());
            };
            // The old connection is closed first, so that a failure to reopen cannot leave it
            // in use.
            self.conn = Connection::open_in_memory()?;
            (self.conn, _) = connect(&self.path, Some(old_key))?;
            Err(DbError::RekeyUnconfirmed {
                path: self.path.clone(),
                source: Box::new(source),
            })
        })
    }

    /// Refuses with [`DbError::KeyLocked`], in all later SQL on this connection, the pragmas that
    /// change the key or the encryption of a database or write a file of their own, before they
    /// take effect. The app opens only a database whose key comes from the passkey and the salt, so
    /// SQL from a user must not run without this. Reading an encryption setting stays allowed.
    /// Errors when the connection does not take the lock.
    pub fn lock_key(&self) -> Result<()> {
        self.refuse_pragmas(key_refusal)
    }

    /// [`Self::lock_key`] that also makes every later statement on this connection fail that would
    /// write to a database, this one or one it attaches, and refuses with
    /// [`DbError::QueryOnlyLocked`] the SQL that would lift that.
    pub fn lock_query_only(&self) -> Result<()> {
        self.execute_batch("PRAGMA query_only = ON;")?;
        self.refuse_pragmas(query_only_refusal)
    }

    /// Denies each pragma for which `refusal` gives a reason. SQLite asks before it carries one
    /// out, with the name it understood, however the statement spells it.
    fn refuse_pragmas(&self, refusal: fn(&str, Option<&str>) -> Option<DbError>) -> Result<()> {
        let last_refusal = Arc::clone(&self.refusal);
        let authorizer = move |context: AuthContext<'_>| {
            let AuthAction::Pragma {
                pragma_name,
                pragma_value,
            } = context.action
            else {
                return Authorization::Allow;
            };
            let Some(refused) = refusal(pragma_name, pragma_value) else {
                return Authorization::Allow;
            };
            *last_refusal.lock().unwrap_or_else(PoisonError::into_inner) = Some(refused);
            Authorization::Deny
        };
        self.conn
            .authorizer(Some(authorizer))
            .map_err(query_error("failed to restrict the pragmas"))
    }

    /// Maps the failure to prepare a statement the user wrote.
    fn prepare_error(&self, source: rusqlite::Error) -> DbError {
        if source.sqlite_error_code() == Some(ErrorCode::AuthorizationForStatementDenied)
            && let Some(refused) = self
                .refusal
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        {
            return refused;
        }
        query_error("failed to prepare query")(source)
    }

    /// Execute a single SQL statement, with or without its `;`.
    /// Errors with [`DbError::BlankSql`] or [`DbError::SeveralStatements`] when `sql` does not hold
    /// exactly one. Finding a second one means preparing it, and SQLite carries out some pragmas
    /// while it prepares them. Other errors propagate the underlying rusqlite error verbatim,
    /// including `attempt to write a readonly database` when called on a connection opened with
    /// `PRAGMA query_only = ON`.
    ///
    /// Routing every statement through here handles `INSERT ... RETURNING`, bare `VALUES`, and
    /// comment-leading SQL uniformly, so callers must not reintroduce a leading-keyword heuristic.
    pub fn execute_query(&self, sql: &str) -> Result<QueryRows> {
        let mut statements = Batch::new(&self.conn, sql);
        let mut statement = statements
            .next()
            .map_err(|source| self.prepare_error(source))?
            .ok_or(DbError::BlankSql)?;
        // A second one may not even prepare, for example because it needs what the first creates.
        if !matches!(statements.next(), Ok(None)) {
            return Err(DbError::SeveralStatements);
        }
        self.run(&mut statement)
    }

    /// Runs the statements of `sql` in order, handing what each gave to `each`. SQLite finds where
    /// a statement ends, so only it decides what is one, and the last one needs no `;`. Blank SQL
    /// and comments run nothing.
    ///
    /// Stops at the first error, of a statement as in [`Self::execute_query`] or of `each`; what
    /// ran before it stays done. Refuses SQL with a NUL character, where SQLite stops reading,
    /// before it runs any.
    pub fn execute_script<E: From<DbError>>(
        &self,
        sql: &str,
        mut each: impl FnMut(QueryRows) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        CString::new(sql).map_err(|nul| self.prepare_error(nul.into()))?;
        let mut statements = Batch::new(&self.conn, sql);
        while let Some(mut statement) = statements
            .next()
            .map_err(|source| self.prepare_error(quoting_one_line(source)))?
        {
            each(self.run(&mut statement)?)?;
        }
        Ok(())
    }

    fn run(&self, statement: &mut Statement<'_>) -> Result<QueryRows> {
        let changes_before = self.conn.total_changes();
        let headers: Vec<String> = statement
            .column_names()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let column_count = headers.len();
        let mut rows = Vec::new();
        let mut cursor = statement
            .query([])
            .map_err(query_error("failed to execute query"))?;
        while let Some(row) = cursor.next().map_err(query_error("failed to read row"))? {
            let mut values = Vec::with_capacity(column_count);
            for idx in 0..column_count {
                values.push(row.get::<_, rusqlite::types::Value>(idx)?);
            }
            rows.push(values);
        }
        // SQLite's own count stays at that of the last statement that changed rows.
        let affected = if self.conn.total_changes() == changes_before {
            0
        } else {
            self.conn.changes()
        };
        Ok(QueryRows {
            headers,
            rows,
            affected,
        })
    }

    /// Expose the raw connection for crate-internal modules that build
    /// dynamic SQL outside the typed Database methods (e.g., the search executor).
    pub(crate) fn with_connection<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&Connection) -> R,
    {
        f(&self.conn)
    }

    /// Run one or more SQL statements, discarding any returned rows.
    /// Use for pragma-like operations and SQLCipher control statements
    /// (ATTACH ... KEY, SELECT sqlcipher_export, DETACH) where the result
    /// set is unused but the side effect is needed.
    pub fn execute_batch(&self, sql: &str) -> Result<()> {
        self.conn
            .execute_batch(sql)
            .map_err(query_error("failed to execute batch"))
    }
}

/// Characters and personas stored by name for tests whose sessions refer to them, which the
/// foreign keys on those references require.
#[cfg(test)]
pub(crate) mod test_rows {
    use adamantine_core::character::CharacterId;
    use adamantine_core::persona::PersonaId;
    use rusqlite::{Connection, params};
    use uuid::Uuid;

    /// The id [`store_characters`] gives the character named `name`.
    pub fn character(name: &str) -> CharacterId {
        CharacterId::from_uuid(Uuid::new_v5(
            &Uuid::NAMESPACE_OID,
            format!("character:{name}").as_bytes(),
        ))
    }

    /// The id [`store_personas`] gives the persona named `name`.
    pub fn persona(name: &str) -> PersonaId {
        PersonaId::from_uuid(Uuid::new_v5(
            &Uuid::NAMESPACE_OID,
            format!("persona:{name}").as_bytes(),
        ))
    }

    /// Stores an empty live character for each of `names`.
    pub fn store_characters(conn: &Connection, names: &[&str]) {
        for name in names {
            conn.execute(
                "INSERT INTO characters (id, name, name_key, description, personality, scenario,
                     first_mes, mes_example, system_prompt, post_history_instructions,
                     alternate_greetings, created_at, updated_at)
                 VALUES (?1, ?2, lower(?2), '', '', '', '', '', '', '', '[]', 'now', 'now')",
                params![character(name).to_string(), name],
            )
            .unwrap();
        }
    }

    /// Stores an empty persona for each of `names`.
    pub fn store_personas(conn: &Connection, names: &[&str]) {
        for name in names {
            conn.execute(
                "INSERT INTO personas (id, name, name_key, persona, created_at, updated_at)
                 VALUES (?1, ?2, lower(?2), '', 'now', 'now')",
                params![persona(name).to_string(), name],
            )
            .unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::Database;
    use crate::error::DbError;
    use adamantine_core::crypto::{derive_key, load_or_create_salt};
    use adamantine_core::session::{Message, Node, NodeId, Role, Session};
    use adamantine_core::text::error_chain;

    fn make_key(dir: &TempDir) -> adamantine_core::crypto::DerivedKey {
        let salt_path = dir.path().join(".salt");
        let salt = load_or_create_salt(&salt_path).unwrap();
        derive_key("test-passkey", &salt).unwrap()
    }

    struct BranchingIds {
        branch_parent: NodeId,
        branch_leaf: NodeId,
    }

    fn build_branching_session() -> (Session, BranchingIds) {
        let mut session = Session::default();
        let root = session
            .tree
            .push(None, Message::new(Role::User, "root".to_owned()));
        let intro = session.tree.push(
            Some(root),
            Message::new(Role::Assistant, "intro".to_owned()),
        );
        let branch_parent = session.tree.push(
            Some(intro),
            Message::new(Role::User, "branch here".to_owned()),
        );
        session.tree.push(
            Some(branch_parent),
            Message::new(Role::Assistant, "left branch".to_owned()),
        );
        session.tree.set_head(Some(branch_parent));

        let right_branch = session.tree.push(
            Some(branch_parent),
            Message::new(Role::Assistant, "right branch".to_owned()),
        );
        let right_user = session.tree.push(
            Some(right_branch),
            Message::new(Role::User, "right follow-up".to_owned()),
        );
        let branch_leaf = session.tree.push(
            Some(right_user),
            Message::new(Role::Assistant, "right leaf".to_owned()),
        );

        (
            session,
            BranchingIds {
                branch_parent,
                branch_leaf,
            },
        )
    }

    #[test]
    fn encrypted_db_load_rehydrates_preferred_branch_choices() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("encrypted.db");
        let key = make_key(&dir);

        let (session, ids) = build_branching_session();
        let mut db = Database::open(&db_path, Some(&key)).unwrap();
        db.insert_session("enc-branch-test", &session, None)
            .unwrap();
        drop(db);

        let db = Database::open(&db_path, Some(&key)).unwrap();
        let mut loaded = db.load_session("enc-branch-test").unwrap();

        loaded.tree.switch_to(ids.branch_parent);
        assert_eq!(loaded.tree.head(), Some(ids.branch_leaf));
    }

    #[test]
    fn a_rekey_that_sqlcipher_skips_is_reported_and_the_old_key_keeps_working() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("data.db");
        let key = |passkey: &str| {
            adamantine_core::crypto::derive_key(passkey, &[7; adamantine_core::crypto::SALT_LEN])
                .unwrap()
        };
        let (old, new) = (key("old"), key("new"));
        let mut db = Database::open(&path, Some(&old)).unwrap();
        db.execute_batch("PRAGMA busy_timeout = 0").unwrap();
        let writer = Database::open_current(&path, Some(&old)).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();

        let error = db.rekey(&old, &new).unwrap_err();

        assert!(
            matches!(error, crate::DbError::RekeyUnconfirmed { .. }),
            "{error:?}"
        );
        drop(writer);
        db.execute_batch("CREATE TABLE written_after(x); INSERT INTO written_after VALUES (1)")
            .unwrap();
        drop(db);
        let reopened = Database::open_current(&path, Some(&old)).unwrap();
        let check = reopened.execute_query("PRAGMA integrity_check").unwrap();
        assert_eq!(
            check.rows,
            [[rusqlite::types::Value::Text("ok".to_owned())]]
        );
    }

    #[test]
    fn a_database_in_memory_is_shared_by_the_connections_opened_by_its_path_alone() {
        let first = Database::open_in_memory().unwrap();
        let other = Database::open_in_memory().unwrap();
        let second = Database::open_current(first.path(), None).unwrap();
        let persona = |name: &str| adamantine_core::persona::PersonaFile {
            name: name.to_owned(),
            persona: String::new(),
        };

        let written = [
            first.insert_persona(&persona("Ada")).unwrap(),
            second.insert_persona(&persona("Bob")).unwrap(),
        ];

        for id in &written {
            assert!(first.load_persona(id).is_ok() && second.load_persona(id).is_ok());
            assert!(other.load_persona(id).is_err());
        }
    }

    #[test]
    fn execute_query_returns_rows_and_headers() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("plain.db");
        let db = Database::open(&db_path, None).unwrap();

        db.execute_batch(
            "INSERT INTO personas (id, name, name_key, persona, created_at, updated_at) \
             VALUES ('alice', 'Alice', 'alice', 'curious', '2026-04-17T00:00:00Z', '2026-04-17T00:00:00Z')",
        )
        .unwrap();

        let rows = db
            .execute_query("SELECT id, name FROM personas ORDER BY id")
            .unwrap();

        assert_eq!(rows.headers, vec!["id".to_owned(), "name".to_owned()]);
        assert_eq!(rows.rows.len(), 1);
        let first = &rows.rows[0];
        assert_eq!(first.len(), 2);
        match (&first[0], &first[1]) {
            (rusqlite::types::Value::Text(s), rusqlite::types::Value::Text(n)) => {
                assert_eq!(s, "alice");
                assert_eq!(n, "Alice");
            }
            other => panic!("unexpected row values: {other:?}"),
        }
    }

    #[test]
    fn a_script_stops_at_its_first_error_and_quotes_only_its_line() {
        let db = Database::in_memory();
        let mut ran = Vec::new();

        let refused = db
            .execute_script::<DbError>(
                "CREATE TABLE a(b);\nINSERT INTO a VALUES (1), (2); -- two\nSELECT 'é' AS\n  é nonsense b;\nDROP TABLE a;",
                |rows| {
                    ran.push(rows.affected);
                    Ok(())
                },
            )
            .unwrap_err();

        assert_eq!(ran, [0, 2]);
        let message = error_chain(&refused);
        assert!(
            message.contains("syntax error in   é nonsense b; at offset 5"),
            "{message}"
        );
        assert_eq!(db.execute_query("SELECT * FROM a").unwrap().rows.len(), 2);
    }

    #[test]
    fn a_script_sqlite_would_read_only_in_part_runs_nothing() {
        let db = Database::in_memory();

        let refused =
            db.execute_script::<DbError>("CREATE TABLE a(b);\0 DROP TABLE a;", |_| Ok(()));

        assert!(refused.is_err());
        assert!(db.execute_query("SELECT * FROM a").is_err());
    }

    #[test]
    fn open_creates_new_database() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("test.db");

        let db = Database::open(&db_path, None).unwrap();

        let version: i64 = db
            .conn()
            .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(version, super::migrations::CURRENT_VERSION);
    }

    #[test]
    fn open_encrypted_database() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("encrypted.db");
        let key = make_key(&dir);

        {
            let db = Database::open(&db_path, Some(&key)).unwrap();
            db.conn()
                .execute(
                    "INSERT INTO sessions (id, created_at, updated_at) VALUES (?1, ?2, ?3)",
                    rusqlite::params![
                        "test-session-id",
                        "2026-01-01T00:00:00Z",
                        "2026-01-01T00:00:00Z"
                    ],
                )
                .unwrap();
        }

        {
            let db = Database::open(&db_path, Some(&key)).unwrap();
            let id: String = db
                .conn()
                .query_row(
                    "SELECT id FROM sessions WHERE id = ?1",
                    rusqlite::params!["test-session-id"],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(id, "test-session-id");
        }

        {
            let result = Database::open(&db_path, None);
            assert!(
                result.is_err(),
                "opening encrypted database without key should fail"
            );
        }
    }

    #[test]
    fn open_unencrypted_database() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("plain.db");

        {
            let db = Database::open(&db_path, None).unwrap();
            db.conn()
                .execute(
                    "INSERT INTO sessions (id, created_at, updated_at) VALUES (?1, ?2, ?3)",
                    rusqlite::params![
                        "plain-session-id",
                        "2026-01-01T00:00:00Z",
                        "2026-01-01T00:00:00Z"
                    ],
                )
                .unwrap();
        }

        {
            let db = Database::open(&db_path, None).unwrap();
            let id: String = db
                .conn()
                .query_row(
                    "SELECT id FROM sessions WHERE id = ?1",
                    rusqlite::params!["plain-session-id"],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(id, "plain-session-id");
        }
    }

    #[cfg(unix)]
    #[test]
    fn open_restricts_database_file_to_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("perms.db");

        let _db = Database::open(&db_path, None).unwrap();

        let mode = std::fs::metadata(&db_path).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "database file must be owner read/write only"
        );
    }

    #[test]
    fn upsert_message_on_a_fresh_connection_waits_for_a_write_lock_held_elsewhere() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("plain.db");
        let mut setup = Database::open(&db_path, None).unwrap();
        setup
            .insert_session("sess", &Session::default(), None)
            .unwrap();
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let holder_path = db_path.clone();
        let holder = std::thread::spawn(move || {
            let other = Database::open(&holder_path, None).unwrap();
            other.execute_batch("BEGIN IMMEDIATE").unwrap();
            held_tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(1500));
            other.execute_batch("COMMIT").unwrap();
        });
        held_rx.recv().unwrap();
        let node = Node {
            id: 0,
            parent: None,
            children: Vec::new(),
            message: Message::new(Role::User, "hello".to_owned()),
        };

        let mut fresh = Database::open(&db_path, None).unwrap();
        fresh.upsert_message("sess", &node).unwrap();
        holder.join().unwrap();

        assert_eq!(setup.load_session("sess").unwrap().tree.node_count(), 1);
    }
}
