//! Typed error type for the storage layer.

use std::fmt::{self, Display};
use std::path::PathBuf;

use adamantine_core::preset::PresetKind;
use adamantine_core::session::NodeId;
use adamantine_core::text::MADE_BEFORE_4_0_0;
use rusqlite::ErrorCode;
use uuid::Uuid;

/// A kind of stored object the user names. Shown as a sentence names one of the kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    Character,
    Persona,
    Worldbook,
    SystemPrompt,
    Preset(PresetKind),
    SamplingPreset,
    Macro,
}

impl Display for ObjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Character => f.write_str("character"),
            Self::Persona => f.write_str("persona"),
            Self::Worldbook => f.write_str("World book"),
            Self::SystemPrompt => f.write_str("system prompt"),
            Self::Preset(kind) => write!(f, "{kind} preset"),
            Self::SamplingPreset => f.write_str("sampling preset"),
            Self::Macro => f.write_str("macro"),
        }
    }
}

fn name_in_use(kind: &ObjectKind, name: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match kind {
        ObjectKind::Preset(_) => write!(f, "another {kind} is named {name:?}"),
        _ => write!(f, "a {kind} named {name:?} already exists"),
    }
}

fn blank_name(kind: &ObjectKind, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match kind {
        ObjectKind::Preset(_) => write!(f, "the {kind} needs a name"),
        _ => write!(f, "a {kind} needs a name"),
    }
}

/// The database at `path` was made by a version before 4.0.0, which no later version opens.
#[derive(Debug, thiserror::Error)]
#[error("the database {} {MADE_BEFORE_4_0_0}", .path.display())]
pub struct OlderDatabase {
    pub path: PathBuf,
}

/// All errors produced by the storage layer.
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    /// A SQL operation failed; `context` describes the operation.
    #[error("{context}")]
    Query {
        context: String,
        #[source]
        source: rusqlite::Error,
    },

    /// A raw rusqlite error with no extra context.
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),

    /// SQL tried to switch off the read-only mode of
    /// [`Database::lock_query_only`](crate::db::Database::lock_query_only).
    #[error("PRAGMA query_only cannot be modified in read-only mode")]
    QueryOnlyLocked,

    /// SQL used a pragma that [`Database::lock_key`](crate::db::Database::lock_key) refuses.
    /// `pragma` is its name in lower case.
    #[error(
        "PRAGMA {pragma} is refused, because it can change the encryption of a database or write to a file"
    )]
    KeyLocked { pragma: String },

    /// The SQL to run holds nothing but whitespace, comments and semicolons.
    #[error("the SQL is blank")]
    BlankSql,

    /// The SQL to run holds more than the one statement whose rows are asked for.
    #[error("the SQL holds more than a single statement")]
    SeveralStatements,

    /// The requested session was not found.
    #[error("session not found: {id}")]
    SessionNotFound { id: String },

    /// The session has no message with this ID.
    #[error("message {node_id} does not exist in session {session_id}")]
    MessageNotFound { session_id: String, node_id: NodeId },

    /// No object of the kind has this id. A deleted character can be read by its id, but counts
    /// as not found for a change.
    #[error("{kind} not found: {id}")]
    NotFound { kind: ObjectKind, id: Uuid },

    /// Another object of the kind has this name, ignoring case; a deleted character's name is
    /// free. `name` is the name asked for, and for a character or persona the holder's, as stored.
    #[error(fmt = name_in_use)]
    NameInUse { kind: ObjectKind, name: String },

    /// The name is empty or holds only whitespace.
    #[error(fmt = blank_name)]
    BlankName { kind: ObjectKind },

    /// Default must always be available to new sessions.
    #[error("the built-in Default sampling preset cannot be deleted")]
    DeleteDefaultSamplingPreset,

    /// Preset parameters sent as JSON must have finite numeric values.
    #[error("sampling preset {id} requires a finite {field}, got {value}")]
    NonFiniteSamplingParameter {
        id: Uuid,
        field: &'static str,
        value: f64,
    },

    /// Raw and Off mean "nothing", so they are never changed (ADR-0029).
    #[error("the {kind} preset {name} is locked and cannot be changed")]
    LockedPreset { kind: PresetKind, name: String },

    /// A kind's default, and its locked preset, are what every choice falls back on.
    #[error("the {kind} preset {name} cannot be deleted")]
    KeptPreset { kind: PresetKind, name: String },

    /// A preset table is missing the row every other choice falls back on.
    #[error("the {kind} presets are missing their default {id}")]
    DefaultPresetMissing { kind: PresetKind, id: Uuid },

    /// The regex rule ID does not exist.
    #[error("regex rule not found: {id}")]
    RegexRuleNotFound { id: Uuid },

    /// No Macro has this name, ignoring case.
    #[error("no macro named {name:?}")]
    MacroNotFound { name: String },

    /// The name breaks the Macro name rule.
    #[error("{name:?} cannot be a macro name")]
    InvalidMacroName {
        name: String,
        #[source]
        reason: adamantine_core::macros::MacroNameError,
    },

    /// The built-ins Assistant and Roleplay keep their names.
    #[error("the built-in system prompt {id} cannot be renamed")]
    RenameBuiltinSystemPrompt { id: Uuid },

    /// The built-ins Assistant and Roleplay are the prompts sessions fall back on.
    #[error("the built-in system prompt {id} cannot be deleted")]
    DeleteBuiltinSystemPrompt { id: Uuid },

    /// A serde_json serialization or deserialization error.
    #[error("{context}")]
    Json {
        context: String,
        #[source]
        source: adamantine_core::redact::JsonError,
    },

    /// System time is before the Unix epoch (should never happen on any reasonable system).
    #[error("system time before Unix epoch")]
    SystemTimeBeforeEpoch,

    /// The requested database file does not exist.
    #[error("no database yet at {}; run a writing command first", path.display())]
    Missing { path: PathBuf },

    /// A database opened for reading holds nothing yet, as after a set-up that was killed, or has
    /// migrations to apply. Only a writer, which holds the data directory's lock, may do that.
    #[error(
        "the database {} is not ready for this version of the app: it has schema version {found} and not {current}; run any writing admc command or open the desktop app once",
        path.display()
    )]
    SchemaOutdated {
        path: PathBuf,
        found: i64,
        current: i64,
    },

    /// No handle is ever opened on such a database, and nothing is written to it.
    #[error(transparent)]
    OlderDatabase(#[from] OlderDatabase),

    /// A newer build wrote the database. No handle is ever opened on one, so nothing reads it by
    /// rules this build does not know, and nothing writes to it.
    #[error(
        "the database {} has schema version {found}, newer than the {current} this version of the app knows; update the app to open it",
        path.display()
    )]
    SchemaNewer {
        path: PathBuf,
        found: i64,
        current: i64,
    },

    /// The file of the database holds part of a transaction that never ended. SQLite undoes it on
    /// the next open that may write, and reads nothing before that.
    #[error(
        "a change to the database {} was interrupted, and a read-only command cannot undo it; run any writing admc command or open the desktop app once to repair it",
        path.display()
    )]
    InterruptedChange { path: PathBuf },

    /// Export database was asked to write its copy where the database it copies, or one of its
    /// WAL files, is: the copy would replace the database itself.
    #[error(
        "{} is the database being exported, or one of its files; choose another destination",
        destination.display()
    )]
    ExportOntoSource { destination: PathBuf },

    /// An Export database run was cancelled through its `ExportCancel`, and left no file.
    #[error("the database export was cancelled")]
    ExportCancelled,

    /// The database does not open with the new key after a rekey that reported success.
    #[error("the database {} does not open with the new key after the rekey", path.display())]
    RekeyUnconfirmed {
        path: PathBuf,
        #[source]
        source: Box<DbError>,
    },

    /// A file I/O operation failed (e.g. chmod, WAL sidecar permissions).
    #[error("{context}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
}

impl DbError {
    /// What `SQLite` failed with, when a statement did.
    pub fn sqlite_error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Query { source, .. } | Self::Sqlite(source) => source.sqlite_error_code(),
            _ => None,
        }
    }

    /// Whether `SQLite` found that the file it read is damaged, or is no database under the key it
    /// was given, which it cannot tell from damage to the first page.
    pub fn is_unreadable_database(&self) -> bool {
        matches!(
            self.sqlite_error_code(),
            Some(ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt)
        )
    }
}

/// Convenience alias used throughout the storage crate.
pub type Result<T> = std::result::Result<T, DbError>;

/// Maps a SQLite failure to [`DbError::Query`] with `context`, for `map_err`. The context is
/// rendered only when the query fails, so pass `format_args!` for a formatted one.
pub(crate) fn query_error(context: impl Display) -> impl Fn(rusqlite::Error) -> DbError {
    move |source| DbError::Query {
        context: context.to_string(),
        source,
    }
}

/// The result of a lookup with a missing record turned into `None`. Every other error, such as a
/// row that cannot be read, is kept.
pub fn optional<T>(loaded: Result<T>) -> Result<Option<T>> {
    match loaded {
        Ok(value) => Ok(Some(value)),
        Err(DbError::SessionNotFound { .. } | DbError::NotFound { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fmt;

    use super::*;

    struct CountedContext<'a>(&'a Cell<u32>);

    impl fmt::Display for CountedContext<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.set(self.0.get() + 1);
            f.write_str("failed to do it")
        }
    }

    #[test]
    fn a_query_error_renders_its_context_only_when_the_query_fails() {
        let renders = Cell::new(0);
        let on_failure = query_error(CountedContext(&renders));
        assert_eq!(renders.get(), 0);

        let error = on_failure(rusqlite::Error::InvalidQuery);

        assert_eq!(error.to_string(), "failed to do it");
        assert_eq!(renders.get(), 1);
        assert!(matches!(
            error,
            DbError::Query {
                source: rusqlite::Error::InvalidQuery,
                ..
            }
        ));
    }
}
