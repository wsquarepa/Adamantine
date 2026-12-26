//! The exit codes of `admc`, and which of them an error ends it with.

use adamantine_app::data_dir::made_before_4_0_0;
use adamantine_app::writer_lock::WriterLockError;
use adamantine_storage::DbError;

pub(crate) const FAILURE: i32 = 1;
const INVALID_REQUEST: i32 = 2;
const USER_DECLINED: i32 = 2;
const SCHEMA_MISMATCH: i32 = 3;
const WRITER_LOCK: i32 = 4;
const SCHEMA_OUTDATED: i32 = 5;

/// What ends a command with an exit code that says why. The texts go to stderr as they are.
#[derive(Debug, thiserror::Error)]
pub enum ExitError {
    /// The user answered no to a question. The command has said all there is to say.
    #[error("declined")]
    Declined,
    #[error("{0}")]
    InvalidRequest(String),
    #[error("{0}")]
    SchemaMismatch(String),
}

impl ExitError {
    /// The refusal of a request that is not valid because of `reason`.
    pub(crate) fn refused(reason: impl std::fmt::Display) -> Self {
        Self::InvalidRequest(format!("error: {reason}"))
    }
}

/// The exit code of an `error` that has one of its own, and what is still to be said about it on
/// stderr.
pub fn code_and_message(error: &anyhow::Error) -> Option<(i32, Option<String>)> {
    if let Some(refusal) = made_before_4_0_0(error.as_ref()) {
        return Some((SCHEMA_MISMATCH, Some(refusal.to_string())));
    }
    let code = match error.downcast_ref() {
        Some(ExitError::Declined) => return Some((USER_DECLINED, None)),
        Some(ExitError::InvalidRequest(_)) => INVALID_REQUEST,
        Some(ExitError::SchemaMismatch(_)) => SCHEMA_MISMATCH,
        None => match (error.downcast_ref(), error.downcast_ref()) {
            (Some(WriterLockError::Held { .. }), _) => WRITER_LOCK,
            (_, Some(DbError::SchemaOutdated { .. })) => SCHEMA_OUTDATED,
            (_, Some(DbError::Missing { .. })) => FAILURE,
            _ => return None,
        },
    };
    Some((code, Some(format!("{error:#}"))))
}
