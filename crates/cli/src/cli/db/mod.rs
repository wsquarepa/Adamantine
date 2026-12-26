//! `admc db` subcommand group: direct inspection and editing of the encrypted
//! database via the existing decryption pipeline.

pub mod dump;
pub mod format;
pub mod import;
pub mod parser;
pub mod shell;
pub mod sql;

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use adamantine_core::crypto::DerivedKey;
use adamantine_storage::DbError;
use adamantine_storage::db::{Database, QueryRows};
use anyhow::{Context as _, Result, anyhow};
use zeroize::Zeroizing;

use self::format::Format;
use crate::cli::{Args, DbSubcommand};
use crate::exit::ExitError;
use crate::validation::{self, KeyUse, UnlockSources};

/// Resolved context shared by the db subcommands that open the database themselves.
pub struct DbContext {
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub key: Option<DerivedKey>,
    database: Option<Database>,
}

pub(crate) fn dispatch(
    args: &Args,
    passkey: Option<Zeroizing<String>>,
    sources: UnlockSources<'_>,
    command: &DbSubcommand,
) -> Result<()> {
    adamantine_storage::db::suppress_sqlcipher_log();
    let data_dir = args
        .data
        .clone()
        .unwrap_or_else(adamantine_config::data_dir);
    let context = |passkey, key_use| resolve_context(args, &data_dir, passkey, sources, key_use);
    match command {
        DbSubcommand::Sql {
            write,
            format,
            query,
        } => {
            let mut ctx = context(passkey, opening_use(*write))?;
            sql::run(&mut ctx, *write, *format, query).map_err(refuse_sql)
        }
        DbSubcommand::Shell { write, private } => {
            let mut ctx = context(passkey, opening_use(*write))?;
            shell::run(&mut ctx, *write, *private)
        }
        DbSubcommand::Dump { yes, path } => {
            let ctx = context(passkey, KeyUse::KeysOnly)?;
            dump::run(&ctx, *yes, path)
        }
        DbSubcommand::Import { yes, path } => {
            let resolve_keys = (!args.no_encrypt)
                .then_some(|| validation::resolve_key_set(sources, &data_dir, passkey));
            import::run(&data_dir, resolve_keys, *yes, path)
        }
    }
}

/// [`advise`] for `db sql`, whose request is not valid when its SQL is not one statement.
fn refuse_sql(error: anyhow::Error) -> anyhow::Error {
    let is_one_statement = !error.is::<parser::NeverClosed>()
        && !matches!(
            error.downcast_ref(),
            Some(DbError::BlankSql | DbError::SeveralStatements)
        );
    let advised = advise(error);
    if is_one_statement {
        return advised;
    }
    ExitError::refused(advised).into()
}

/// Adds to the refusal of SQL the user wrote what to do instead. Any other error stays as it is.
fn advise(error: anyhow::Error) -> anyhow::Error {
    let advice = match error.downcast_ref() {
        Some(DbError::KeyLocked { pragma }) if !pragma.starts_with("cipher_") => {
            "change the passkey in the desktop app, in Settings › Data & security"
        }
        Some(DbError::QueryOnlyLocked) => "run the command with --write to enable writes",
        Some(DbError::BlankSql) => "db sql needs a statement",
        Some(DbError::SeveralStatements) => "use db shell or .read for multi-statement scripts",
        _ => return error,
    };
    anyhow!("{error}; {advice}")
}

/// Writes the rows a statement gave to stdout, or how many it changed to stderr. Returns the error
/// of writing to stdout.
fn print_result(result: &QueryRows, format: Format, show_headers: bool) -> io::Result<()> {
    if result.headers.is_empty() {
        eprintln!("{} row(s) affected", result.affected);
        return Ok(());
    }
    let output = format.render(&result.headers, &result.rows, show_headers);
    io::stdout().write_all(output.as_bytes())
}

fn opening_use(write: bool) -> KeyUse {
    if write {
        KeyUse::WriteDatabase
    } else {
        KeyUse::ReadDatabase
    }
}

pub(crate) fn is_read_only(command: &DbSubcommand) -> bool {
    matches!(
        command,
        DbSubcommand::Sql { write: false, .. }
            | DbSubcommand::Shell { write: false, .. }
            | DbSubcommand::Dump { .. }
    )
}

fn resolve_context(
    args: &Args,
    data_dir: &Path,
    passkey: Option<Zeroizing<String>>,
    sources: UnlockSources<'_>,
    key_use: KeyUse,
) -> Result<DbContext> {
    match key_use {
        KeyUse::WriteDatabase => crate::data_dir::require_not_lost(data_dir)?,
        KeyUse::ReadDatabase | KeyUse::KeysOnly => crate::data_dir::require_database(data_dir)?,
    }
    let (key, database) = if args.no_encrypt {
        (None, None)
    } else {
        let resolved = validation::resolve_database_key(sources, data_dir, passkey, key_use)?;
        (Some(resolved.key), resolved.database)
    };
    Ok(DbContext {
        data_dir: data_dir.to_owned(),
        db_path: data_dir.join("data.db"),
        key,
        database,
    })
}

impl DbContext {
    /// Opens the database for SQL the user writes, which cannot change its key, nor anything else
    /// without `write`. Returns the errors of opening it.
    fn open_database(&mut self, write: bool) -> Result<Database> {
        let key = self.key.as_ref();
        let database = match self.database.take() {
            Some(database) => database,
            // Only --write holds the writer lock, which migrating the schema needs.
            None if write => crate::data_dir::open_database(&self.data_dir, key)?,
            None => crate::data_dir::open_for_reading(&self.data_dir, key)?,
        };
        if write {
            database.lock_key()
        } else {
            database.lock_query_only()
        }
        .context("failed to restrict what SQL may do")?;
        Ok(database)
    }
}
