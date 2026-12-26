//! `admc db import <path>`: replace the encrypted database with the
//! contents of a plaintext SQLite file at the given path. Always backs up first, with the
//! user's `[backup]` settings; aborts on schema-version mismatch.

use std::path::{Path, PathBuf};

use adamantine_app::data_dir::{DatabaseLost, SaltLost};
use adamantine_app::database_replace::{self, DatabaseReplaceError};
use adamantine_app::passkey_check::{PasskeyCheckError, require_right_passkey};
use adamantine_backup::index::{load_index, open_index};
use adamantine_backup::snapshot::Snapshot;
use adamantine_core::crypto::KeySet;
use anyhow::{Context, Result};

use crate::data_dir::{head_with_the_way_back, warn_full_backup_lost};
use crate::exit::ExitError;
use crate::interactive::ask;
use crate::recover::require_listed_backups;

pub fn run(data_dir: &Path, keys: Option<&KeySet>, yes: bool, path: &Path) -> Result<()> {
    let db_path = data_dir.join("data.db");
    if !path.exists() {
        anyhow::bail!("plaintext file does not exist: {}", path.display());
    }

    let refused = |error: DatabaseReplaceError| {
        if error.is_replaced() {
            return error.into();
        }
        let is_of_live_database = matches!(
            error,
            DatabaseReplaceError::Backup(_) | DatabaseReplaceError::ReadDatabase { .. }
        );
        let error = anyhow::Error::from(error).context("the database was not replaced");
        if is_of_live_database {
            head_with_the_way_back(data_dir, error)
        } else {
            error
        }
    };
    match database_replace::check_replacement(data_dir, keys, path) {
        Err(DatabaseReplaceError::SchemaMismatch { found, expected }) => {
            return Err(ExitError::SchemaMismatch(format!(
                "the copy {} has schema version {found}, newer than the {expected} this version of \
                 the app knows; update the app to import it",
                path.display()
            ))
            .into());
        }
        checked => checked.map_err(refused)?,
    }
    if let Some(keys) = keys {
        require_passkey_of_a_lost_database(data_dir, keys)?;
    }

    if !yes {
        let prompt = format!(
            "Replace contents of {} with {}?",
            db_path.display(),
            path.display()
        );
        if !ask(&prompt)? {
            return Err(ExitError::Declined.into());
        }
    }

    let backup_config = adamantine_config::load()
        .context(
            "the [backup] settings for the pre-import backup could not be read, so the database \
             was not replaced",
        )?
        .backup;
    let backup = database_replace::replace_database(data_dir, keys, path, &backup_config)
        .map_err(refused)?;

    eprintln!("Imported {} into {}", path.display(), db_path.display());
    if backup.is_some_and(Snapshot::found_base_unreadable) {
        warn_full_backup_lost(data_dir);
    }
    Ok(())
}

/// What an import into a directory that lost its `.salt` is refused with.
pub(crate) fn refuse_lost_salt(lost: &SaltLost) -> anyhow::Error {
    anyhow::anyhow!(
        "{}. If you have no copy of the .salt file, import into an empty directory instead",
        lost.cause()
    )
}

/// Refuses `data_dir` when its `.salt` is missing and its backup index does not list the backups
/// there are, as [`load_index`] and [`require_listed_backups`] do: they may be encrypted (see
/// [`SaltLost::find`]). Call it before any key is derived, which creates a missing salt.
pub(crate) fn require_listed_backups_without_salt(data_dir: &Path) -> Result<()> {
    let salt = data_dir.join(".salt");
    let has_salt = salt
        .try_exists()
        .with_context(|| format!("failed to inspect {}", salt.display()))?;
    if !has_salt {
        require_listed_backups(data_dir, load_index(&index_path(data_dir)))?;
    }
    Ok(())
}

fn index_path(data_dir: &Path) -> PathBuf {
    data_dir.join("backups/index.json")
}

/// Refuses `keys` when the database of `data_dir` is lost and they open none of its encrypted backups
/// (see [`require_right_passkey`]). No database is there to refuse a mistyped passkey, and one stored
/// under it could not be opened with the right one.
///
/// Errors also when the backup index cannot be opened, as [`open_index`] and
/// [`require_listed_backups`] do.
fn require_passkey_of_a_lost_database(data_dir: &Path, keys: &KeySet) -> Result<()> {
    if DatabaseLost::find(data_dir)?.is_none() {
        return Ok(());
    }
    let opened = open_index(&index_path(data_dir), Some(keys));
    let index = require_listed_backups(data_dir, opened)?;
    require_right_passkey(data_dir, keys, &index).map_err(|error| match error {
        PasskeyCheckError::OpensNoBackup => anyhow::anyhow!(
            "{error}. If you no longer have the passkey, import the copy into an empty directory \
             instead"
        ),
        error => error.into(),
    })
}
