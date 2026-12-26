//! `admc db import <path>`: replace the encrypted database with the
//! contents of a plaintext SQLite file at the given path. Always backs up first, with the
//! user's `[backup]` settings; aborts on schema-version mismatch.

use std::io;
use std::path::{Path, PathBuf};

use adamantine_app::data_dir::{DatabaseLost, SaltLost};
use adamantine_app::data_dir_validation::require_salt;
use adamantine_app::database_replace::{self, DatabaseReplaceError};
use adamantine_app::passkey_check::{PasskeyCheckError, require_right_passkey};
use adamantine_backup::index::{load_index, open_index};
use adamantine_backup::snapshot::Snapshot;
use adamantine_core::crypto::{KeySet, holds_database};
use anyhow::{Context, Result};

use crate::data_dir::{head_with_the_way_back, warn_full_backup_lost};
use crate::exit::ExitError;
use crate::interactive::ask;
use crate::recover::require_listed_backups;

/// Asks unless `yes`, then replaces the database of `data_dir` with the copy at `path`, stored under
/// the keys that `resolve_keys` gives, or as plaintext without it.
///
/// In a directory that has no `.salt`, deriving the keys creates one, and a directory with a `.salt`
/// alone is refused from then on. So what needs no key comes first there, the question included, and
/// a failure after that removes the new `.salt` again. Anywhere else the keys are checked before the
/// question. The caller holds the writer lock.
pub(crate) fn run(
    data_dir: &Path,
    resolve_keys: Option<impl FnOnce() -> Result<KeySet>>,
    yes: bool,
    path: &Path,
) -> Result<()> {
    if !path.exists() {
        anyhow::bail!("plaintext file does not exist: {}", path.display());
    }
    check_copy(data_dir, path)?;
    let confirm = || confirm_replacement(data_dir, yes, path);
    let Some(resolve_keys) = resolve_keys else {
        return replace(data_dir, None, confirm, path);
    };
    if has_salt(data_dir)? {
        return replace(data_dir, Some(&resolve_keys()?), confirm, path);
    }
    require_salt(data_dir)?;
    // They may be encrypted (see [`SaltLost::find`]).
    require_listed_backups(data_dir, load_index(&index_path(data_dir)))?;
    confirm()?;
    let imported = resolve_keys().and_then(|keys| replace(data_dir, Some(&keys), || Ok(()), path));
    if imported.is_err() {
        discard_new_salt(data_dir);
    }
    imported
}

/// Errors with the exit code of another schema version for a copy that a newer version made.
fn check_copy(data_dir: &Path, path: &Path) -> Result<()> {
    match database_replace::check_copy_version(path) {
        Err(DatabaseReplaceError::SchemaMismatch { found, expected }) => {
            Err(ExitError::SchemaMismatch(format!(
                "the copy {} has schema version {found}, newer than the {expected} this version of \
                 the app knows; update the app to import it",
                path.display()
            ))
            .into())
        }
        checked => checked.map_err(|error| refused(data_dir, error)),
    }
}

/// `error` as what kept the database of `data_dir` from being replaced, unless it is replaced all the
/// same.
fn refused(data_dir: &Path, error: DatabaseReplaceError) -> anyhow::Error {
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
}

fn confirm_replacement(data_dir: &Path, yes: bool, path: &Path) -> Result<()> {
    let prompt = format!(
        "Replace contents of {} with {}?",
        data_dir.join("data.db").display(),
        path.display()
    );
    if yes || ask(&prompt)? {
        Ok(())
    } else {
        Err(ExitError::Declined.into())
    }
}

fn replace(
    data_dir: &Path,
    keys: Option<&KeySet>,
    confirm: impl FnOnce() -> Result<()>,
    path: &Path,
) -> Result<()> {
    let refused = |error| refused(data_dir, error);
    database_replace::check_replacement(data_dir, keys, path).map_err(refused)?;
    if let Some(keys) = keys {
        require_passkey_of_a_lost_database(data_dir, keys)?;
    }
    confirm()?;

    let backup_config = adamantine_config::load()
        .context(
            "the [backup] settings for the pre-import backup could not be read, so the database \
             was not replaced",
        )?
        .backup;
    let backup = database_replace::replace_database(data_dir, keys, path, &backup_config)
        .map_err(refused)?;

    eprintln!(
        "Imported {} into {}",
        path.display(),
        data_dir.join("data.db").display()
    );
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

fn has_salt(data_dir: &Path) -> Result<bool> {
    let salt = data_dir.join(".salt");
    salt.try_exists()
        .with_context(|| format!("failed to inspect {}", salt.display()))
}

/// Removes the `.salt` that a failed import created in `data_dir`, unless the new database is in
/// place, which opens only with it.
fn discard_new_salt(data_dir: &Path) {
    let salt = data_dir.join(".salt");
    let discarded = match holds_database(&data_dir.join("data.db")) {
        Ok(true) => Ok(()),
        Ok(false) => std::fs::remove_file(&salt),
        Err(error) => Err(error),
    };
    if let Err(error) = discarded
        && error.kind() != io::ErrorKind::NotFound
    {
        eprintln!(
            "Warning: the new {} was left behind: {error}. If there is no data.db beside it, move it \
             away before you import again",
            salt.display()
        );
    }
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

#[cfg(test)]
mod tests {
    use super::discard_new_salt;

    #[test]
    fn a_failed_import_keeps_the_salt_of_a_database_that_is_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let salt = dir.path().join(".salt");
        std::fs::write(&salt, [0; 16]).unwrap();
        std::fs::write(dir.path().join("data.db"), "a database").unwrap();
        discard_new_salt(dir.path());
        assert!(salt.exists());

        std::fs::write(dir.path().join("data.db"), "").unwrap();
        discard_new_salt(dir.path());
        assert!(!salt.exists());
    }
}
