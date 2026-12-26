//! Validation of an explicitly chosen data directory (`--data`), shared by the CLI and the
//! desktop app so both refuse the same foreign directories.
//!
//! The marker rules depend on `no_encrypt`. Encrypted mode (`false`) needs both `.salt` and
//! `data.db`, so a lone marker cannot bless a random directory. Plaintext mode (`true`) takes
//! `data.db` alone. In either mode a `.salt` alone is refused as [`SaltWithoutDatabase`], a directory
//! that lost its database and still has backups ([`DatabaseLost`]) qualifies, so that opening it can
//! name the way back, and one whose `.salt` is lost with the database is refused as [`SaltLost`].
//!
//! An empty `data.db` counts as no database. It still marks the directory as one of ours, because a
//! first set-up that is killed can leave it. The lock files, `.gui.sock` and what a killed writer had
//! staged never make a directory non-empty.

use std::io;
use std::path::{Path, PathBuf};

use adamantine_core::crypto::temp_file_target;
use thiserror::Error;

use crate::data_dir::{
    DATABASE_FILE, DatabaseLost, InspectError, SALT_FILE, SaltLost, SaltWithoutDatabase, data_flag,
    has_database,
};
use crate::database_replace::REPLACEMENT_FILE;
use crate::writer_lock::{self, LOCK_FILE, PID_FILE, WriterLockError};

/// The desktop app's single-instance socket. It is a socket, not a regular file, and like the
/// lock files it exists only while the app runs.
pub const GUI_SOCKET: &str = ".gui.sock";

#[derive(Debug, Error)]
pub enum DataDirCheckError {
    #[error("--data path exists but is not a directory: {}", .path.display())]
    NotADirectory { path: PathBuf },
    #[error("failed to read --data directory: {}", .path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "the data directory has data.db but no .salt: {}\n\
         pass {} --no-encrypt to open it as plaintext, or restore the .salt file before proceeding",
        .path.display(), data_flag(.path)
    )]
    DatabaseWithoutSalt { path: PathBuf },
    #[error(transparent)]
    SaltWithoutDatabase(#[from] SaltWithoutDatabase),
    #[error(
        "--data directory is not empty and does not appear to be an Adamantine Chat data directory: {}",
        .path.display()
    )]
    NotADataDirectory { path: PathBuf },
    #[error(transparent)]
    Inspect(#[from] InspectError),
    #[error(transparent)]
    SaltLost(#[from] SaltLost),
    #[error(transparent)]
    Lock(#[from] WriterLockError),
}

/// Checks a candidate directory before its writer lock is taken, creating and writing nothing,
/// so a directory that [`validate_data_dir`] refuses never receives lock files.
///
/// The exception is a directory whose writer lock another process holds, which passes: its writer
/// may not have created the database yet, and a refused acquisition writes nothing, so acquiring
/// is left to report the holder. The caller runs the full check again once it holds the lock.
///
/// Errors as [`validate_data_dir`] does, and with [`DataDirCheckError::Lock`] when the lock of a
/// directory it would refuse cannot be probed.
pub fn validate_before_lock(data_path: &Path, no_encrypt: bool) -> Result<(), DataDirCheckError> {
    let Err(refusal) = validate_data_dir(data_path, no_encrypt) else {
        return Ok(());
    };
    if writer_lock::is_held(data_path)? {
        tracing::debug!(
            phase = "pre_lock",
            result = "deferred_to_holder",
            path = %data_path.display(),
            "validation.data_dir"
        );
        Ok(())
    } else {
        Err(refusal)
    }
}

/// Whether the directory already contains Adamantine Chat data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataDirContents {
    /// The directory is missing or holds no data yet.
    Fresh,
    /// The directory already contains data.
    Existing,
}

/// Refuses a directory whose keys are asked for when nothing in it is encrypted, or its `.salt` is
/// lost. Errors with [`DataDirCheckError::DatabaseWithoutSalt`].
pub fn require_salt(data_path: &Path) -> Result<(), DataDirCheckError> {
    if has_database(data_path)? && !data_path.join(SALT_FILE).exists() {
        tracing::warn!(result = "error", reason = "db_without_salt", path = %data_path.display(), "validation.data_dir");
        return Err(DataDirCheckError::DatabaseWithoutSalt {
            path: data_path.to_path_buf(),
        });
    }
    Ok(())
}

/// Checks a `--data` directory by the marker rules of this module, creating and writing nothing. One
/// that is missing passes.
pub fn validate_data_dir(
    data_path: &Path,
    no_encrypt: bool,
) -> Result<DataDirContents, DataDirCheckError> {
    let path_str = data_path.display().to_string();
    adamantine_core::timed_result!(tracing::Level::INFO, "validation.data_dir", path = path_str.as_str(), no_encrypt = no_encrypt ; {
        if !data_path.exists() {
            tracing::info!(phase = "summary", result = "ok", existed = false, created = false, "validation.data_dir");
            return Ok(DataDirContents::Fresh);
        }
        if !data_path.is_dir() {
            tracing::warn!(phase = "summary", result = "error", reason = "not_a_dir", path = %data_path.display(), "validation.data_dir");
            return Err(DataDirCheckError::NotADirectory { path: data_path.to_path_buf() });
        }
        if let Some(lost) = SaltLost::find(data_path)? {
            tracing::warn!(phase = "summary", result = "error", reason = "salt_lost", path = %data_path.display(), "validation.data_dir");
            return Err(lost.into());
        }
        let contents = if has_database(data_path)? {
            if !no_encrypt {
                require_salt(data_path)?;
            }
            DataDirContents::Existing
        } else if DatabaseLost::find(data_path)?.is_some() {
            DataDirContents::Existing
        } else if data_path.join(SALT_FILE).exists() {
            tracing::warn!(phase = "summary", result = "error", reason = "salt_without_db", path = %data_path.display(), "validation.data_dir");
            return Err(SaltWithoutDatabase { path: data_path.to_path_buf() }.into());
        } else if data_path.join(DATABASE_FILE).exists() || holds_only_housekeeping(data_path)? {
            DataDirContents::Fresh
        } else {
            tracing::warn!(phase = "summary", result = "error", reason = "not_adamantine_dir", path = %data_path.display(), no_encrypt = no_encrypt, "validation.data_dir");
            return Err(DataDirCheckError::NotADataDirectory { path: data_path.to_path_buf() });
        };
        tracing::info!(phase = "summary", result = "ok", existed = true, contents = ?contents, created = false, "validation.data_dir");
        Ok(contents)
    })
}

/// Whether nothing is in `data_path` but the files that a running writer keeps there, or that a killed
/// one had staged. They hold nothing that the next writer needs.
fn holds_only_housekeeping(data_path: &Path) -> Result<bool, DataDirCheckError> {
    std::fs::read_dir(data_path)
        .and_then(|mut entries| {
            entries.try_fold(true, |only_housekeeping, entry| {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                Ok(only_housekeeping
                    && (name == GUI_SOCKET
                        || (matches!(&*name, LOCK_FILE | PID_FILE | REPLACEMENT_FILE)
                            || temp_file_target(&name) == Some(PID_FILE))
                            && entry.file_type()?.is_file()))
            })
        })
        .map_err(|source| DataDirCheckError::Read {
            path: data_path.to_path_buf(),
            source,
        })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{DataDirCheckError, DataDirContents, validate_before_lock, validate_data_dir};
    use crate::writer_lock::WriterLock;

    #[test]
    fn pre_lock_validation_does_not_create_a_missing_directory() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("data");
        validate_before_lock(&path, true).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn a_foreign_non_empty_directory_is_refused_in_both_modes() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("notes.txt"), "mine").unwrap();
        for no_encrypt in [false, true] {
            assert!(matches!(
                validate_data_dir(dir.path(), no_encrypt),
                Err(DataDirCheckError::NotADataDirectory { .. })
            ));
            assert!(matches!(
                validate_before_lock(dir.path(), no_encrypt),
                Err(DataDirCheckError::NotADataDirectory { .. })
            ));
        }
    }

    #[test]
    fn an_unheld_lock_file_does_not_excuse_a_foreign_directory_before_locking() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".lock"), "").unwrap();
        fs::write(dir.path().join("config.toml"), "").unwrap();

        for no_encrypt in [false, true] {
            assert!(matches!(
                validate_before_lock(dir.path(), no_encrypt),
                Err(DataDirCheckError::NotADataDirectory { .. })
            ));
        }
        assert!(!dir.path().join(".lock.pid").exists());
    }

    #[test]
    fn a_directory_still_being_initialised_by_its_lock_holder_passes_before_locking() {
        let dir = tempfile::tempdir().unwrap();
        let holder = WriterLock::acquire(dir.path()).unwrap();
        for name in [".salt", "config.toml", "any-staging-name"] {
            fs::write(dir.path().join(name), "").unwrap();
        }

        validate_before_lock(dir.path(), false).unwrap();
        validate_before_lock(dir.path(), true).unwrap();

        drop(holder);
        assert!(validate_before_lock(dir.path(), false).is_err());
        assert!(validate_before_lock(dir.path(), true).is_err());
    }

    #[test]
    fn housekeeping_files_alone_leave_a_directory_empty() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".lock"), "").unwrap();
        fs::write(dir.path().join(".lock.pid"), "1\n").unwrap();
        assert_eq!(
            validate_data_dir(dir.path(), true).unwrap(),
            DataDirContents::Fresh
        );
    }

    #[test]
    fn what_a_killed_first_command_staged_leaves_a_directory_empty() {
        for (name, is_leftover) in [
            ("data.db.import.tmp", true),
            ("..lock.pid.9f0c2c1e-6b1f-4a55-9d2c-0f5f0c1d2e3a.tmp", true),
            ("..lock.pid.tmp", false),
            ("..lock.pid.9f0c2c1e-6b1f-4a55-9d2c-0f5f0c1d2e3a", false),
            ("data.db.restore.tmp", false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join(".lock"), "").unwrap();
            fs::write(dir.path().join(name), "").unwrap();
            for no_encrypt in [false, true] {
                let contents = validate_data_dir(dir.path(), no_encrypt);

                if is_leftover {
                    assert_eq!(contents.unwrap(), DataDirContents::Fresh, "{name}");
                } else {
                    assert!(contents.is_err(), "{name}");
                }
            }

            fs::remove_file(dir.path().join(name)).unwrap();
            fs::create_dir(dir.path().join(name)).unwrap();
            assert!(
                validate_data_dir(dir.path(), true).is_err(),
                "folder {name}"
            );
        }
    }

    #[test]
    fn a_database_alone_is_plaintext_data_only_when_plaintext_is_allowed() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("data.db"), "a database").unwrap();
        assert_eq!(
            validate_data_dir(dir.path(), true).unwrap(),
            DataDirContents::Existing
        );
        assert!(matches!(
            validate_data_dir(dir.path(), false),
            Err(DataDirCheckError::DatabaseWithoutSalt { .. })
        ));
    }

    #[test]
    fn an_empty_database_file_counts_as_none() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("data.db"), "").unwrap();
        for no_encrypt in [false, true] {
            assert_eq!(
                validate_data_dir(dir.path(), no_encrypt).unwrap(),
                DataDirContents::Fresh
            );
        }

        fs::write(dir.path().join(".salt"), [0; 16]).unwrap();
        for no_encrypt in [false, true] {
            assert!(matches!(
                validate_data_dir(dir.path(), no_encrypt),
                Err(DataDirCheckError::SaltWithoutDatabase(_))
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_gui_socket_does_not_make_a_directory_non_empty() {
        let dir = tempfile::tempdir().unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(dir.path().join(".gui.sock")).unwrap();
        fs::write(dir.path().join(".lock"), "").unwrap();

        validate_before_lock(dir.path(), false).unwrap();
        assert_eq!(
            validate_data_dir(dir.path(), false).unwrap(),
            DataDirContents::Fresh
        );
    }
}
