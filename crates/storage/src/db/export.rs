//! Export database: a decrypted SQLite copy of the whole database, read in one transaction.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use rusqlite::{Connection, InterruptHandle};
use uuid::Uuid;
use zeroize::Zeroizing;

use adamantine_core::crypto::{DerivedKey, chmod_0600, create_file_restricted, sqlite_sidecars};
use adamantine_core::text::error_chain;

use super::migrations::schema_version_in;
use super::refusal::{name_failed_read, refuse_before_opening};
use super::{file_uri, require_current_schema};
use crate::error::{DbError, Result, query_error};

/// Where a cancellable run stands. A cancel before the run starts or between its statements is
/// seen at its next check, and one during a statement interrupts it.
#[derive(Default)]
enum CancelState {
    #[default]
    Idle,
    Running(InterruptHandle),
    Cancelled,
}

/// Cancels an [`export_database`] run from any thread. Clones share one run.
///
/// A handle serves one run: create it before the run and pass it in, and give the next run a
/// new one, since a handle once cancelled refuses every run it is passed to. A cancel at any moment before the copy is renamed
/// into place makes the run fail with [`DbError::ExportCancelled`] and leave no file behind; a
/// cancel after that has no effect.
#[derive(Clone, Default)]
pub struct ExportCancel(Arc<Mutex<CancelState>>);

impl ExportCancel {
    /// Cancels the run, interrupting its running statement.
    pub fn cancel(&self) {
        let mut state = self.lock();
        if let CancelState::Running(handle) = &*state {
            handle.interrupt();
        }
        *state = CancelState::Cancelled;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CancelState> {
        // The state is replaced whole under the lock, so a panic elsewhere cannot leave it torn.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hands the run's connection to later cancels, or refuses to start an already cancelled run.
    fn start(&self, handle: InterruptHandle) -> Result<()> {
        let mut state = self.lock();
        if matches!(*state, CancelState::Cancelled) {
            return Err(DbError::ExportCancelled);
        }
        *state = CancelState::Running(handle);
        Ok(())
    }

    fn is_cancelled(&self) -> bool {
        matches!(*self.lock(), CancelState::Cancelled)
    }
}

/// Writes a plaintext SQLite copy of the database at `source`, unlocked with `key` (none for a
/// plaintext database), to `destination`, replacing any file there.
///
/// The copy is written to a new file with a name of its own in the folder of `destination`, with
/// owner-only permissions, then renamed into place. The source is attached read-only and copied with
/// `sqlcipher_export` inside one read transaction, so a write another connection commits meanwhile
/// is copied wholly or not at all. It takes no writer lock.
///
/// The log files of an earlier copy at `destination` are removed just before the rename, because
/// SQLite would take them for those of the new one. On any error or cancel, the run leaves neither
/// its temporary file nor its copy, and a file already at `destination` is left as it was, except
/// that it may have lost its log files when one of them could not be removed or the rename failed.
/// Errors:
/// - [`DbError::ExportOntoSource`] when `destination` is `source` or one of its log files
///   ([`refuse_source_as_destination`]), before anything is written;
/// - [`DbError::ExportCancelled`] when `cancel` was cancelled;
/// - [`DbError::OlderDatabase`] or [`DbError::SchemaNewer`] when this build does not open the
///   source, [`DbError::SchemaOutdated`] when it has migrations to apply, and
///   [`DbError::InterruptedChange`] when only a writer can undo a transaction in it, and
///   [`DbError::FolderNotWritable`] when SQLite cannot create its files beside it, before anything is
///   copied;
/// - [`DbError::Query`] when the source cannot be attached (missing file, wrong key) or read, or
///   the copy cannot be written;
/// - [`DbError::Io`] when a file cannot be inspected, created, restricted, removed or renamed.
pub fn export_database(
    source: &Path,
    key: Option<&DerivedKey>,
    destination: &Path,
    cancel: &ExportCancel,
) -> Result<()> {
    super::suppress_sqlcipher_log();
    let source_str = source.display().to_string();
    let destination_str = destination.display().to_string();
    adamantine_core::timed_result!(
        tracing::Level::INFO,
        "db.export",
        source = source_str.as_str(),
        destination = destination_str.as_str(),
        encrypted = key.is_some()
        ; {
            refuse_source_as_destination(source, destination)?;
            refuse_before_opening(source, key)?;
            replace_with_copy(source, key, destination, cancel, chmod_0600)
        }
    )
}

/// Copies the source into a new file and renames it over `destination`. `restrict` makes the file
/// private to its owner before anything is in it: a file system without permissions ignores those
/// the file is created with, and may refuse to change them.
fn replace_with_copy(
    source: &Path,
    key: Option<&DerivedKey>,
    destination: &Path,
    cancel: &ExportCancel,
    restrict: fn(&Path) -> std::io::Result<()>,
) -> Result<()> {
    let temp = create_temporary(destination)?;
    let copied = restrict(&temp)
        .map_err(|source| DbError::Io {
            context: format!("failed to restrict permissions: {}", temp.display()),
            source,
        })
        .and_then(|()| copy_to(source, key, &temp, cancel))
        .and_then(|()| {
            if cancel.is_cancelled() {
                return Err(DbError::ExportCancelled);
            }
            remove_logs(destination)?;
            rename_into_place(&temp, destination)
        });
    if copied.is_err() {
        discard(&temp);
    }
    copied
}

/// Refuses a `destination` that is the database at `source` or one of its log files, before
/// anything asks to overwrite it or anything is written.
///
/// Files are compared by identity (device and inode, or the platform's file index), never by
/// name: a hard link, a symlink or a differently cased name of the database on a file system
/// that ignores case is refused, and a distinct file whose name differs only in case is not. A
/// `destination` that is not a regular file cannot be the database, and one that does not exist
/// is refused only at the exact path of a log file SQLite would create beside it. When
/// `source` is a symlink, the log files beside the file it points to, where SQLite keeps them,
/// are checked too. Errors:
/// - [`DbError::ExportOntoSource`] when `destination` is the database or one of its log files;
/// - [`DbError::Io`] when `destination` or one of the database's files exists but cannot be
///   inspected.
pub fn refuse_source_as_destination(source: &Path, destination: &Path) -> Result<()> {
    let inspect_error = |path: &Path, error: std::io::Error| DbError::Io {
        context: format!("failed to inspect {}", path.display()),
        source: error,
    };
    let refusal = || DbError::ExportOntoSource {
        destination: destination.to_path_buf(),
    };
    let target = source.canonicalize().ok();
    let bases = || std::iter::once(source).chain(target.as_deref());
    match std::fs::metadata(destination) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            for base in bases() {
                if is_absent_sidecar(base, destination) {
                    return Err(refusal());
                }
            }
            return Ok(());
        }
        Err(error) => return Err(inspect_error(destination, error)),
    }
    for base in bases() {
        for file in std::iter::once(base.to_path_buf()).chain(sqlite_sidecars(base)) {
            match same_file::is_same_file(&file, destination) {
                Ok(true) => return Err(refusal()),
                Ok(false) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(inspect_error(&file, error)),
            }
        }
    }
    Ok(())
}

/// Whether a `destination` that does not exist is where SQLite would create a log file of the
/// database at `base`: the same directory, by identity, and exactly that file name. SQLite
/// discards a file there whose header it does not recognise, so a copy renamed there would be lost.
fn is_absent_sidecar(base: &Path, destination: &Path) -> bool {
    let directory = |path: &Path| match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let same_directory =
        same_file::is_same_file(directory(base), directory(destination)).unwrap_or(false);
    same_directory
        && base
            .file_name()
            .zip(destination.file_name())
            .is_some_and(|(base, name)| {
                sqlite_sidecars(Path::new(base)).contains(&PathBuf::from(name))
            })
}

/// Creates the empty file the copy is written to, in the folder of `destination`. It never takes the
/// place of a file that is there, and its name says what it is when a killed run leaves it.
fn create_temporary(destination: &Path) -> Result<PathBuf> {
    let temp = destination.with_file_name(format!("adamantine-export-{}.tmp", Uuid::new_v4()));
    create_file_restricted(&temp).map_err(|source| DbError::Io {
        context: format!("failed to create the copy: {}", temp.display()),
        source,
    })?;
    Ok(temp)
}

/// Removes the file a failed run wrote. The run's own error is the one returned, so a failed
/// removal is logged.
fn discard(path: &Path) {
    if let Err(error) = std::fs::remove_file(path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(
            phase = "cleanup",
            path = %path.display(),
            error = %error_chain(&error),
            "db.export",
        );
    }
}

/// Copies the source into a new plaintext database at `temp`. The connection is closed on
/// return, so the file can then be renamed or removed on every platform.
fn copy_to(
    source: &Path,
    key: Option<&DerivedKey>,
    temp: &Path,
    cancel: &ExportCancel,
) -> Result<()> {
    // SQLCipher gives an attached database the main connection's open flags, so the copy is the
    // main database and the source the attached one, which can then be opened read-only.
    let mut conn = Connection::open(temp).map_err(query_error(format_args!(
        "failed to create the copy: {}",
        temp.display()
    )))?;
    cancel.start(conn.get_interrupt_handle())?;
    #[cfg(feature = "test-support")]
    hold::pause_if_held(temp);
    let copied = attach_source(&conn, source, key)
        .and_then(|()| export_in_one_read(&mut conn, source))
        .map_err(|error| name_failed_read(error, source));
    match copied {
        Err(error) if cancel.is_cancelled() => {
            tracing::debug!(
                phase = "copy",
                result = "cancelled",
                error = %error_chain(&error),
                "db.export",
            );
            Err(DbError::ExportCancelled)
        }
        other => other,
    }
}

fn attach_source(conn: &Connection, source: &Path, key: Option<&DerivedKey>) -> Result<()> {
    let uri = file_uri(source, "mode=ro")?;
    let key = key.map_or_else(
        || Zeroizing::new(String::new()),
        |key| Zeroizing::new(format!("x'{}'", *key.hex())),
    );
    conn.execute(
        "ATTACH DATABASE ?1 AS source KEY ?2",
        (uri.as_str(), key.as_str()),
    )
    .map_err(query_error(format_args!(
        "failed to attach the database to export: {}",
        source.display()
    )))?;
    Ok(())
}

/// Checks the source's schema and copies it, both in one read transaction.
fn export_in_one_read(conn: &mut Connection, source: &Path) -> Result<()> {
    let transaction = conn
        .transaction()
        .map_err(query_error("failed to begin the export's read transaction"))?;
    require_current_schema(schema_version_in(&transaction, "source")?, source)?;
    transaction
        .execute_batch("SELECT sqlcipher_export('main', 'source');")
        .map_err(query_error(format_args!(
            "failed to export the database: {}",
            source.display()
        )))?;
    transaction
        .commit()
        .map_err(query_error("failed to commit the exported copy"))
}

/// Removes the log files beside the name `destination`, also when that is a symlink: the rename
/// replaces the link itself.
fn remove_logs(destination: &Path) -> Result<()> {
    for log in sqlite_sidecars(destination) {
        match std::fs::remove_file(&log) {
            Err(source) if source.kind() != std::io::ErrorKind::NotFound => {
                return Err(DbError::Io {
                    context: format!(
                        "failed to remove {}, which belongs to an earlier copy",
                        log.display()
                    ),
                    source,
                });
            }
            _ => {}
        }
    }
    Ok(())
}

fn rename_into_place(temp: &Path, destination: &Path) -> Result<()> {
    std::fs::rename(temp, destination).map_err(|source| DbError::Io {
        context: format!(
            "failed to rename {} to {}",
            temp.display(),
            destination.display()
        ),
        source,
    })
}

/// Test support: holding a run once it is under way, so a test acting on it (Cancel, closing a
/// view) does not race the copy.
#[cfg(feature = "test-support")]
pub mod hold {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
    use std::time::Duration;

    /// How long a held run waits for its release before it goes on regardless, long enough for
    /// a loaded machine to reach the release.
    const HOLD_LIMIT: Duration = Duration::from_secs(60);

    #[derive(Default)]
    struct HoldState {
        reached: AtomicBool,
        released: Mutex<bool>,
        wake: Condvar,
    }

    /// The holds in place, by the folder of the copy they hold. The run happens on a worker
    /// thread the test cannot hand anything to, so the holds are process-wide; keying them by
    /// folder keeps tests that run as threads of one process apart.
    static HOLDS: Mutex<Vec<(PathBuf, Arc<HoldState>)>> = Mutex::new(Vec::new());

    fn holds() -> MutexGuard<'static, Vec<(PathBuf, Arc<HoldState>)>> {
        HOLDS.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Holds every [`super::export_database`] run into the folder of a destination once it has
    /// created its temporary file and started its connection, before it reads the database, until
    /// [`ExportHold::release`] or the drop. A run held past [`HOLD_LIMIT`] goes on, so a test
    /// that never releases it fails on its own assertions instead of hanging.
    pub struct ExportHold {
        folder: PathBuf,
        state: Arc<HoldState>,
    }

    impl ExportHold {
        pub fn new(destination: &Path) -> Self {
            let folder = destination.with_file_name("");
            let state = Arc::new(HoldState::default());
            holds().push((folder.clone(), state.clone()));
            Self { folder, state }
        }

        /// Whether a run has reached the hold.
        pub fn reached(&self) -> bool {
            self.state.reached.load(Ordering::SeqCst)
        }

        /// Lets a held run, and every later one, go on.
        pub fn release(&self) {
            *self
                .state
                .released
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = true;
            self.state.wake.notify_all();
        }
    }

    impl Drop for ExportHold {
        fn drop(&mut self) {
            self.release();
            holds().retain(|(folder, _)| *folder != self.folder);
        }
    }

    /// Waits at the hold on the folder of `temp`, if there is one.
    pub(super) fn pause_if_held(temp: &Path) {
        let folder = temp.with_file_name("");
        let Some(state) = holds()
            .iter()
            .find(|(held, _)| *held == folder)
            .map(|(_, state)| state.clone())
        else {
            return;
        };
        state.reached.store(true, Ordering::SeqCst);
        let released = state
            .released
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (_released, _timeout) = state
            .wake
            .wait_timeout_while(released, HOLD_LIMIT, |released| !*released)
            .unwrap_or_else(PoisonError::into_inner);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;

    #[test]
    fn a_file_system_that_refuses_permissions_leaves_the_file_at_the_destination() {
        let source_dir = tempfile::tempdir().unwrap();
        let source = source_dir.path().join("data.db");
        drop(Database::open(&source, None).unwrap());
        let folder = tempfile::tempdir().unwrap();
        let destination = folder.path().join("notes");
        std::fs::write(&destination, b"mine").unwrap();

        let copied = replace_with_copy(
            &source,
            None,
            &destination,
            &ExportCancel::default(),
            |_| Err(std::io::ErrorKind::PermissionDenied.into()),
        );

        assert!(matches!(copied, Err(DbError::Io { .. })), "{copied:?}");
        assert_eq!(
            std::fs::read(&destination).ok().as_deref(),
            Some(&b"mine"[..])
        );
        assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 1);
    }
}
