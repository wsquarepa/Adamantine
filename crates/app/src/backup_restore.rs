//! Restoring a backup over the live database.

use std::path::Path;

use adamantine_backup::BackupError;
use adamantine_backup::restore::{ReplayedPoint, replay_point};
use adamantine_core::crypto::KeySet;
use adamantine_core::text::MADE_BEFORE_4_0_0;
use adamantine_storage::DbError;
use adamantine_storage::db::{BASE_VERSION, CURRENT_VERSION, migrations};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RestoreError {
    /// The database the restore would put in place is one this build cannot open.
    #[error(
        "this backup has schema version {found}, newer than the {CURRENT_VERSION} this version \
         of the app knows; update the app to restore it"
    )]
    NewerBackup { found: i64 },
    #[error("this backup {MADE_BEFORE_4_0_0}")]
    OlderBackup,
    #[error("failed to read the schema version of the backup")]
    BackupVersion(#[source] DbError),
    #[error(transparent)]
    Backup(#[from] BackupError),
}

impl RestoreError {
    /// Whether the backup is the live database all the same, and only flushing it to disk failed.
    pub fn is_restored(&self) -> bool {
        matches!(self, Self::Backup(BackupError::FlushReplacedDatabase(_)))
    }
}

/// Restores the database of `data_dir` to the backup point `target_id`, as
/// [`adamantine_backup::restore::ReplayedPoint::restore`] writes it, keeping one safety copy of
/// the replaced database. The caller must hold the writer lock. `keys` and `archived_keys` are
/// those of [`adamantine_backup::restore::replay_point`].
///
/// Errors with [`RestoreError::NewerBackup`] or [`RestoreError::OlderBackup`], before anything on
/// disk is replaced, when a newer build or a version before 4.0.0 made the backup.
pub fn restore_backup(
    data_dir: &Path,
    target_id: &str,
    keys: Option<&KeySet>,
    archived_keys: Option<&KeySet>,
) -> Result<(), RestoreError> {
    let point = replay_point(data_dir, target_id, keys, archived_keys)?;
    let backup_version = backup_schema_version(&point)?.unwrap_or(0);
    if backup_version > CURRENT_VERSION {
        return Err(RestoreError::NewerBackup {
            found: backup_version,
        });
    }
    if backup_version < BASE_VERSION {
        return Err(RestoreError::OlderBackup);
    }
    Ok(point.restore(keys)?)
}

fn backup_schema_version(point: &ReplayedPoint) -> Result<Option<i64>, RestoreError> {
    let backup = point
        .open()
        .map_err(|source| RestoreError::BackupVersion(source.into()))?;
    migrations::schema_version(&backup).map_err(RestoreError::BackupVersion)
}

#[cfg(test)]
mod tests {
    use adamantine_backup::index::load_index;
    use adamantine_backup::snapshot::create_snapshot;
    use adamantine_core::config::BackupConfig;
    use adamantine_core::sampling::SamplingParams;
    use adamantine_storage::db::Database;
    use adamantine_storage::db::migrations::rewind::{stamp_newer_schema, stamp_older_schema};
    use rusqlite::Connection;
    use tempfile::TempDir;
    use uuid::Uuid;

    use super::*;

    /// The id of the backup it makes, the only one of the plaintext directory `data_dir`.
    fn only_backup(data_dir: &Path) -> String {
        create_snapshot(data_dir, None, &BackupConfig::default()).unwrap();
        load_index(&data_dir.join("backups").join("index.json"))
            .unwrap()
            .entries[0]
            .id
            .clone()
    }

    #[test]
    fn a_backup_this_build_does_not_open_is_refused_before_anything_is_replaced() {
        let newer = format!(
            "this backup has schema version {}, newer than the {CURRENT_VERSION} this version of \
             the app knows; update the app to restore it",
            CURRENT_VERSION + 1
        );
        let older = "this backup was made by a version before 4.0.0 and cannot be opened";
        for (stamp, refusal) in [
            (
                stamp_newer_schema as fn(&Connection) -> rusqlite::Result<()>,
                newer.as_str(),
            ),
            (stamp_older_schema, older),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("data.db");
            drop(Database::open(&path, None).unwrap());
            stamp(&Connection::open(&path).unwrap()).unwrap();
            let id = only_backup(dir.path());
            std::fs::remove_file(&path).unwrap();
            drop(Database::open(&path, None).unwrap());
            let live = std::fs::read(&path).unwrap();

            let error =
                restore_backup(dir.path(), &id, None, None).expect_err("the backup is refused");

            assert_eq!(error.to_string(), refusal);
            assert!(std::fs::read(&path).unwrap() == live, "{refusal}");
            assert!(!dir.path().join("pre_restore").exists());
        }
    }

    /// The name and bytes of every file in the safety copy directory, by name.
    fn safety_copy_files(data_dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(data_dir.join("pre_restore"))
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (name, std::fs::read(&path).unwrap())
            })
            .collect();
        files.sort();
        files
    }

    /// The sampling preset names in the one safety copy, after asserting there is exactly one.
    fn sampling_presets_in_the_safety_copy(data_dir: &Path) -> Vec<String> {
        let files = safety_copy_files(data_dir);
        let names: Vec<&String> = files.iter().map(|(name, _)| name).collect();
        assert_eq!(names.len(), 1, "{names:?}");
        Database::open(&data_dir.join("pre_restore").join(names[0]), None)
            .unwrap()
            .list_sampling_presets()
            .unwrap()
            .into_iter()
            .map(|preset| preset.name)
            .collect()
    }

    /// A plaintext directory with a current database and one backup of it.
    fn current_directory_with_a_backup() -> (TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        drop(Database::open(&dir.path().join("data.db"), None).unwrap());
        let id = only_backup(dir.path());
        (dir, id)
    }

    #[test]
    fn a_restore_keeps_one_safety_copy_of_the_database_it_replaced() {
        let (dir, id) = current_directory_with_a_backup();
        restore_backup(dir.path(), &id, None, None).unwrap();
        let pre_restore = dir.path().join("pre_restore");
        let (first, bytes) = safety_copy_files(dir.path()).remove(0);
        std::fs::rename(
            pre_restore.join(&first),
            pre_restore.join("pre-restore-20250101T000000Z.db"),
        )
        .unwrap();
        std::fs::write(pre_restore.join("pre-restore-20250102T000000Z.db"), &bytes).unwrap();
        std::fs::write(
            pre_restore.join("pre-restore-20250102T000000Z.db-wal"),
            b"wal",
        )
        .unwrap();
        let live = Database::open(&dir.path().join("data.db"), None).unwrap();
        live.insert_sampling_preset(Uuid::new_v4(), "Replaced", &SamplingParams::default())
            .unwrap();
        drop(live);

        restore_backup(dir.path(), &id, None, None).unwrap();

        let presets = sampling_presets_in_the_safety_copy(dir.path());
        assert!(presets.contains(&"Replaced".to_owned()), "{presets:?}");
    }

    #[test]
    fn back_to_back_restores_keep_one_safety_copy_of_the_database_replaced_last() {
        let (dir, id) = current_directory_with_a_backup();
        restore_backup(dir.path(), &id, None, None).unwrap();
        let live = Database::open(&dir.path().join("data.db"), None).unwrap();
        live.insert_sampling_preset(Uuid::new_v4(), "Second", &SamplingParams::default())
            .unwrap();
        drop(live);

        restore_backup(dir.path(), &id, None, None).unwrap();

        let presets = sampling_presets_in_the_safety_copy(dir.path());
        assert!(presets.contains(&"Second".to_owned()), "{presets:?}");
    }

    #[test]
    fn a_failure_while_writing_the_safety_copy_leaves_the_previous_one() {
        let (dir, id) = current_directory_with_a_backup();
        restore_backup(dir.path(), &id, None, None).unwrap();
        let previous = safety_copy_files(dir.path());
        let database = dir.path().join("data.db");
        std::fs::remove_file(&database).unwrap();
        std::fs::create_dir(&database).unwrap();

        let error = restore_backup(dir.path(), &id, None, None).unwrap_err();

        assert!(
            error
                .to_string()
                .starts_with("the safety copy of your data could not be made: "),
            "{error:?}"
        );
        assert_eq!(safety_copy_files(dir.path()), previous);
    }
}
