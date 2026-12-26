use crate::common::{self, assert_success, client_bin, plaintext_output};

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Output};

use adamantine_app::backup_rebuild::{Rebuild, rebuild_backup_index};
use adamantine_app::data_dir::cli_command;
use adamantine_app::database_replace::replace_database;
use adamantine_app::operation_progress::OperationProgress;
use adamantine_app::writer_lock::WriterLock;
use adamantine_backup::index::{BackupEntry, SCHEMA_VERSION, load_index};
use adamantine_backup::rekey::{journal_path, prepare_rekey};
use adamantine_backup::snapshot::create_snapshot;
use adamantine_core::config::BackupConfig;
use adamantine_core::crypto::KeySet;
use adamantine_core::persona::PersonaFile;
use adamantine_core::text::format_size;
use adamantine_storage::db::migrations::stamp::{stamp_newer_schema, stamp_older_schema};
use adamantine_storage::db::{CURRENT_VERSION, Database};

#[test]
fn recover_list_after_backup() {
    let dir = common::temp_dir();
    let data_dir = dir.path();
    let db_path = data_dir.join("data.db");
    common::seed_persona_db(&db_path);
    for _ in 0..2 {
        create_snapshot(data_dir, None, &BackupConfig::default()).expect("create snapshot");
    }
    let backups_dir = data_dir.join("backups");
    let index = load_index(&backups_dir.join("index.json")).expect("load backup index");
    let before = backup_files(&backups_dir);
    let _writer_lock = WriterLock::acquire(data_dir).expect("hold app writer lock");

    let output = recover(data_dir, &["--no-encrypt"], &["list"]);
    assert_success(&output);
    let row = |point: &BackupEntry, kind: &str| {
        format!(
            "{} {kind}   {:<12} {:<12} no         {}    n/a\n",
            point.id,
            format_size(point.plaintext_size),
            format_size(point.stored_size),
            point.created_at.format("%Y-%m-%d %H:%M:%S UTC"),
        )
    };
    let [older, newer] = index.entries.as_slice() else {
        panic!("two points were taken: {index:?}");
    };
    let expected = format!(
        "ID                   Type   Plain Size   Stored Size  Encrypted  Created                    Status\n\
         {}\n{}{}",
        "-".repeat(100),
        row(newer, "diff"),
        row(older, "base"),
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
    assert!(
        backup_files(&backups_dir) == before,
        "listing a clean index changed the backups directory"
    );
}

#[test]
fn recover_verify_passes_clean_chain() {
    let dir = common::temp_dir();
    let data_dir = dir.path();
    let db_path = data_dir.join("data.db");
    common::seed_persona_db(&db_path);

    let config = BackupConfig::default();
    create_snapshot(data_dir, None, &config).expect("first snapshot");
    create_snapshot(data_dir, None, &config).expect("second snapshot");
    let backups_dir = data_dir.join("backups");
    let before = backup_files(&backups_dir);
    let _writer_lock = WriterLock::acquire(data_dir).expect("hold app writer lock");

    assert_success(&recover(data_dir, &["--no-encrypt"], &["verify"]));
    assert!(
        backup_files(&backups_dir) == before,
        "verifying a clean index changed the backups directory"
    );
}

/// An encrypted directory with one chat and one backup point, whose passkey change from "old" to
/// "new" was killed before the database changed, or right after it when `rekeyed`.
pub(crate) fn directory_with_a_pending_passkey_change(rekeyed: bool) -> tempfile::TempDir {
    let dir = common::temp_dir();
    set_up_interrupted_passkey_change(dir.path(), rekeyed);
    dir
}

#[expect(
    clippy::expect_used,
    reason = "a test fixture that cannot be built fails the test"
)]
pub(crate) fn set_up_interrupted_passkey_change(data_dir: &Path, rekeyed: bool) {
    let old_keys = common::key_set(data_dir, "old");
    let new_keys = common::key_set(data_dir, "new");
    let db_path = data_dir.join("data.db");
    Database::open(&db_path, Some(old_keys.db_key()))
        .expect("create encrypted database")
        .insert_session(
            "chat",
            &common::linear_session(vec![common::user_msg(CHAT)]),
            None,
        )
        .expect("store the chat");
    create_snapshot(data_dir, Some(&old_keys), &BackupConfig::default())
        .expect("create encrypted snapshot");
    prepare_rekey(data_dir, &old_keys, &new_keys).expect("stage backup re-key");
    if rekeyed {
        Database::open(&db_path, Some(old_keys.db_key()))
            .expect("open database for re-key")
            .rekey(old_keys.db_key(), new_keys.db_key())
            .expect("re-key the database and leave backup journal pending");
    }
}

pub(crate) const PAGE: usize = 4096;
pub(crate) const CHAT: &str = "The lighthouse keeper waits for the boat.";

/// Cuts the database short after its second page, so that its first page still shows its passkey.
#[expect(
    clippy::unwrap_used,
    reason = "the fixture's database must be writable"
)]
pub(crate) fn cut_database_short(data_dir: &Path) {
    std::fs::File::options()
        .write(true)
        .open(data_dir.join("data.db"))
        .unwrap()
        .set_len(2 * PAGE as u64)
        .unwrap();
}

#[test]
fn verify_refuses_a_pending_passkey_change_without_writing() {
    let dir = directory_with_a_pending_passkey_change(true);
    let data_dir = dir.path();
    let message = format!(
        "The backup index needs maintenance; unlock this data directory in Adamantine Chat or, if \
         it does not open, run `{} recover rebuild-index`, then run this again",
        cli_command(data_dir)
    );
    let _writer_lock = WriterLock::acquire(data_dir).expect("hold app writer lock");
    let backups_dir = data_dir.join("backups");
    let before = backup_files(&backups_dir);
    let logs = common::temp_dir();
    for (number, args) in [&["verify"][..], &["verify", "--full"]]
        .into_iter()
        .enumerate()
    {
        let log = logs.path().join(number.to_string());
        let output = Command::new(client_bin())
            .arg("-d")
            .arg(data_dir)
            .arg("--debug")
            .arg(&log)
            .args(["--passkey", "new"])
            .arg("recover")
            .args(args)
            .output()
            .expect("spawn recovery command");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let unchanged = backup_files(&backups_dir) == before;
        let maintenance_message = stderr.trim_end().strip_prefix("Error: ") == Some(&message);
        assert!(
            !output.status.success() && unchanged && stdout.is_empty() && maintenance_message,
            "{args:?}: status={}, backups unchanged={unchanged}, stdout={stdout:?}, stderr={stderr:?}",
            output.status
        );
        let log = std::fs::read_to_string(log).expect("read debug log");
        assert!(
            log.contains("recover.maintenance_refused"),
            "{args:?}: {log}"
        );
    }
}

#[test]
fn list_shows_the_points_of_a_pending_passkey_change_without_settling_it() {
    for (rekeyed, passkey) in [(false, "old"), (true, "new"), (true, "old")] {
        let dir = directory_with_a_pending_passkey_change(rekeyed);
        let backups_dir = dir.path().join("backups");
        let point = first_point(dir.path());
        let before = backup_files(&backups_dir);
        let _writer_lock = WriterLock::acquire(dir.path()).unwrap();

        let output = recover(dir.path(), &["--passkey", passkey], &["list"]);

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{passkey}: {stderr}");
        assert!(stdout.contains(&point), "{passkey}: {stdout}");
        assert!(
            stderr.starts_with("Warning: a passkey change has not finished"),
            "{passkey}: {stderr}"
        );
        assert!(backup_files(&backups_dir) == before, "{passkey}");
    }
}

#[test]
fn a_plaintext_directory_that_lost_its_database_lists_and_restores_its_backups() {
    let dir = common::temp_dir();
    let db_path = dir.path().join("data.db");
    let alice = common::seed_persona_db(&db_path);
    create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
    let point = first_point(dir.path());
    std::fs::remove_file(&db_path).unwrap();

    for arguments in [&["list"][..], &["restore", &point, "--yes"]] {
        let output = recover(dir.path(), &["--no-encrypt"], arguments);

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains(&point),
            "{output:?}"
        );
    }
    assert_eq!(
        Database::open(&db_path, None)
            .unwrap()
            .list_personas()
            .unwrap(),
        [(alice, "alice".to_owned())]
    );
}

#[test]
fn a_rebuild_replaces_an_index_that_does_not_parse_after_copying_it_aside() {
    let dir = common::temp_dir();
    common::seed_persona_db(&dir.path().join("data.db"));
    create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
    let backups_dir = dir.path().join("backups");
    let index = backups_dir.join("index.json");
    std::fs::write(&index, "{").unwrap();

    let output = recover(dir.path(), &["--no-encrypt"], &["rebuild-index"]);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.starts_with("Warning: failed to parse index file"),
        "{stderr}"
    );
    assert_eq!(output.stdout, b"Rebuilt the index with 1 backup point.\n");
    assert_eq!(load_index(&index).unwrap().entries.len(), 1);
    let copies: Vec<_> = backup_files(&backups_dir)
        .into_iter()
        .filter(|(name, _)| name.to_string_lossy().starts_with("index.json."))
        .map(|(_, bytes)| bytes)
        .collect();
    assert_eq!(copies, [b"{"]);
}

#[test]
fn a_wrong_archived_passkey_is_named_and_the_one_it_names_restores() {
    let dir = directory_with_a_pending_passkey_change(false);
    let index = dir.path().join("backups/index.json");
    std::fs::remove_file(&index).unwrap();
    let recover = |arguments: &[&str]| recover(dir.path(), &["--passkey", "old"], arguments);
    assert_success(&recover(&["rebuild-index"]));
    let point = first_point(dir.path());
    let restore =
        |archived: &str| recover(&["restore", &point, "--yes", "--archived-passkey", archived]);

    let wrong = restore("old");

    let stderr = String::from_utf8_lossy(&wrong.stderr);
    assert_eq!(wrong.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!("the passkey given does not open backup {point}"))
            && stderr.contains("the new passkey of a change that was interrupted")
            && !stderr.contains("aead"),
        "{stderr}"
    );
    let checked = recover(&["verify", "--full", "--archived-passkey", "old"]);
    let stderr = String::from_utf8_lossy(&checked.stderr);
    assert_eq!(checked.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.starts_with(&format!(
            "error: the passkey given does not open backup {point}"
        )) && !stderr.contains("aead"),
        "{stderr}"
    );
    let right = restore("new");
    assert!(right.status.success(), "{right:?}");
}

#[expect(clippy::unwrap_used, reason = "the test binary's own program runs")]
fn recover(data_dir: &Path, options: &[&str], arguments: &[&str]) -> Output {
    Command::new(client_bin())
        .arg("-d")
        .arg(data_dir)
        .args(options)
        .arg("recover")
        .args(arguments)
        .env_remove("ADAMANTINE_ASKPASS")
        .env_remove("ADAMANTINE_PASSKEY")
        .env_remove("ADAMANTINE_ARCHIVED_PASSKEY")
        .output()
        .unwrap()
}

#[test]
fn recover_rejects_a_foreign_directory_without_changing_it() {
    let dir = common::temp_dir();
    let backups_dir = dir.path().join("backups");
    std::fs::create_dir(&backups_dir).unwrap();
    std::fs::write(dir.path().join("notes.txt"), "keep this content").unwrap();
    std::fs::write(backups_dir.join("mysql-base.bak"), "a dump").unwrap();
    std::fs::write(backups_dir.join("index.json"), "another program's").unwrap();
    let before = backup_files(&backups_dir);

    for arguments in [&["rebuild-index"][..], &["restore", "mysql", "--yes"]] {
        let output = recover(dir.path(), &["--no-encrypt"], arguments);

        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("does not appear to be an Adamantine Chat data directory"),
            "{output:?}"
        );
        assert!(backup_files(&backups_dir) == before, "{arguments:?}");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}

#[test]
fn a_rebuild_that_can_use_no_file_names_the_way_on_when_nobody_can_be_asked() {
    for old_index in [None, Some("{")] {
        let dir = common::temp_dir();
        common::seed_persona_db(&dir.path().join("data.db"));
        create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
        let backups_dir = dir.path().join("backups");
        let index = backups_dir.join("index.json");
        let name = load_index(&index).unwrap().entries[0].filename.clone();
        std::fs::write(backups_dir.join(&name), "damaged").unwrap();
        if let Some(old_index) = old_index {
            std::fs::write(&index, old_index).unwrap();
        }
        let before = backup_files(&backups_dir);

        let output = recover(dir.path(), &["--no-encrypt"], &["rebuild-index"]);

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        let way_on = format!(
            "to replace it anyway, run `{} recover rebuild-index` in a terminal",
            cli_command(dir.path())
        );
        assert!(way_on.contains(" --no-encrypt recover"), "{way_on}");
        assert!(
            stderr.contains(&format!("skipping {name}: ")) && stderr.contains(&way_on),
            "{stderr}"
        );
        let mut after = backup_files(&backups_dir);
        let copies: Vec<_> = after
            .extract_if(.., |name, _| !before.contains_key(name))
            .map(|(_, bytes)| bytes)
            .collect();
        assert_eq!(copies, [before[index.file_name().unwrap()].clone()]);
        assert!(after == before, "{old_index:?}");
    }
}

/// Saving the rebuilt index is what confirming it in a terminal does. A file that comes later can
/// still be one the index should list.
#[test]
fn an_empty_index_that_was_confirmed_is_a_warning_until_another_file_comes() {
    let dir = common::temp_dir();
    common::seed_persona_db(&dir.path().join("data.db"));
    create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
    let backups_dir = dir.path().join("backups");
    let index = load_index(&backups_dir.join("index.json")).unwrap();
    let file = backups_dir.join(&index.entries[0].filename);
    let usable = std::fs::read(&file).unwrap();
    std::fs::write(&file, "damaged").unwrap();
    let Rebuild::Ready(rebuilt) =
        rebuild_backup_index(dir.path(), None, &OperationProgress::default()).unwrap()
    else {
        panic!("the rebuild was cancelled");
    };
    assert!(rebuilt.needs_confirming());
    rebuilt.save().unwrap();

    let listed = recover(dir.path(), &["--no-encrypt"], &["list"]);

    let stderr = String::from_utf8_lossy(&listed.stderr);
    assert!(listed.status.success(), "{stderr}");
    assert_eq!(
        String::from_utf8_lossy(&listed.stdout),
        "No backup points found.\n"
    );
    assert!(
        stderr.contains("1 backup file") && stderr.contains("another passkey"),
        "{stderr}"
    );

    std::fs::write(backups_dir.join("20260414T153000.123Z-base.bak"), usable).unwrap();
    let listed = recover(dir.path(), &["--no-encrypt"], &["list"]);
    let stderr = String::from_utf8_lossy(&listed.stderr);
    assert!(
        !listed.status.success() && stderr.contains("rebuild-index"),
        "{stderr}"
    );
}

#[test]
fn a_lost_salt_is_named_by_every_command_that_needs_a_key() {
    let dir = directory_with_a_pending_passkey_change(false);
    let rebuilt = recover(dir.path(), &["--passkey", "old"], &["rebuild-index"]);
    assert!(rebuilt.status.success(), "{rebuilt:?}");
    let point = first_point(dir.path());
    for lost in [".salt", "data.db"] {
        std::fs::remove_file(dir.path().join(lost)).unwrap();
    }
    let before = backup_files(&dir.path().join("backups"));
    let restore = ["restore", point.as_str(), "--yes"];
    let archived = ["--archived-passkey", "old"];
    let passkey = ["--passkey", "old"];
    for (options, arguments) in [
        (&[][..], &["verify", "--full"][..]),
        (&[], &[&["verify", "--full"], &archived[..]].concat()),
        (&[], &restore),
        (&[], &[&restore[..], &archived].concat()),
        (&passkey, &["verify", "--full"]),
        (&passkey, &restore),
        (&passkey, &["rebuild-index"]),
        (&[], &["rebuild-index"]),
    ] {
        let output = recover(dir.path(), options, arguments);

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{options:?} {arguments:?}");
        let named = if options.is_empty() {
            ".salt is missing, and no encrypted backup opens without it"
        } else {
            "--passkey cannot be used: the data directory has no .salt file, so it is either not \
             encrypted or has lost that file, without which no encrypted backup opens"
        };
        assert!(
            stderr.contains(named),
            "{options:?} {arguments:?}: {stderr}"
        );
        assert!(!dir.path().join(".salt").exists(), "{arguments:?}");
        assert!(
            backup_files(&dir.path().join("backups")) == before,
            "{options:?} {arguments:?}"
        );
        assert!(!stderr.contains("to replace it anyway"), "{stderr}");
    }
}

#[test]
fn a_damaged_passkey_change_journal_is_reported_with_steps_that_bring_the_backups_back() {
    for (rekeyed, passkey, database_lost) in [
        (false, "old", false),
        (true, "new", false),
        (true, "old", true),
        (true, "new", true),
    ] {
        let dir = directory_with_a_pending_passkey_change(rekeyed);
        if database_lost {
            std::fs::remove_file(dir.path().join("data.db")).unwrap();
        }
        let backups_dir = dir.path().join("backups");
        let journal = journal_path(&backups_dir);
        std::fs::write(&journal, "{").unwrap();
        let point = first_point(dir.path());
        let before = backup_files(&backups_dir);
        let options = ["--passkey", passkey];
        let restore = ["restore", point.as_str(), "--yes"];
        let steps = format!(
            "(2) move {} out of it, (3) rebuild the backup index",
            journal.display()
        );

        let listed = recover(dir.path(), &options, &["list"]);
        let stderr = String::from_utf8_lossy(&listed.stderr);
        assert!(listed.status.success(), "{stderr}");
        assert!(String::from_utf8_lossy(&listed.stdout).contains(&point));
        assert!(
            stderr.starts_with("Warning: ") && stderr.contains(&steps),
            "{stderr}"
        );
        for arguments in [&restore[..], &["verify"], &["rebuild-index"]] {
            let output = recover(dir.path(), &options, arguments);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success() && stderr.contains(&steps),
                "{arguments:?}: {stderr}"
            );
        }
        assert!(backup_files(&backups_dir) == before);

        std::fs::rename(&journal, dir.path().join("journal")).unwrap();
        for arguments in [&["rebuild-index"][..], &restore] {
            let output = recover(dir.path(), &options, arguments);
            assert!(output.status.success(), "{passkey}: {output:?}");
        }
    }
}

#[test]
fn a_pending_passkey_change_refuses_the_passkey_that_does_not_open_the_database() {
    for (rekeyed, opening, other, cut_short) in [
        (false, "old", "new", false),
        (true, "new", "old", false),
        (false, "old", "new", true),
        (true, "new", "old", true),
    ] {
        let dir = directory_with_a_pending_passkey_change(rekeyed);
        if cut_short {
            cut_database_short(dir.path());
        }
        let backups_dir = dir.path().join("backups");
        let point = first_point(dir.path());
        let recover = |passkey: &str, args: &[&str]| {
            let output = recover(dir.path(), &["--passkey", passkey], args);
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            (output.status.success(), stderr)
        };
        let restore = ["restore", point.as_str(), "--yes"];
        let before = backup_files(&backups_dir);

        for args in [&restore[..], &["rebuild-index"]] {
            let (succeeded, stderr) = recover(other, args);
            assert!(!succeeded, "{other} {args:?}");
            assert!(
                stderr.starts_with("Error: a passkey change was interrupted, and this passkey"),
                "{other} {args:?}: {stderr}"
            );
            assert!(backup_files(&backups_dir) == before, "{other} {args:?}");
        }
        for args in [&["rebuild-index"][..], &restore] {
            let (succeeded, stderr) = recover(opening, args);
            assert!(succeeded, "{opening} {args:?}: {stderr}");
        }
    }
}

/// An encrypted directory with the passkey "right" and one backup, which is not `encrypted` when it
/// was taken before the directory was.
#[expect(
    clippy::unwrap_used,
    reason = "a test fixture that cannot be built fails the test"
)]
pub(crate) fn encrypted_directory_with_a_backup(encrypted: bool) -> tempfile::TempDir {
    let dir = common::temp_dir();
    let database = dir.path().join("data.db");
    if !encrypted {
        drop(Database::open(&database, None).unwrap());
        create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
        std::fs::remove_file(&database).unwrap();
    }
    let keys = common::key_set(dir.path(), "right");
    drop(Database::open(&database, Some(keys.db_key())).unwrap());
    if encrypted {
        create_snapshot(dir.path(), Some(&keys), &BackupConfig::default()).unwrap();
    }
    dir
}

/// A database under a mistyped passkey would lock out the right one, and the next restore would
/// remove the only copy of what no backup holds.
#[test]
fn a_mistyped_current_passkey_restores_and_rebuilds_nothing() {
    for (encrypted, lost) in [(true, false), (true, true), (false, false)] {
        let case = format!("encrypted backup {encrypted}, lost database {lost}");
        let dir = encrypted_directory_with_a_backup(encrypted);
        if lost {
            std::fs::remove_file(dir.path().join("data.db")).unwrap();
        }
        let point = first_point(dir.path());
        let restore = ["restore", &point, "--yes", "--archived-passkey", "right"];
        let before = data_files(dir.path());

        for arguments in [&restore[..], &restore[..3], &["rebuild-index"]] {
            let output = recover(dir.path(), &["--passkey", "rihgt"], arguments);

            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{case}: {stderr}");
            assert!(
                stderr.starts_with("Error: wrong passkey: it opens "),
                "{case}: {stderr}"
            );
            let after = data_files(dir.path());
            assert!(after == before, "{case} {arguments:?}: {:?}", after.keys());
        }
        for arguments in [&["rebuild-index"][..], &restore] {
            assert_success(&recover(dir.path(), &["--passkey", "right"], arguments));
        }
    }
}

/// The id of the oldest backup point of `data_dir`.
#[track_caller]
#[expect(clippy::unwrap_used, reason = "the fixture's backup index must load")]
pub(crate) fn first_point(data_dir: &Path) -> String {
    let index = load_index(&data_dir.join("backups/index.json")).unwrap();
    index.entries[0].id.clone()
}

#[expect(
    clippy::expect_used,
    reason = "the fixture backups directory must be readable"
)]
fn backup_files(backups_dir: &Path) -> BTreeMap<OsString, Vec<u8>> {
    std::fs::read_dir(backups_dir)
        .expect("read backups directory")
        .map(|entry| {
            let entry = entry.expect("read backup directory entry");
            let bytes = std::fs::read(entry.path()).expect("read backup file");
            (entry.file_name(), bytes)
        })
        .collect()
}

#[test]
fn recover_rebuild_index_preserves_diff_restore_points() {
    let dir = common::temp_dir();
    let data_dir = dir.path();
    let db_path = data_dir.join("data.db");
    let alice = common::seed_persona_db(&db_path);

    let config = BackupConfig::default();
    create_snapshot(data_dir, None, &config).expect("base snapshot");

    let bob_persona_id = {
        let db = Database::open(&db_path, None).expect("open db for diff mutation");
        db.insert_persona(&PersonaFile {
            name: "bob".to_owned(),
            persona: "wise".to_owned(),
        })
        .expect("insert bob")
    };

    std::thread::sleep(std::time::Duration::from_secs(1));
    create_snapshot(data_dir, None, &config).expect("diff snapshot");

    let index_path = data_dir.join("backups").join("index.json");
    let original_index = load_index(&index_path).expect("load original index");
    let diff_id = original_index
        .entries
        .iter()
        .find(|entry| entry.entry_type == adamantine_backup::index::BackupType::Diff)
        .expect("diff entry")
        .id
        .clone();

    std::fs::remove_file(&index_path).expect("remove index.json");

    assert_success(&recover(data_dir, &["--no-encrypt"], &["rebuild-index"]));

    {
        let db = Database::open(&db_path, None).expect("open db for post-diff mutation");
        db.insert_persona(&PersonaFile {
            name: "carol".to_owned(),
            persona: "calm".to_owned(),
        })
        .expect("insert carol");
    }

    let restore = ["restore", &diff_id, "--yes"];
    assert_success(&recover(data_dir, &["--no-encrypt"], &restore));

    let db = Database::open(&db_path, None).expect("reopen db after restore");
    let personas = db.list_personas().expect("list personas");
    assert_eq!(
        personas,
        vec![
            (alice, "alice".to_owned()),
            (bob_persona_id, "bob".to_owned()),
        ],
        "restore after rebuild must preserve diff snapshot state"
    );
}

#[test]
fn recover_list_labels_archived_chain() {
    let dir_b = recover_directory_with_archived_backup();
    let data_dir_b = dir_b.path();

    let output = recover(data_dir_b, &["--passkey", "pw-b"], &["list"]);
    assert_success(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let archived_pos = stdout
        .find("archived ")
        .unwrap_or_else(|| panic!("expected 'archived ' in stdout, got: {stdout}"));
    let after_archived = &stdout[archived_pos + "archived ".len()..];
    let hex_run: usize = after_archived
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .count();
    assert!(
        hex_run >= 8,
        "expected 8+ hex chars after 'archived ', got {hex_run} in: {stdout}"
    );
}

#[test]
fn recover_no_subcommand_non_tty_prints_help() {
    let dir = common::temp_dir();
    let data_dir = dir.path();

    let output = recover(data_dir, &["--no-encrypt"], &[]);
    assert_success(&output);
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("list")
            || combined.contains("verify")
            || combined.contains("restore")
            || combined.contains("Usage"),
        "expected help output, got: {combined}"
    );
}

#[test]
fn recover_rebuild_index_refuses_regression_and_backs_up() {
    let dir = common::temp_dir();
    let data_dir = dir.path();

    let key = common::key_set(data_dir, "pw");
    {
        let db =
            Database::open(&data_dir.join("data.db"), Some(key.db_key())).expect("open enc db");
        db.insert_persona(&PersonaFile {
            name: "bob".to_owned(),
            persona: "calm".to_owned(),
        })
        .expect("insert bob");
    }
    for _ in 0..2 {
        create_snapshot(data_dir, Some(&key), &BackupConfig::default()).expect("snapshot");
    }

    let backups_dir = data_dir.join("backups");
    let index_before = load_index(&backups_dir.join("index.json")).expect("load index");
    let [_, newer] = index_before.entries.as_slice() else {
        panic!("two points were taken: {index_before:?}");
    };
    std::fs::write(backups_dir.join(&newer.filename), [0u8; 256]).unwrap();

    let output = Command::new(client_bin())
        .args(["-d", data_dir.to_str().unwrap(), "recover", "rebuild-index"])
        .env("ADAMANTINE_PASSKEY", "pw")
        .output()
        .expect("run rebuild-index");

    assert!(
        !output.status.success(),
        "rebuild must refuse to replace the index with a smaller one; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("it lists 2 backup points, and the rebuild found 1"),
        "stderr should explain the refusal, got: {stderr}"
    );

    // The live index is untouched, and a timestamped backup copy was written.
    let index_after = load_index(&backups_dir.join("index.json")).expect("reload index");
    assert_eq!(index_after.entries.len(), 2, "live index must be preserved");
    let has_backup = std::fs::read_dir(&backups_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("index.json.") && name.ends_with(".bak")
        });
    assert!(has_backup, "an index.json.<ts>.bak copy must exist");
}

#[test]
fn recover_restore_with_passkey_holds_writer_lock_and_removes_sidecars() {
    let dir = common::temp_dir();
    let data_dir = dir.path();
    let db_path = data_dir.join("data.db");
    let wal_path = data_dir.join("data.db-wal");
    let shm_path = data_dir.join("data.db-shm");
    let keys = common::key_set(data_dir, "pw");
    let alice_persona_id = {
        let db = Database::open(&db_path, Some(keys.db_key())).expect("open encrypted db");
        db.insert_persona(&PersonaFile {
            name: "alice".to_owned(),
            persona: "curious".to_owned(),
        })
        .expect("insert alice")
    };
    create_snapshot(data_dir, Some(&keys), &BackupConfig::default()).expect("snapshot");
    let snapshot_id = first_point(data_dir);

    let live = Database::open(&db_path, Some(keys.db_key())).expect("reopen encrypted db");
    let bob_persona_id = live
        .insert_persona(&PersonaFile {
            name: "bob".to_owned(),
            persona: "wise".to_owned(),
        })
        .expect("insert bob into the live wal");
    let db_bytes = std::fs::read(&db_path).expect("read live db");
    let wal_bytes = std::fs::read(&wal_path).expect("live wal exists");
    assert!(!wal_bytes.is_empty(), "bob must live only in the wal");
    assert!(shm_path.exists());

    let restore = || {
        Command::new(client_bin())
            .args([
                "-d",
                data_dir.to_str().unwrap(),
                "recover",
                "restore",
                &snapshot_id,
                "--yes",
            ])
            .env("ADAMANTINE_PASSKEY", "pw")
            .output()
            .expect("spawn restore")
    };

    let guard =
        adamantine_app::writer_lock::WriterLock::acquire(data_dir).expect("hold writer lock");
    let refused = restore();
    assert_eq!(
        refused.status.code(),
        Some(4),
        "stderr: {}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(std::fs::read(&db_path).unwrap(), db_bytes);
    assert_eq!(std::fs::read(&wal_path).unwrap(), wal_bytes);
    assert!(shm_path.exists());
    assert!(!data_dir.join("pre_restore").exists());
    drop(guard);

    assert_success(&restore());
    assert!(!wal_path.exists(), "stale wal must be removed");
    assert!(!shm_path.exists(), "stale shm must be removed");
    drop(live);

    let safety_files = std::fs::read_dir(data_dir.join("pre_restore"))
        .expect("pre_restore dir")
        .map(|entry| entry.expect("pre_restore entry").path())
        .collect::<Vec<_>>();
    let safety_db = safety_files
        .iter()
        .find(|path| path.extension().is_some_and(|ext| ext == "db"))
        .expect("safety db");
    let mut safety_wal = safety_db.as_os_str().to_owned();
    safety_wal.push("-wal");
    assert_eq!(std::fs::read(&safety_wal).unwrap(), wal_bytes);

    let db = Database::open(&db_path, Some(keys.db_key())).expect("open restored db with key");
    assert_eq!(
        db.list_personas().expect("list restored personas"),
        vec![(alice_persona_id.clone(), "alice".to_owned())]
    );
    let safety = Database::open(safety_db, Some(keys.db_key())).expect("open safety db");
    assert_eq!(
        safety.list_personas().expect("list safety personas"),
        vec![
            (alice_persona_id.clone(), "alice".to_owned()),
            (bob_persona_id.clone(), "bob".to_owned()),
        ]
    );
}

#[test]
fn an_encrypted_backup_and_restore_write_nothing_to_the_system_temporary_directory() {
    let dir = common::temp_dir();
    let data_dir = dir.path();
    let keys = common::key_set(data_dir, "pw");
    drop(Database::open(&data_dir.join("data.db"), Some(keys.db_key())).expect("create the db"));
    create_snapshot(data_dir, Some(&keys), &BackupConfig::default()).expect("snapshot");
    let point = first_point(data_dir);
    let copy = data_dir.join("copy.db");
    drop(Database::open(&copy, None).expect("create a plaintext copy to import"));
    let no_such_directory = data_dir.join("missing");

    // An import takes a backup first.
    for command in [
        ["db", "import", "--yes", copy.to_str().unwrap()],
        ["recover", "restore", "--yes", &point],
    ] {
        let output = Command::new(client_bin())
            .arg("-d")
            .arg(data_dir)
            .args(command)
            .env("ADAMANTINE_PASSKEY", "pw")
            .env("TMPDIR", &no_such_directory)
            .env("TMP", &no_such_directory)
            .env("TEMP", &no_such_directory)
            .output()
            .expect("spawn admc");

        assert!(
            output.status.success(),
            "{command:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let index = load_index(&data_dir.join("backups/index.json")).expect("load index");
    assert_eq!(index.entries.len(), 2, "the import took a backup");
}

#[expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "a test helper fails the test when its archived backup fixture cannot be built"
)]
fn recover_directory_with_archived_backup() -> tempfile::TempDir {
    let dir_b = common::temp_dir();
    let data_dir_b = dir_b.path();
    let key_b = common::key_set(data_dir_b, "pw-b");
    drop(Database::open(&data_dir_b.join("data.db"), Some(key_b.db_key())).expect("open dir_b db"));

    // The archived chain was written under an earlier passkey; the salt does not change.
    let dir_a = common::temp_dir();
    let data_dir_a = dir_a.path();
    let key_a = common::key_set(data_dir_b, "pw-a");
    drop(Database::open(&data_dir_a.join("data.db"), Some(key_a.db_key())).expect("open dir_a db"));
    create_snapshot(data_dir_a, Some(&key_a), &BackupConfig::default()).expect("snapshot dir_a");

    let backups_b = data_dir_b.join("backups");
    std::fs::create_dir_all(&backups_b).expect("create dir_b backups");
    for entry in std::fs::read_dir(data_dir_a.join("backups")).expect("read dir_a backups") {
        let src = entry.expect("read dir_a entry").path();
        std::fs::copy(&src, backups_b.join(src.file_name().unwrap())).expect("copy backup file");
    }

    dir_b
}

#[test]
fn a_read_only_recover_command_creates_nothing_in_an_empty_or_a_mistyped_directory() {
    for (command, said) in [
        ("list", "No backup points found.\n"),
        ("verify", "Checked 0 backup(s).\nAll checks passed.\n"),
    ] {
        let parent = common::temp_dir();
        let empty = parent.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        for data in [&empty, &parent.path().join("mistyped")] {
            let output = recover(data, &["--passkey", "pw"], &[command]);

            assert_eq!(output.status.code(), Some(0), "{output:?}");
            assert_eq!(String::from_utf8_lossy(&output.stdout), said);
        }
        let left: Vec<_> = std::fs::read_dir(parent.path()).unwrap().collect();
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(common::files_below(parent.path()).len(), 0);
    }
}

/// A new `.salt` would make every message about the backups blame the passkey instead of the loss.
#[cfg(unix)]
#[test]
fn a_recover_command_whose_salt_disappears_while_the_passkey_is_asked_for_creates_no_other() {
    let dir = encrypted_directory_with_a_backup(true);
    std::fs::remove_file(dir.path().join("data.db")).unwrap();
    let salt = dir.path().join(".salt");
    let bytes = std::fs::read(&salt).unwrap();
    let tools = common::temp_dir();
    let askpass = common::askpass_script(
        tools.path(),
        &format!("rm '{}' && echo right", salt.display()),
    );
    let point = first_point(dir.path());

    for arguments in [
        &["list"][..],
        &["verify"],
        &["restore", &point, "--yes"],
        &["rebuild-index"],
    ] {
        std::fs::write(&salt, &bytes).unwrap();

        let output = Command::new(client_bin())
            .arg("-d")
            .arg(dir.path())
            .arg("recover")
            .args(arguments)
            .env("ADAMANTINE_ASKPASS", &askpass)
            .env_remove("ADAMANTINE_PASSKEY")
            .output()
            .unwrap();

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!salt.exists(), "{arguments:?}: {stderr}");
        assert_eq!(output.status.code(), Some(1), "{arguments:?}: {stderr}");
        assert!(
            stderr.contains(&format!("failed to read salt file {}", salt.display())),
            "{arguments:?}: {stderr}"
        );
    }
}

#[test]
fn a_recover_command_that_writes_creates_no_salt() {
    let dir = common::temp_dir();

    let restore = ["restore", "--yes", "nosuch"];
    let output = recover(dir.path(), &["--passkey", "pw"], &restore);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("backup id not found: nosuch"), "{stderr}");
    assert!(!dir.path().join(".salt").exists());
}

#[test]
fn recover_verify_rejects_an_empty_archived_passkey() {
    let dir = recover_directory_with_archived_backup();
    let verify = ["verify", "--full", "--archived-passkey", ""];
    let output = recover(dir.path(), &["--passkey", "pw-b"], &verify);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("the passkey is empty"), "{stderr}");
    assert!(output.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn recover_verify_asks_askpass_for_the_current_and_the_archived_passkey() {
    let dir_b = recover_directory_with_archived_backup();
    let data_dir_b = dir_b.path();
    let tools = common::temp_dir();
    let prompt_log = tools.path().join("prompts");
    let askpass = common::askpass_script(
        tools.path(),
        &format!(
            "echo \"$ADAMANTINE_ASKPASS_PROMPT\" >> '{}'\n\
             case \"$ADAMANTINE_ASKPASS_PROMPT\" in *archived*) echo pw-a;; *) echo pw-b;; esac",
            prompt_log.display()
        ),
    );

    let output = Command::new(client_bin())
        .env("ADAMANTINE_ASKPASS", &askpass)
        .env_remove("ADAMANTINE_PASSKEY")
        .env_remove("ADAMANTINE_ARCHIVED_PASSKEY")
        .stdin(std::process::Stdio::null())
        .args([
            "-d",
            data_dir_b.to_str().unwrap(),
            "recover",
            "verify",
            "--full",
        ])
        .output()
        .expect("spawn verify");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr: {stderr}");
    assert!(
        !stderr.contains("passkey: "),
        "terminal was prompted: {stderr}"
    );
    let prompts = std::fs::read_to_string(prompt_log).expect("askpass ran");
    assert_eq!(
        prompts.lines().collect::<Vec<_>>(),
        [
            "Adamantine Chat passkey",
            "Adamantine Chat archived passkey"
        ]
    );
}

/// `verify` takes no lock, so the app can remove or re-key backups while it reads them. Here that
/// happens when the archived passkey is asked for, which is once the index has been read.
#[cfg(unix)]
#[test]
fn verify_reports_no_damage_for_backups_that_change_meanwhile() {
    let remove_a_point = |data_dir: &Path| {
        let index_path = data_dir.join("backups/index.json");
        let mut index = load_index(&index_path).unwrap();
        let removed = index.entries.pop().unwrap();
        adamantine_backup::index::save_index(&index_path, &index).unwrap();
        std::fs::remove_file(data_dir.join("backups").join(removed.filename)).unwrap();
    };
    let start_a_passkey_change = |data_dir: &Path| {
        let [old, new] = ["pw-b", "pw-c"].map(|passkey| common::key_set(data_dir, passkey));
        prepare_rekey(data_dir, &old, &new).unwrap();
    };
    for (change, code, said) in [
        (
            &remove_a_point as &dyn Fn(&Path),
            0,
            "Checked 1 backup(s).\nAll checks passed.\n",
        ),
        (
            &start_a_passkey_change,
            1,
            "Error: The backup index needs maintenance; ",
        ),
    ] {
        let dir = recover_directory_with_archived_backup();
        let keys = common::key_set(dir.path(), "pw-b");
        create_snapshot(dir.path(), Some(&keys), &BackupConfig::default()).unwrap();
        let backups = dir.path().join("backups");
        let tools = common::temp_dir();
        let [unchanged, changed] = ["unchanged", "changed"].map(|name| tools.path().join(name));
        std::fs::create_dir(&unchanged).unwrap();
        for (name, bytes) in backup_files(&backups) {
            std::fs::write(unchanged.join(name), bytes).unwrap();
        }
        change(dir.path());
        std::fs::rename(&backups, &changed).unwrap();
        std::fs::rename(&unchanged, &backups).unwrap();
        let askpass = common::askpass_script(
            tools.path(),
            &format!(
                "case \"$ADAMANTINE_ASKPASS_PROMPT\" in\n\
                 *archived*) rm -r '{backups}' && mv '{changed}' '{backups}' && echo pw-a;;\n\
                 *) echo pw-b;; esac",
                backups = backups.display(),
                changed = changed.display(),
            ),
        );

        let output = Command::new(client_bin())
            .env("ADAMANTINE_ASKPASS", &askpass)
            .env_remove("ADAMANTINE_PASSKEY")
            .env_remove("ADAMANTINE_ARCHIVED_PASSKEY")
            .stdin(std::process::Stdio::null())
            .arg("-d")
            .arg(dir.path())
            .args(["recover", "verify", "--full"])
            .output()
            .unwrap();

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{stdout}{stderr}");
        assert!(
            format!("{stdout}{stderr}").starts_with(said),
            "{stdout}{stderr}"
        );
        assert!(!stderr.contains("error: "), "{stderr}");
    }
}

/// A plaintext directory with one backup, whose database has changed since, and the backup's id.
#[cfg(target_os = "linux")]
#[expect(
    clippy::unwrap_used,
    reason = "test helper: a failed setup step should panic at its call site"
)]
fn directory_changed_since_its_backup() -> (tempfile::TempDir, String) {
    let dir = common::temp_dir();
    let db_path = dir.path().join("data.db");
    drop(Database::open(&db_path, None).unwrap());
    create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
    common::seed_persona_db(&db_path);
    let point = first_point(dir.path());
    (dir, point)
}

/// Every file of `data_dir` but the lock files.
fn data_files(data_dir: &Path) -> BTreeMap<std::path::PathBuf, (std::fs::Permissions, Vec<u8>)> {
    let mut files = common::files_below(data_dir);
    files.retain(|path, _| !path.ends_with(".lock") && !path.ends_with(".lock.pid"));
    files
}

#[cfg(target_os = "linux")]
fn recover_at_terminal(
    data_dir: &Path,
    arguments: &[&str],
    answers: &[(&str, &str)],
) -> (Option<i32>, String) {
    recover_at_terminal_set_to("sane", data_dir, arguments, answers)
}

/// [`recover_at_terminal`] at a terminal that `stty` gave `settings`.
#[cfg(target_os = "linux")]
fn recover_at_terminal_set_to(
    settings: &str,
    data_dir: &Path,
    arguments: &[&str],
    answers: &[(&str, &str)],
) -> (Option<i32>, String) {
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(format!("stty {settings} && exec \"$0\" \"$@\""))
        .arg(client_bin())
        .arg("-d")
        .arg(data_dir)
        .args(["--no-encrypt", "recover"])
        .args(arguments);
    common::answer_at_terminal(command, answers)
}

#[cfg(target_os = "linux")]
#[test]
fn a_declined_restore_exits_with_2_and_changes_nothing() {
    let (dir, id) = directory_changed_since_its_backup();
    let before = data_files(dir.path());

    let (code, screen) =
        recover_at_terminal(dir.path(), &["restore", &id], &[("Continue? [y/N]", "n\n")]);

    assert_eq!(code, Some(2), "{screen}");
    assert!(screen.contains("Aborted."), "{screen}");
    assert!(data_files(dir.path()) == before);
}

#[cfg(target_os = "linux")]
#[test]
fn a_declined_restore_ends_the_recover_menu_with_2_and_changes_nothing() {
    let (dir, _) = directory_changed_since_its_backup();
    let before = data_files(dir.path());

    let (code, screen) = recover_at_terminal(
        dir.path(),
        &[],
        &[
            ("What would you like to do?", "\r"),
            ("Select a backup to restore", "\r"),
            ("This overwrites the live database.", "n"),
        ],
    );

    assert_eq!(code, Some(2), "{screen}");
    assert!(screen.contains("Cancelled."), "{screen}");
    assert!(data_files(dir.path()) == before);
}

#[cfg(target_os = "linux")]
#[test]
fn a_declined_index_replacement_exits_with_2_and_says_what_was_kept() {
    let dir = common::temp_dir();
    common::seed_persona_db(&dir.path().join("data.db"));
    create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
    let index = dir.path().join("backups/index.json");
    let before = std::fs::read(&index).unwrap();
    let file = &load_index(&index).unwrap().entries[0].filename;
    std::fs::write(dir.path().join("backups").join(file), "damaged").unwrap();

    let (code, screen) = recover_at_terminal(
        dir.path(),
        &["rebuild-index"],
        &[("Replace the index", "n")],
    );

    assert_eq!(code, Some(2), "{screen}");
    assert!(
        screen.contains("Error: the index was not changed: "),
        "{screen}"
    );
    assert_eq!(std::fs::read(&index).unwrap(), before);
}

#[cfg(target_os = "linux")]
#[test]
fn leaving_the_pickers_of_the_recover_menu_exits_with_0() {
    let (dir, _) = directory_changed_since_its_backup();

    let (code, screen) = recover_at_terminal(
        dir.path(),
        &[],
        &[
            ("What would you like to do?", "\r"),
            ("Select a backup to restore", "\x1b"),
            ("What would you like to do?", "\x1b"),
        ],
    );

    assert_eq!(code, Some(0), "{screen}");
}

#[cfg(target_os = "linux")]
#[test]
fn space_chooses_in_the_recover_menu_and_not_in_the_backup_list() {
    let (dir, _) = directory_changed_since_its_backup();

    let (code, screen) = recover_at_terminal(
        dir.path(),
        &[],
        &[
            ("What would you like to do?", " "),
            ("Select a backup to restore", " "),
            ("Select a backup to restore", "\x1b"),
            ("What would you like to do?", "\x1b"),
        ],
    );

    assert_eq!(code, Some(0), "{screen}");
    assert!(!screen.contains("This overwrites"), "{screen}");
}

/// The terminal sends no signal, so that a key pressed before `admc` reads one is not lost.
#[cfg(target_os = "linux")]
#[test]
fn ctrl_c_leaves_a_picker_or_a_question_as_esc_does_and_shows_the_cursor_again() {
    let (dir, _) = directory_changed_since_its_backup();
    let before = data_files(dir.path());
    const MENU: &str = "What would you like to do?";
    const BACKUPS: &str = "Select a backup to restore";
    const RESTORE: &str = "This overwrites the live database.";

    for key in ["\x1b", "\x03"] {
        for (answers, exit_code) in [
            (&[(MENU, key)][..], 0),
            (&[(MENU, "\r"), (BACKUPS, key), (MENU, key)], 0),
            (&[(MENU, "\r"), (BACKUPS, "\r"), (RESTORE, key)], 2),
        ] {
            let (code, screen) = recover_at_terminal_set_to("-isig", dir.path(), &[], answers);

            assert_eq!(code, Some(exit_code), "{answers:?}: {screen}");
            assert!(
                screen.rfind("\x1b[?25h") > screen.rfind("\x1b[?25l"),
                "the cursor stays hidden after {answers:?}: {screen:?}"
            );
            assert_eq!(screen.contains("Cancelled."), exit_code == 2, "{screen}");
        }
    }
    assert!(data_files(dir.path()) == before);
}

/// A row that wraps takes two lines of the screen, and clearing the picker leaves one of them.
#[cfg(target_os = "linux")]
#[test]
fn no_row_of_a_picker_is_wider_than_a_narrow_terminal() {
    const COLUMNS: usize = 20;
    let (dir, _) = directory_changed_since_its_backup();

    let (code, screen) = recover_at_terminal_set_to(
        &format!("-echo cols {COLUMNS} rows 24"),
        dir.path(),
        &[],
        &[
            ("What would you", "\r"),
            ("Select a backup", "\x1b"),
            ("What would you", "\x1b"),
        ],
    );

    assert_eq!(code, Some(0), "{screen}");
    let wide: Vec<_> = screen
        .lines()
        .filter_map(|line| line.rsplit('\r').next())
        .filter(|row| dialoguer::console::measure_text_width(row) > COLUMNS)
        .collect();
    assert!(wide.is_empty(), "{wide:#?}");
}

#[test]
fn a_backup_of_a_version_that_cannot_be_opened_is_refused_and_leaves_the_directory_as_it_was() {
    let older = "this backup was made by a version before 4.0.0 and cannot be opened\n".to_owned();
    let newer = format!(
        "Error: this backup has schema version {}, newer than the {CURRENT_VERSION} this version \
         of the app knows; update the app to restore it\n",
        CURRENT_VERSION + 1
    );
    let stamps: [fn(&rusqlite::Connection) -> rusqlite::Result<()>; 2] =
        [stamp_older_schema, stamp_newer_schema];
    for (stamp, (refusal, code)) in stamps.into_iter().zip([(older, 3), (newer, 1)]) {
        let dir = common::temp_dir();
        let data_dir = dir.path();
        let db_path = data_dir.join("data.db");
        common::seed_persona_db(&db_path);
        stamp(&rusqlite::Connection::open(&db_path).unwrap()).unwrap();
        create_snapshot(data_dir, None, &BackupConfig::default()).unwrap();
        std::fs::remove_file(&db_path).unwrap();
        drop(Database::open(&db_path, None).unwrap());
        let id = first_point(data_dir);
        let before = common::files_below(data_dir);

        let output = recover(data_dir, &["--no-encrypt"], &["restore", &id, "--yes"]);

        assert_eq!(String::from_utf8_lossy(&output.stderr), refusal);
        assert_eq!(output.status.code(), Some(code));
        let after = common::files_below(data_dir);
        assert!(after == before, "{:?}", after.keys());
    }
}

/// A directory of 3.x that lost its index: the version that made it still reads the backups.
#[test]
fn a_rebuild_beside_a_database_made_before_4_0_0_is_refused_and_leaves_the_directory_as_it_was() {
    for passkey in [None, Some("right")] {
        let dir = common::temp_dir();
        let database = dir.path().join("data.db");
        let keys = passkey.map(|passkey| common::key_set(dir.path(), passkey));
        let key = keys.as_ref().map(KeySet::db_key);
        drop(Database::open(&database, key).unwrap());
        let connection = rusqlite::Connection::open(&database).unwrap();
        if let Some(key) = key {
            connection.execute_batch(&key.key_pragma()).unwrap();
        }
        stamp_older_schema(&connection).unwrap();
        drop(connection);
        create_snapshot(dir.path(), keys.as_ref(), &BackupConfig::default()).unwrap();
        std::fs::remove_file(dir.path().join("backups/index.json")).unwrap();
        let before = common::files_below(dir.path());
        let options = passkey.map_or(vec!["--no-encrypt"], |passkey| vec!["--passkey", passkey]);

        let output = recover(dir.path(), &options, &["rebuild-index"]);

        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!(
                "the database {} was made by a version before 4.0.0 and cannot be opened\n",
                database.display()
            )
        );
        assert_eq!(output.status.code(), Some(3));
        let after = common::files_below(dir.path());
        assert!(after == before, "{:?}", after.keys());
    }
}

/// The versions around that of the backup index at `path`, with the exit code and the message an
/// index of each is refused with.
pub(crate) fn refusals_of_other_indexes(path: &Path) -> [(u32, i32, String); 2] {
    let newer = SCHEMA_VERSION + 1;
    let index = format!("the backup index {}", path.display());
    [
        (
            SCHEMA_VERSION - 1,
            3,
            format!(
                "{index} was made by a version before 4.0.0 and cannot be opened; keep that \
                 version to read it"
            ),
        ),
        (
            newer,
            1,
            format!(
                "{index} has version {newer}, newer than the {SCHEMA_VERSION} this version of the \
                 app knows; update the app to open it"
            ),
        ),
    ]
}

#[test]
fn a_backup_index_of_another_version_is_refused_by_every_command_and_left_as_it_is() {
    let copies = common::temp_dir();
    let copy = copies.path().join("copy.db");
    common::seed_persona_db(&copy);
    let dir = common::temp_dir();
    common::seed_persona_db(&dir.path().join("data.db"));
    // Leaves a database without a write-ahead log, which any open by a writer would turn on.
    replace_database(dir.path(), None, &copy, &BackupConfig::default()).unwrap();
    let copy = copy.to_str().unwrap();
    let path = dir.path().join("backups/index.json");
    let index = load_index(&path).unwrap();
    let point = &index.entries[0].id;
    for (version, code, refusal) in refusals_of_other_indexes(&path) {
        let mut other = serde_json::to_value(&index).unwrap();
        other["version"] = version.into();
        other["entries"][0]["of another version"] = true.into();
        std::fs::write(&path, other.to_string()).unwrap();
        let before = common::files_below(dir.path());

        for command in [
            &["recover", "list"][..],
            &["recover", "verify"],
            &["recover", "restore", point, "--yes"],
            &["recover", "rebuild-index"],
            // Refused before the question, which would be answered no here.
            &["db", "import", copy],
        ] {
            let output = plaintext_output(dir.path(), command);

            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.ends_with(&format!("{refusal}\n")),
                "{command:?}: {stderr}"
            );
            assert_eq!(output.status.code(), Some(code), "{command:?}: {stderr}");
            let after = common::files_below(dir.path());
            assert!(after == before, "{command:?}: {:?}", after.keys());
        }
    }
}

#[test]
fn recover_list_says_the_size_of_a_point_rebuild_index_could_not_read_is_unknown() {
    let dir_b = recover_directory_with_archived_backup();
    let data_dir_b = dir_b.path();
    std::fs::remove_file(data_dir_b.join("backups").join("index.json")).expect("remove index");
    let recover = |command: &str| {
        let output = recover(data_dir_b, &["--passkey", "pw-b"], &[command]);
        assert!(
            output.status.success(),
            "recover {command} stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    recover("rebuild-index");

    let listed = recover("list");
    let row = listed
        .lines()
        .find(|line| line.contains("archived unknown"))
        .unwrap_or_else(|| panic!("expected a point of an unknown key, got: {listed}"));
    assert!(
        row.matches("unknown").count() == 2,
        "expected an unknown plain size beside the unknown key, got: {row}"
    );
}
