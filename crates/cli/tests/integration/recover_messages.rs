//! The way back to the chats when the database is gone or damaged: a person who does only what the
//! last message of `admc` says gets there. A POSIX shell runs the commands the messages name.

use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
use std::process::{Command, Output};

use adamantine_app::data_dir::cli_command;
use adamantine_backup::index::{BackupIndex, FingerprintField, load_index, save_index};
use adamantine_backup::rekey::settle_rekey;
use adamantine_backup::snapshot::create_snapshot;
use adamantine_core::config::BackupConfig;
use adamantine_core::text::MOVE_DATABASE_OUT;
use adamantine_storage::db::Database;

use crate::common::{self, client_bin};
use crate::recover_subcommand::{self, CHAT, PAGE, directory_with_a_pending_passkey_change};

/// What can have happened to the database of a directory.
#[derive(Clone, Copy, Debug)]
enum Damage {
    Missing,
    Emptied,
    CutShort,
    FirstPage,
}

impl Damage {
    #[expect(
        clippy::unwrap_used,
        reason = "the fixture's database must be writable"
    )]
    fn inflict(self, data_dir: &Path) {
        let database = data_dir.join("data.db");
        match self {
            Self::Missing => std::fs::remove_file(database).unwrap(),
            Self::Emptied => std::fs::write(database, "").unwrap(),
            Self::CutShort => recover_subcommand::cut_database_short(data_dir),
            Self::FirstPage => {
                let mut bytes = std::fs::read(&database).unwrap();
                bytes[..PAGE].fill(1);
                std::fs::write(database, bytes).unwrap();
            }
        }
    }
}

/// A POSIX shell that runs `step`, a command as a message names it, and answers its question with
/// yes.
#[expect(clippy::unwrap_used, reason = "the test binary is in a folder")]
fn shell(home: &Path, step: &str) -> Command {
    let client = client_bin();
    let binaries = client.parent().unwrap();
    let mut command = Command::new("sh");
    command
        .args(["-c", &format!("echo y | {step}")])
        .env("PATH", format!("{}:/usr/bin:/bin", binaries.display()))
        .env("HOME", home)
        .env("ADAMANTINE_DEV_DEFAULT_DATA_DIR", "1")
        .env_remove("ADAMANTINE_ASKPASS")
        .env_remove("ADAMANTINE_PASSKEY");
    command
}

/// Searches for the chat in `data_dir` and then does what the last message says, command by
/// command, until the search finds it. Returns every message on the way.
#[expect(
    clippy::unwrap_used,
    reason = "a command that cannot run or names no id fails the test"
)]
fn follow_the_messages(search: &str, data_dir: &Path, passkey: &str) -> String {
    const MOST_STEPS: usize = 12;
    let home = common::temp_dir();
    let askpass = common::askpass_script(home.path(), &format!("printf '%s' '{passkey}'"));
    let mut steps = vec![search.to_owned()];
    let mut transcript = String::new();
    let mut newest_point = String::new();
    for _ in 0..MOST_STEPS {
        let Some(step) = steps.pop() else {
            return transcript;
        };
        let output = shell(home.path(), &step.replace("<id>", &newest_point))
            .env("XDG_DATA_HOME", data_dir.parent().unwrap())
            .env("ADAMANTINE_ASKPASS", &askpass)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        transcript.push_str(&format!("$ {step}\n{stdout}{stderr}"));
        if output.status.success() {
            if step.ends_with("recover list") {
                let first_row = stdout.lines().nth(2).unwrap();
                newest_point = first_row.split_whitespace().next().unwrap().to_owned();
            }
            if step == search {
                assert!(stdout.contains("lighthouse"), "{transcript}");
            }
            continue;
        }
        steps.push(step);
        if stderr.contains(MOVE_DATABASE_OUT) {
            std::fs::remove_file(data_dir.join("data.db")).unwrap();
            continue;
        }
        let named: Vec<&str> = stderr.split('`').skip(1).step_by(2).collect();
        assert!(!named.is_empty(), "no way on is named:\n{transcript}");
        steps.extend(named.into_iter().rev().map(str::to_owned));
    }
    panic!("the messages go round in circles:\n{transcript}");
}

fn assert_the_messages_lead_back_to_the_chat(damage: Damage) {
    for (pending, rekeyed, passkey) in [
        (false, false, "old"),
        (true, false, "old"),
        (true, true, "new"),
    ] {
        let dir = directory_with_a_pending_passkey_change(rekeyed);
        if !pending {
            finish_the_passkey_change(dir.path(), passkey);
        }
        damage.inflict(dir.path());
        let search = format!("admc --data '{}' search lighthouse", dir.path().display());

        let transcript = follow_the_messages(&search, dir.path(), passkey);

        assert!(!transcript.contains("remove"), "{transcript}");
    }
}

#[expect(clippy::unwrap_used, reason = "the fixture's passkey is right")]
fn finish_the_passkey_change(data_dir: &Path, passkey: &str) {
    settle_rekey(data_dir, Some(&common::key_set(data_dir, passkey))).unwrap();
}

#[test]
fn the_messages_lead_back_from_a_missing_database() {
    assert_the_messages_lead_back_to_the_chat(Damage::Missing);
}

#[test]
fn the_messages_lead_back_from_an_emptied_database() {
    assert_the_messages_lead_back_to_the_chat(Damage::Emptied);
}

#[test]
fn the_messages_lead_back_from_a_database_cut_short() {
    assert_the_messages_lead_back_to_the_chat(Damage::CutShort);
}

#[test]
fn the_messages_lead_back_from_a_damaged_first_page() {
    assert_the_messages_lead_back_to_the_chat(Damage::FirstPage);
}

#[test]
fn the_messages_lead_back_from_a_damaged_plaintext_database() {
    for damage in [
        Damage::Missing,
        Damage::Emptied,
        Damage::CutShort,
        Damage::FirstPage,
    ] {
        let dir = common::temp_dir();
        Database::open(&dir.path().join("data.db"), None)
            .unwrap()
            .insert_session(
                "chat",
                &common::linear_session(vec![common::user_msg(CHAT)]),
                None,
            )
            .unwrap();
        create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
        damage.inflict(dir.path());
        let directory = dir.path().display();

        follow_the_messages(
            &format!("admc --data '{directory}' --no-encrypt search lighthouse"),
            dir.path(),
            "",
        );
    }
}

/// What can have happened to the index of a directory whose backup files are all there.
#[derive(Clone, Copy, Debug)]
enum IndexDamage {
    Missing,
    CutShort,
    Emptied,
}

impl IndexDamage {
    const ALL: [Self; 3] = [Self::Missing, Self::CutShort, Self::Emptied];

    #[expect(clippy::unwrap_used, reason = "the fixture's index must be writable")]
    fn inflict(self, data_dir: &Path) {
        let index = data_dir.join("backups/index.json");
        match self {
            Self::Missing => std::fs::remove_file(index).unwrap(),
            Self::CutShort => std::fs::write(index, "{").unwrap(),
            Self::Emptied => save_index(&index, &BackupIndex::new()).unwrap(),
        }
    }
}

#[test]
fn the_messages_lead_back_when_the_index_is_lost_too() {
    for index_damage in IndexDamage::ALL {
        for (damage, pending) in [
            (Damage::Missing, false),
            (Damage::Missing, true),
            (Damage::FirstPage, false),
            (Damage::FirstPage, true),
        ] {
            let dir = directory_with_a_pending_passkey_change(true);
            if !pending {
                finish_the_passkey_change(dir.path(), "new");
            }
            damage.inflict(dir.path());
            index_damage.inflict(dir.path());
            let search = format!("admc --data '{}' search lighthouse", dir.path().display());

            follow_the_messages(&search, dir.path(), "new");
        }
    }
}

#[expect(clippy::unwrap_used, reason = "the test binary's own program runs")]
fn admc(data_dir: &Path, passkey: Option<&str>, arguments: &[&str]) -> Output {
    let mut command = Command::new(client_bin());
    command
        .arg("--data")
        .arg(data_dir)
        .args(arguments)
        .env_remove("ADAMANTINE_ASKPASS")
        .env_remove("ADAMANTINE_PASSKEY");
    if let Some(passkey) = passkey {
        command.env("ADAMANTINE_PASSKEY", passkey);
    }
    command.output().unwrap()
}

/// Checks that `output` is a refusal that names `admc <subcommand>` on `data_dir`.
fn assert_names(output: &Output, data_dir: &Path, subcommand: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let named = format!("`{} {subcommand}", cli_command(data_dir));
    assert!(
        !output.status.success() && stderr.contains(&named),
        "{output:?}"
    );
}

#[test]
fn every_command_that_reads_a_lost_index_names_the_rebuild() {
    for index_damage in IndexDamage::ALL {
        let dir = directory_with_a_pending_passkey_change(false);
        finish_the_passkey_change(dir.path(), "old");
        index_damage.inflict(dir.path());
        for arguments in [&["list"][..], &["verify"], &["restore", "an-id", "--yes"]] {
            let output = admc(dir.path(), Some("old"), &[&["recover"], arguments].concat());

            assert_names(&output, dir.path(), "recover rebuild-index`");
        }
    }
}

#[test]
fn a_command_that_would_start_an_empty_database_over_a_lost_one_names_the_restore() {
    let dir = directory_with_a_pending_passkey_change(false);
    Damage::Missing.inflict(dir.path());
    for passkey in [None, Some("old")] {
        for arguments in [
            &["-m", "hi"][..],
            &["edit", "character", "alice"],
            &["import", "card.json"],
            &["db", "sql", "--write", "SELECT 1;"],
        ] {
            let output = admc(dir.path(), passkey, arguments);

            assert_names(&output, dir.path(), "recover list`");
            assert!(!dir.path().join("data.db").exists(), "{arguments:?}");
        }
    }
}

#[test]
fn a_plaintext_directory_that_lost_its_database_is_not_started_empty_but_takes_a_copy() {
    let copy = common::temp_dir();
    let copy = copy.path().join("copy.db");
    drop(Database::open(&copy, None).unwrap());
    for damage in [Damage::Missing, Damage::Emptied] {
        let dir = common::temp_dir();
        let database = dir.path().join("data.db");
        drop(Database::open(&database, None).unwrap());
        create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
        damage.inflict(dir.path());
        let in_plaintext =
            |arguments: &[&str]| admc(dir.path(), None, &[&["--no-encrypt"], arguments].concat());

        for arguments in [&["-m", "hi"][..], &["edit", "character", "alice"]] {
            assert_names(&in_plaintext(arguments), dir.path(), "recover list`");
            let stored = std::fs::read(&database).unwrap_or_default();
            assert!(stored.is_empty(), "{damage:?}: {arguments:?}");
        }

        let imported = in_plaintext(&["db", "import", "--yes", copy.to_str().unwrap()]);
        assert!(imported.status.success(), "{imported:?}");
        assert!(in_plaintext(&["search", "hi"]).status.success());
    }
}

#[test]
fn a_database_import_that_cannot_back_up_a_damaged_database_names_the_restore() {
    let dir = directory_with_a_pending_passkey_change(false);
    finish_the_passkey_change(dir.path(), "old");
    let copy = common::temp_dir();
    let copy = copy.path().join("copy.db");
    drop(Database::open(&copy, None).unwrap());
    for damage in [Damage::CutShort, Damage::FirstPage] {
        damage.inflict(dir.path());

        let output = admc(
            dir.path(),
            Some("old"),
            &["db", "import", "--yes", copy.to_str().unwrap()],
        );

        assert_names(&output, dir.path(), "recover list`");
    }
}

/// A new database under a mistyped passkey would lock out the right one, which could then not even
/// repeat the import.
#[test]
fn a_database_import_over_a_lost_one_takes_only_a_passkey_that_opens_a_backup() {
    let copy = common::temp_dir();
    let copy = copy.path().join("copy.db");
    drop(Database::open(&copy, None).unwrap());
    let import = ["db", "import", "--yes", copy.to_str().unwrap()];
    // A rebuild does not know the passkey of a backup that the current one does not open.
    for passkey_is_known in [true, false] {
        let dir = directory_with_a_pending_passkey_change(false);
        finish_the_passkey_change(dir.path(), "old");
        Damage::Missing.inflict(dir.path());
        if !passkey_is_known {
            let path = dir.path().join("backups/index.json");
            let mut index = load_index(&path).unwrap();
            index.entries[0].kek_fingerprint = Some(FingerprintField::Unknown);
            save_index(&path, &index).unwrap();
        }

        let mistyped = admc(dir.path(), Some("typo"), &import);

        assert_eq!(mistyped.status.code(), Some(1), "{mistyped:?}");
        let stderr = String::from_utf8_lossy(&mistyped.stderr);
        assert!(
            stderr.contains(
                "wrong passkey: it opens no backup of this directory. If the backups were made \
                 under an earlier passkey, give that one as the current passkey. If you no longer \
                 have the passkey, import the copy into an empty directory instead"
            ),
            "{stderr}"
        );
        assert!(!dir.path().join("data.db").exists());

        let right = admc(dir.path(), Some("old"), &import);

        assert!(right.status.success(), "{right:?}");
        let read = admc(dir.path(), Some("old"), &["db", "sql", "SELECT 1;"]);
        assert!(read.status.success(), "{read:?}");
    }
}

#[test]
fn the_right_passkey_restores_over_a_damaged_database_once_it_is_moved_out() {
    let dir = recover_subcommand::encrypted_directory_with_a_backup(false);
    let point = recover_subcommand::first_point(dir.path());
    Damage::FirstPage.inflict(dir.path());
    let restore = ["recover", "restore", "--yes", &point];

    let refused = admc(dir.path(), Some("right"), &restore);

    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success()
            && stderr.contains(
                "move it and its -wal and -journal files out of the data directory, but keep the \
                 .salt file, then try again"
            ),
        "{stderr}"
    );
    Damage::Missing.inflict(dir.path());
    let restored = admc(dir.path(), Some("right"), &restore);
    assert!(restored.status.success(), "{restored:?}");
}

#[test]
fn a_database_import_over_a_lost_one_with_only_unencrypted_backups_goes_on() {
    let dir = common::temp_dir();
    drop(Database::open(&dir.path().join("data.db"), None).unwrap());
    create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
    Damage::Missing.inflict(dir.path());
    std::fs::write(dir.path().join(".salt"), [0; 16]).unwrap();
    let copy = common::temp_dir();
    let copy = copy.path().join("copy.db");
    drop(Database::open(&copy, None).unwrap());

    let output = admc(
        dir.path(),
        Some("a-passkey"),
        &["db", "import", "--yes", copy.to_str().unwrap()],
    );

    assert!(output.status.success(), "{output:?}");
}

#[test]
fn a_database_import_after_a_damaged_full_backup_names_the_check() {
    let dir = common::temp_dir();
    drop(Database::open(&dir.path().join("data.db"), None).unwrap());
    create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
    let backups = dir.path().join("backups");
    let index = load_index(&backups.join("index.json")).unwrap();
    std::fs::write(backups.join(&index.entries[0].filename), "damaged").unwrap();
    let copy = common::temp_dir();
    let copy = copy.path().join("copy.db");
    drop(Database::open(&copy, None).unwrap());
    let import = [
        "--no-encrypt",
        "db",
        "import",
        "--yes",
        copy.to_str().unwrap(),
    ];

    let output = admc(dir.path(), None, &import);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains(&unreadable_warning(dir.path())), "{stderr}");
    let next = admc(dir.path(), None, &import);
    assert!(!String::from_utf8_lossy(&next.stderr).contains("Warning"));
}

/// What `admc` says after it took a new full backup because the last one cannot be read.
fn unreadable_warning(data_dir: &Path) -> String {
    format!(
        "Warning: a new full backup was taken, because the last one cannot be read; run `{} \
         recover verify` to see which backups are lost\n",
        cli_command(data_dir)
    )
}

/// No version of `recover` opens the backups then, so a message that names it leads nowhere.
#[test]
fn a_lost_or_damaged_database_beside_an_index_of_another_version_names_no_restore() {
    for damage in [
        Damage::Missing,
        Damage::Emptied,
        Damage::CutShort,
        Damage::FirstPage,
    ] {
        let dir = directory_with_a_pending_passkey_change(false);
        finish_the_passkey_change(dir.path(), "old");
        damage.inflict(dir.path());
        let index = dir.path().join("backups/index.json");
        for (version, code, refusal) in recover_subcommand::refusals_of_other_indexes(&index) {
            std::fs::write(&index, format!(r#"{{"version": {version}}}"#)).unwrap();
            let is_lost = matches!(damage, Damage::Missing | Damage::Emptied);
            let (code, said) = if is_lost {
                let said = format!(
                    "the database in {} is missing or empty, and {refusal}. Keep the .salt file, \
                     because no backup opens without it\n",
                    dir.path().display()
                );
                (code, said)
            } else {
                (1, format!("The backups could not be listed: {refusal}."))
            };
            let before = common::files_below(dir.path());
            for arguments in [&["-m", "hi"][..], &["search", "lighthouse"]] {
                let output = admc(dir.path(), Some("old"), arguments);

                let stderr = String::from_utf8_lossy(&output.stderr);
                assert_eq!(
                    output.status.code(),
                    Some(code),
                    "{damage:?} {arguments:?}: {stderr}"
                );
                assert!(
                    stderr.contains(&said) && !stderr.contains("recover restore"),
                    "{damage:?} {arguments:?}: {stderr}"
                );
                if is_lost {
                    let after = common::files_below(dir.path());
                    assert!(
                        after == before,
                        "{damage:?} {arguments:?}: {:?}",
                        after.keys()
                    );
                }
            }
        }
    }
}

/// Runs `admc` on the default directory below `base`, with `passkey` from an askpass program.
#[cfg(target_os = "linux")]
#[expect(clippy::unwrap_used, reason = "the test binary's own program runs")]
fn admc_in_the_default_directory(base: &Path, passkey: &str, arguments: &[&str]) -> Output {
    Command::new(client_bin())
        .args(arguments)
        .env("HOME", base)
        .env("XDG_DATA_HOME", base)
        .env("ADAMANTINE_DEV_DEFAULT_DATA_DIR", "1")
        .env(
            "ADAMANTINE_ASKPASS",
            common::askpass_script(base, &format!("printf '%s' '{passkey}'")),
        )
        .env_remove("ADAMANTINE_PASSKEY")
        .output()
        .unwrap()
}

/// Sets up the default directory below `base` with encrypted backups and neither the database nor
/// the `.salt` they were made with.
#[cfg(target_os = "linux")]
#[expect(clippy::unwrap_used, reason = "the fixture's files must be writable")]
fn default_directory_that_lost_its_salt(base: &Path) -> PathBuf {
    let data_dir = base.join(adamantine_config::DATA_DIR_NAME);
    std::fs::create_dir(&data_dir).unwrap();
    recover_subcommand::set_up_interrupted_passkey_change(&data_dir, false);
    finish_the_passkey_change(&data_dir, "old");
    Damage::Missing.inflict(&data_dir);
    std::fs::remove_file(data_dir.join(".salt")).unwrap();
    data_dir
}

#[cfg(target_os = "linux")]
#[expect(clippy::unwrap_used, reason = "the fixture's directory reads")]
fn names_in(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// A new `.salt` would hide that the old one is lost, and no passkey would fit it.
#[cfg(target_os = "linux")]
#[test]
fn a_command_that_would_start_fresh_beside_encrypted_backups_names_the_lost_salt() {
    let base = common::temp_dir();
    let data_dir = default_directory_that_lost_its_salt(base.path());
    let before = names_in(&data_dir);
    let persona = base.path().join("persona.txt");
    std::fs::write(&persona, "a keeper").unwrap();
    let said = format!(
        "Error: {} is missing, and no encrypted backup opens without it",
        data_dir.join(".salt").display()
    );
    let in_default =
        |arguments: &[&str]| admc_in_the_default_directory(base.path(), "old", arguments);

    for arguments in [
        &["import", "--type", "persona", persona.to_str().unwrap()][..],
        &["edit", "character", "keeper"],
        &["db", "sql", "--write", "SELECT 1;"],
        &["db", "sql", "SELECT 1;"],
        &["search", "lighthouse"],
    ] {
        for output in [
            in_default(arguments),
            admc(&data_dir, Some("old"), arguments),
        ] {
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{arguments:?}: {stderr}");
            assert!(stderr.contains(&said), "{arguments:?}: {stderr}");
            assert_eq!(names_in(&data_dir), before, "{arguments:?}");
        }
    }
    let listed = in_default(&["recover", "list"]);
    assert!(listed.status.success(), "{listed:?}");
}

/// No file says that a backup is encrypted: another version may start a full backup in another way.
#[cfg(target_os = "linux")]
#[test]
fn a_command_that_would_start_fresh_beside_an_index_of_another_version_is_refused_for_it() {
    let base = common::temp_dir();
    let data_dir = default_directory_that_lost_its_salt(base.path());
    let backups = data_dir.join("backups");
    for backup in std::fs::read_dir(&backups).unwrap() {
        std::fs::write(backup.unwrap().path(), "of another form").unwrap();
    }
    let index = backups.join("index.json");
    let copy = base.path().join("copy.db");
    drop(Database::open(&copy, None).unwrap());
    let persona = base.path().join("persona.txt");
    std::fs::write(&persona, "a keeper").unwrap();
    for (version, code, refusal) in recover_subcommand::refusals_of_other_indexes(&index) {
        std::fs::write(&index, format!(r#"{{"version": {version}}}"#)).unwrap();
        let before = common::files_below(&data_dir);
        for arguments in [
            &["import", "--type", "persona", persona.to_str().unwrap()][..],
            &["db", "import", "--yes", copy.to_str().unwrap()],
            &["search", "lighthouse"],
        ] {
            for output in [
                admc_in_the_default_directory(base.path(), "old", arguments),
                admc(&data_dir, Some("old"), arguments),
            ] {
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(
                    stderr.ends_with(&format!("{refusal}\n")),
                    "{arguments:?}: {stderr}"
                );
                assert_eq!(output.status.code(), Some(code), "{arguments:?}: {stderr}");
                assert!(common::files_below(&data_dir) == before, "{arguments:?}");
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_database_import_without_the_salt_of_encrypted_backups_names_the_salt_and_creates_none() {
    let base = common::temp_dir();
    let data_dir = default_directory_that_lost_its_salt(base.path());
    let before = names_in(&data_dir);
    let salt = data_dir.join(".salt");
    let copy = base.path().join("copy.db");
    drop(Database::open(&copy, None).unwrap());
    let import = ["db", "import", "--yes", copy.to_str().unwrap()];
    let said = format!(
        "{} is missing, and no encrypted backup opens without it, whatever the passkey; put it \
         back from a copy of the data directory, then try again. If you have no copy of the .salt \
         file, import into an empty directory instead",
        salt.display()
    );

    for output in [
        admc_in_the_default_directory(base.path(), "old", &import),
        admc(&data_dir, Some("old"), &import),
    ] {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(&said), "{stderr}");
        assert_eq!(names_in(&data_dir), before);
    }
}

/// Backs up a new database in `data_dir`, encrypted with a new `.salt` or not, then loses both
/// files. The backups that are there stay.
#[expect(clippy::unwrap_used, reason = "the fixture's files must be writable")]
fn back_up_and_lose_a_database(data_dir: &Path, encrypted: bool) {
    let keys = encrypted.then(|| common::key_set(data_dir, "old"));
    let database = data_dir.join("data.db");
    Database::open(&database, keys.as_ref().map(|keys| keys.db_key()))
        .unwrap()
        .insert_session(
            "chat",
            &common::linear_session(vec![common::user_msg(CHAT)]),
            None,
        )
        .unwrap();
    create_snapshot(data_dir, keys.as_ref(), &BackupConfig::default()).unwrap();
    std::fs::remove_file(database).unwrap();
    if encrypted {
        std::fs::remove_file(data_dir.join(".salt")).unwrap();
    }
}

#[test]
fn a_lost_salt_names_commands_that_bring_back_a_backup_that_is_not_encrypted() {
    for newest_is_encrypted in [false, true] {
        let dir = common::temp_dir();
        for encrypted in [!newest_is_encrypted, newest_is_encrypted] {
            back_up_and_lose_a_database(dir.path(), encrypted);
        }
        let copy = common::temp_dir();
        let copy = copy.path().join("copy.db");
        drop(Database::open(&copy, None).unwrap());
        let search = ["--no-encrypt", "search", "lighthouse"];
        let import = ["db", "import", "--yes", copy.to_str().unwrap()];

        let refused = admc(dir.path(), None, &search);
        let refused_import = admc(dir.path(), None, &import);

        let stderr = String::from_utf8_lossy(&refused.stderr);
        let named: Vec<&str> = stderr.split('`').skip(1).step_by(2).collect();
        let [list, restore] = named[..] else {
            panic!("no way back is named: {stderr}");
        };
        let import_stderr = String::from_utf8_lossy(&refused_import.stderr);
        let own_advice = import_stderr.find("import into an empty directory");
        assert!(own_advice.is_some(), "{import_stderr}");
        for command in [list, restore] {
            let position = import_stderr.find(command);
            assert!(
                position.is_some() && position < own_advice,
                "{import_stderr}"
            );
        }

        let home = common::temp_dir();
        let listed = shell(home.path(), list).output().unwrap();
        let listed = String::from_utf8_lossy(&listed.stdout);
        let id = listed
            .lines()
            .find(|row| row.split_whitespace().any(|cell| cell == "no"))
            .and_then(|row| row.split_whitespace().next())
            .expect("a point that is not encrypted is listed");
        let restored = shell(home.path(), &restore.replace("<id>", id))
            .output()
            .unwrap();
        assert!(restored.status.success(), "{restored:?}");
        let found = admc(dir.path(), None, &search);
        let stdout = String::from_utf8_lossy(&found.stdout);
        assert!(stdout.contains("lighthouse"), "{found:?}");
        let listed = shell(home.path(), list).output().unwrap();
        assert!(listed.status.success(), "the same command goes on working");
    }
}

/// Nothing there says whether the passkey is mistyped, and it would become that of a new database. A
/// copy says itself what the database is to hold.
#[cfg(target_os = "linux")]
#[test]
fn a_default_directory_with_a_salt_and_no_backup_files_takes_only_a_database_import() {
    let base = common::temp_dir();
    let data_dir = base.path().join(adamantine_config::DATA_DIR_NAME);
    std::fs::create_dir_all(data_dir.join("backups")).unwrap();
    std::fs::write(data_dir.join(".salt"), [0; 16]).unwrap();
    std::fs::write(data_dir.join("backups/notes.txt"), "").unwrap();
    save_index(&data_dir.join("backups/index.json"), &BackupIndex::new()).unwrap();
    let persona = base.path().join("persona.txt");
    std::fs::write(&persona, "a keeper").unwrap();
    let copy = base.path().join("copy.db");
    drop(Database::open(&copy, None).unwrap());
    let database = data_dir.join("data.db");
    let in_default =
        |arguments: &[&str]| admc_in_the_default_directory(base.path(), "a-passkey", arguments);

    for damage in [None, Some(Damage::Emptied)] {
        if let Some(damage) = damage {
            damage.inflict(&data_dir);
        }
        for arguments in [
            &["import", "--type", "persona", persona.to_str().unwrap()][..],
            &["search", "lighthouse"],
        ] {
            let output = in_default(arguments);

            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{arguments:?}: {stderr}");
            assert!(
                stderr.contains("To start fresh, use another, empty data directory"),
                "{arguments:?}: {stderr}"
            );
            assert!(
                std::fs::read(&database).unwrap_or_default().is_empty(),
                "{arguments:?}"
            );
        }
    }

    let imported = in_default(&["db", "import", "--yes", copy.to_str().unwrap()]);
    assert!(imported.status.success(), "{imported:?}");
}

/// A kill as the first `.salt` is written leaves it empty.
#[cfg(target_os = "linux")]
#[test]
fn an_import_beside_an_unfinished_salt_names_the_way_on() {
    let base = common::temp_dir();
    let data_dir = base.path().join(adamantine_config::DATA_DIR_NAME);
    std::fs::create_dir(&data_dir).unwrap();
    std::fs::write(data_dir.join(".salt"), "").unwrap();
    let copy = base.path().join("copy.db");
    drop(Database::open(&copy, None).unwrap());

    let output = admc_in_the_default_directory(
        base.path(),
        "a-passkey",
        &["db", "import", "--yes", copy.to_str().unwrap()],
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success()
            && stderr.contains("move it away if the directory has no data.db and no backups"),
        "{stderr}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn the_messages_lead_back_in_the_default_directory() {
    let base = common::temp_dir();
    let data_dir = base.path().join(adamantine_config::DATA_DIR_NAME);
    for damage in [Damage::Missing, Damage::FirstPage] {
        std::fs::create_dir(&data_dir).unwrap();
        recover_subcommand::set_up_interrupted_passkey_change(&data_dir, true);
        damage.inflict(&data_dir);

        let transcript = follow_the_messages("admc search lighthouse", &data_dir, "new");

        assert!(!transcript.contains("--data"), "{transcript}");
        std::fs::remove_dir_all(&data_dir).unwrap();
    }
}

/// Runs `admc` on a message whose reply comes from a mock server, and returns its stderr.
#[expect(clippy::unwrap_used, reason = "a run that fails fails the test")]
async fn send_a_message(data_dir: &Path) -> String {
    let server = common::replying("Hi.").await;
    let (data_dir, api_url) = (data_dir.to_owned(), server.uri());
    let output = tokio::task::spawn_blocking(move || {
        let arguments = ["--no-encrypt", "--api-url", &api_url, "-m", "hello"];
        admc(&data_dir, None, &arguments)
    })
    .await
    .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[tokio::test]
async fn a_session_after_a_damaged_full_backup_takes_a_new_one_and_names_the_check() {
    let dir = common::temp_dir();
    let backups = dir.path().join("backups");
    send_a_message(dir.path()).await;
    let index = load_index(&backups.join("index.json")).unwrap();
    let damaged = &index.entries[0].filename;
    std::fs::write(backups.join(damaged), "damaged").unwrap();

    let stderr = send_a_message(dir.path()).await;

    assert!(stderr.contains(&unreadable_warning(dir.path())), "{stderr}");
    let verified = admc(dir.path(), None, &["--no-encrypt", "recover", "verify"]);
    let named = String::from_utf8_lossy(&verified.stderr).into_owned()
        + &String::from_utf8_lossy(&verified.stdout);
    assert!(named.contains(&index.entries[0].id), "{named}");
    let next = send_a_message(dir.path()).await;
    assert!(!next.contains("Warning"), "{next}");
}

#[test]
fn a_restore_that_cannot_make_its_safety_copy_says_so_in_plain_words() {
    let dir = common::temp_dir();
    drop(Database::open(&dir.path().join("data.db"), None).unwrap());
    create_snapshot(dir.path(), None, &BackupConfig::default()).unwrap();
    let point = recover_subcommand::first_point(dir.path());
    let safety_copies = dir.path().join("pre_restore");
    std::fs::write(&safety_copies, "").unwrap();

    let output = admc(
        dir.path(),
        None,
        &["--no-encrypt", "recover", "restore", "--yes", &point],
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    let said = format!(
        "the folder for the safety copy could not be created: {}\n",
        safety_copies.display()
    );
    assert!(
        !output.status.success() && stderr.contains(&said),
        "{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn a_restore_over_a_database_that_cannot_be_read_names_the_way_on() {
    use std::os::unix::fs::PermissionsExt as _;

    let plaintext = common::temp_dir();
    drop(Database::open(&plaintext.path().join("data.db"), None).unwrap());
    create_snapshot(plaintext.path(), None, &BackupConfig::default()).unwrap();
    for (case, dir, passkey) in [
        ("not encrypted", plaintext, None),
        (
            "the passkey opens a backup",
            recover_subcommand::encrypted_directory_with_a_backup(true),
            Some("right"),
        ),
        (
            "the passkey opens no backup",
            recover_subcommand::encrypted_directory_with_a_backup(false),
            Some("right"),
        ),
        (
            "a passkey change is pending",
            directory_with_a_pending_passkey_change(false),
            Some("old"),
        ),
    ] {
        let point = recover_subcommand::first_point(dir.path());
        let restore = ["recover", "restore", "--yes", &point];
        let restore = match passkey {
            None => [&["--no-encrypt"], &restore[..]].concat(),
            Some(_) => restore.to_vec(),
        };
        let database = dir.path().join("data.db");
        let unreadable = std::fs::Permissions::from_mode(0o000);
        std::fs::set_permissions(&database, unreadable).unwrap();

        let refused = admc(dir.path(), passkey, &restore);

        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            !refused.status.success()
                && stderr.contains(&database.display().to_string())
                && stderr.contains(MOVE_DATABASE_OUT),
            "{case}: {stderr}"
        );
        Damage::Missing.inflict(dir.path());
        let restored = admc(dir.path(), passkey, &restore);
        assert!(restored.status.success(), "{case}: {restored:?}");
    }
}
