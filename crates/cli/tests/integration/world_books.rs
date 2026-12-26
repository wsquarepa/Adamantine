//! Subprocess tests for World books keyed by UUID: the turn prompt's book loading and entry
//! injection, `admc edit worldbook` and `admc import` of a World book.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers: a failed setup step should panic at its call site"
)]

use crate::common;

use std::path::Path;
use std::process::{Command, Output};

use adamantine_core::group_chat::CharacterAttachment;
use adamantine_core::persona::PersonaFile;
use adamantine_core::session::{Message, Role, Session};
use adamantine_core::worldinfo::WorldBook;
use adamantine_storage::db::Database;
use common::client_bin;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SESSION: &str = "existing";
const MIDDLE_EARTH_LORE: &str = "The Shire lies in the north-west.";

/// Stores a session `SESSION` led by a character and attaching the World books `attached`.
fn seed_session(db: &mut Database, attached: Vec<Uuid>) {
    let guide_id = db
        .insert_character(&common::simple_character("Guide", ""))
        .unwrap();
    store_session(
        db,
        Session {
            characters: vec![CharacterAttachment::new(guide_id.clone())],
            worldbooks: attached,
            ..Session::default()
        },
        "Welcome.",
    );
}

/// Stores `session` as `SESSION`, opened by the assistant message `greeting`.
fn store_session(db: &mut Database, mut session: Session, greeting: &str) {
    session
        .tree
        .push(None, Message::new(Role::Assistant, greeting.to_owned()));
    db.insert_session(SESSION, &session, None).unwrap();
}

fn middle_earth() -> WorldBook {
    common::worldbook(
        "Middle Earth",
        vec![common::worldbook_entry(vec!["shire"], MIDDLE_EARTH_LORE)],
    )
}

fn plaintext_run(data: &Path) -> Command {
    let mut command = Command::new(client_bin());
    command
        .arg("-d")
        .arg(data)
        .arg("--no-encrypt")
        .env_remove("ADAMANTINE_PASSKEY");
    command
}

/// Continues the seeded session with "tell me of the shire" against a mock server, writing the
/// debug log to `log`. Returns the run's output and the prompt the server received.
async fn continue_session(data: &Path, log: &Path) -> (Output, String) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "data: {\"choices\":[{\"text\":\"reply-marker\"}]}\n\ndata: [DONE]\n\n",
        ))
        .mount(&server)
        .await;
    let mut command = plaintext_run(data);
    command
        .arg("--debug")
        .arg(log)
        .args(["--continue", SESSION, "--api-url", &server.uri()])
        .args(["-m", "tell me of the shire"])
        .stdin(std::process::Stdio::null());
    let output = tokio::task::spawn_blocking(move || command.output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let requests = server.received_requests().await.unwrap();
    let request = requests
        .iter()
        .find(|request| request.url.path() == "/completions")
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    (output, body["prompt"].as_str().unwrap().to_owned())
}

/// The lines of the debug log at `log` that carry `event`.
fn log_lines(log: &Path, event: &str) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap()
        .lines()
        .filter(|line| line.contains(event))
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn a_global_uuid_with_no_book_is_skipped_with_a_warning_and_the_turn_still_sends() {
    let dir = common::temp_dir();
    let mut db = Database::open(&dir.path().join("data.db"), None).unwrap();
    let book = db.insert_worldbook(&middle_earth()).unwrap();
    seed_session(&mut db, vec![book]);
    drop(db);
    let missing = Uuid::new_v4();
    std::fs::write(
        dir.path().join("config.toml"),
        format!("worldbooks = [\"{missing}\"]\n"),
    )
    .unwrap();
    let log = dir.path().join("debug.log");

    let (_, prompt) = continue_session(dir.path(), &log).await;

    assert!(prompt.contains(MIDDLE_EARTH_LORE), "{prompt}");
    let skipped = log_lines(&log, "worldbook.missing");
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(
        skipped[0].contains("WARN") && skipped[0].contains(&missing.to_string()),
        "{skipped:?}"
    );
}

#[tokio::test]
async fn names_in_the_config_give_the_defaults_with_one_warning_each_and_stay_in_the_file() {
    let dir = common::temp_dir();
    let mut db = Database::open(&dir.path().join("data.db"), None).unwrap();
    db.insert_worldbook(&middle_earth()).unwrap();
    seed_session(&mut db, Vec::new());
    drop(db);
    let config = dir.path().join("config.toml");
    let named = "instruct_preset = \"ChatML\"\nworldbooks = [\"Middle Earth\"]\n\
                 default_persona = \"ada\"\n";
    std::fs::write(&config, named).unwrap();
    let log = dir.path().join("debug.log");

    let (output, prompt) = continue_session(dir.path(), &log).await;

    assert!(prompt.contains("[INST]"), "{prompt}");
    assert!(!prompt.contains(MIDDLE_EARTH_LORE), "{prompt}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let unknown_preset = "Warning: the preset \"ChatML\" named by instruct_preset";
    assert_eq!(stderr.matches(unknown_preset).count(), 1, "{stderr}");
    for (event, name) in [
        ("worldbook.unresolved_name", "Middle Earth"),
        ("config.unresolved_default_persona", "ada"),
    ] {
        let warned = log_lines(&log, event);
        assert_eq!(warned.len(), 1, "{event}: {warned:?}");
        assert!(
            warned[0].contains("WARN") && warned[0].contains(name),
            "{warned:?}"
        );
    }
    assert_eq!(std::fs::read_to_string(&config).unwrap(), named);
}

/// Runs `admc edit worldbook <name>` with `$EDITOR` running `script` on the file, with the file's
/// path as `$1` and `capture` as `$CAPTURE`.
#[cfg(unix)]
fn edit_worldbook(data: &Path, name: &str, script: &str, capture: &Path) -> Output {
    let scripts = common::temp_dir();
    let editor = common::executable_script(scripts.path(), "editor", script);
    plaintext_run(data)
        .args(["edit", "worldbook", name])
        .env("EDITOR", editor)
        .env("CAPTURE", capture)
        .output()
        .unwrap()
}

/// The JSON `admc edit worldbook <name>` hands the editor, which saves it unchanged.
#[cfg(unix)]
fn edited_json(data: &Path, name: &str) -> serde_json::Value {
    let capture = data.join("captured.json");
    let output = edit_worldbook(data, name, r#"cp "$1" "$CAPTURE""#, &capture);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(&std::fs::read_to_string(capture).unwrap()).unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn editing_a_book_found_in_any_capitalisation_renames_it_under_the_same_uuid() {
    let dir = common::temp_dir();
    let mut db = Database::open(&dir.path().join("data.db"), None).unwrap();
    let book = db.insert_worldbook(&middle_earth()).unwrap();
    seed_session(&mut db, vec![book]);
    drop(db);

    let output = edit_worldbook(
        dir.path(),
        "MIDDLE earth",
        r#"sed 's/"Middle Earth"/"Arda"/' "$1" > "$1.tmp" && mv "$1.tmp" "$1""#,
        &dir.path().join("unused"),
    );

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = edited_json(dir.path(), "arda");
    assert_eq!(json["name"], "Arda");
    assert!(json.get("id").is_none(), "{json}");
    let (_, prompt) = continue_session(dir.path(), &dir.path().join("debug.log")).await;
    assert!(prompt.contains(MIDDLE_EARTH_LORE), "{prompt}");
}

#[cfg(unix)]
#[test]
fn a_rename_onto_a_taken_name_is_refused_and_leaves_both_books_unchanged() {
    let dir = common::temp_dir();
    let db = Database::open(&dir.path().join("data.db"), None).unwrap();
    db.insert_worldbook(&middle_earth()).unwrap();
    db.insert_worldbook(&common::worldbook("Arda", Vec::new()))
        .unwrap();
    drop(db);
    let before = (
        edited_json(dir.path(), "Middle Earth"),
        edited_json(dir.path(), "Arda"),
    );

    let output = edit_worldbook(
        dir.path(),
        "middle earth",
        r#"sed 's/"Middle Earth"/"ARDA"/' "$1" > "$1.tmp" && mv "$1.tmp" "$1""#,
        &dir.path().join("unused"),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "stderr: {stderr}");
    assert!(
        stderr.contains("a World book named \"ARDA\" already exists"),
        "stderr: {stderr}"
    );
    let after = (
        edited_json(dir.path(), "Middle Earth"),
        edited_json(dir.path(), "Arda"),
    );
    assert_eq!(after, before);
}

#[cfg(unix)]
fn import(data: &Path, file: &Path) -> Output {
    plaintext_run(data)
        .arg("import")
        .arg(file)
        .output()
        .unwrap()
}

#[cfg(unix)]
#[test]
fn importing_a_book_whose_name_is_taken_in_another_case_fails() {
    let dir = common::temp_dir();
    let data = dir.path().join("data");
    let first = dir.path().join("first.json");
    let second = dir.path().join("second.json");
    std::fs::write(
        &first,
        r#"{"name": "Lore", "entries": {"0": {"key": ["k"], "content": "first"}}}"#,
    )
    .unwrap();
    std::fs::write(
        &second,
        r#"{"name": "LORE", "entries": {"0": {"key": ["k"], "content": "second"}}}"#,
    )
    .unwrap();

    let stored = import(&data, &first);
    let refused = import(&data, &second);

    assert!(
        stored.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&stored.stderr)
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "stderr: {stderr}");
    assert!(
        stderr.contains("a World book named \"Lore\" already exists"),
        "stderr: {stderr}"
    );
    let json = edited_json(&data, "lore");
    assert_eq!(json["name"], "Lore");
    assert_eq!(json["entries"][0]["content"], "first");
}

const NAMED_LORE: &str = "{{char}} knows that {{user}} loves the shire.";
const NAMED_LORE_TITLE: &str = "Who loves the Shire";

/// A book whose one entry, titled [`NAMED_LORE_TITLE`], injects [`NAMED_LORE`] on "shire".
fn named_lore_book() -> WorldBook {
    let mut entry = common::worldbook_entry(vec!["shire"], NAMED_LORE);
    entry.title = NAMED_LORE_TITLE.to_owned();
    common::worldbook("Named", vec![entry])
}

#[tokio::test]
async fn a_session_with_no_card_gets_its_entries_with_the_names_left_raw() {
    let dir = common::temp_dir();
    let mut db = Database::open(&dir.path().join("data.db"), None).unwrap();
    let book = db.insert_worldbook(&named_lore_book()).unwrap();
    store_session(
        &mut db,
        Session {
            worldbooks: vec![book],
            ..Session::default()
        },
        "Hello, {{user}}.",
    );
    drop(db);

    let (_, prompt) = continue_session(dir.path(), &dir.path().join("debug.log")).await;

    assert!(prompt.contains(NAMED_LORE), "{prompt}");
    assert!(prompt.contains("Hello, {{user}}."), "{prompt}");
    assert!(!prompt.contains(NAMED_LORE_TITLE), "{prompt}");
}

#[tokio::test]
async fn a_session_with_a_card_fills_its_entries_with_the_names_of_the_rest_of_the_prompt() {
    let dir = common::temp_dir();
    let mut db = Database::open(&dir.path().join("data.db"), None).unwrap();
    let book = db.insert_worldbook(&named_lore_book()).unwrap();
    let guide_id = db
        .insert_character(&common::simple_character("Gandalf", ""))
        .unwrap();
    let frodo_persona_id = db
        .insert_persona(&PersonaFile {
            name: "Frodo".to_owned(),
            persona: String::new(),
        })
        .unwrap();
    store_session(
        &mut db,
        Session {
            characters: vec![CharacterAttachment::new(guide_id.clone())],
            persona: Some(frodo_persona_id.clone()),
            worldbooks: vec![book],
            ..Session::default()
        },
        "I am {{char}}; welcome, {{user}}.",
    );
    drop(db);

    let (_, prompt) = continue_session(dir.path(), &dir.path().join("debug.log")).await;

    assert!(prompt.contains("I am Gandalf; welcome, Frodo."), "{prompt}");
    assert!(
        prompt.contains("Gandalf knows that Frodo loves the shire."),
        "{prompt}"
    );
    assert!(!prompt.contains(NAMED_LORE_TITLE), "{prompt}");
}

/// A SillyTavern World book using each legacy spelling of a field once: `key` and `keys`,
/// `keysecondary` and `secondary_keys`, `caseSensitive` and `case_sensitive`, and `enabled` and
/// `disable` both ways.
#[cfg(unix)]
const LEGACY_BOOK: &str = r#"{
  "name": "Legacy",
  "scan_depth": 6,
  "entries": {
    "0": {"comment": "Dragons", "key": ["dragon"], "keysecondary": ["fire"],
          "selective": true, "caseSensitive": true, "enabled": true,
          "content": "Dragons breathe fire.", "order": 1},
    "1": {"comment": "Elves", "keys": ["elf"], "secondary_keys": ["wood"],
          "case_sensitive": true, "disable": false,
          "content": "Elves live long.", "order": 2, "depth": 2},
    "2": {"comment": "Off by enabled", "keys": ["x"], "enabled": false,
          "content": "hidden", "order": 3},
    "3": {"comment": "Off by disable", "keys": ["y"], "disable": true,
          "content": "hidden", "order": 4},
    "4": {"keys": ["z"], "content": "Untitled.", "order": 5}
  }
}"#;

#[cfg(unix)]
#[test]
fn a_legacy_import_names_its_entries_by_their_comments() {
    let dir = common::temp_dir();
    let data = dir.path().join("data");
    let file = dir.path().join("legacy.json");
    std::fs::write(&file, LEGACY_BOOK).unwrap();

    let output = import(&data, &file);

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        edited_json(&data, "Legacy")["entries"],
        serde_json::json!([
            {"title": "Dragons", "keys": ["dragon"], "secondary_keys": ["fire"],
             "selective": true, "content": "Dragons breathe fire.", "constant": false,
             "enabled": true, "order": 1, "depth": 6, "case_sensitive": true},
            {"title": "Elves", "keys": ["elf"], "secondary_keys": ["wood"],
             "selective": false, "content": "Elves live long.", "constant": false,
             "enabled": true, "order": 2, "depth": 2, "case_sensitive": true},
            {"title": "", "keys": ["z"], "secondary_keys": [],
             "selective": false, "content": "Untitled.", "constant": false,
             "enabled": true, "order": 5, "depth": 6, "case_sensitive": false}
        ])
    );
}

#[cfg(unix)]
#[test]
fn a_normalized_import_without_titles_has_empty_titles() {
    let dir = common::temp_dir();
    let data = dir.path().join("data");
    let file = dir.path().join("plain.json");
    std::fs::write(
        &file,
        r#"{"name": "Plain", "entries": [
            {"keys": ["k"], "secondary_keys": [], "selective": false, "content": "c",
             "constant": false, "enabled": false, "order": 3, "depth": 4,
             "case_sensitive": false}
        ]}"#,
    )
    .unwrap();

    let output = import(&data, &file);

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = edited_json(&data, "Plain");
    assert_eq!(json["entries"][0]["title"], "");
    assert_eq!(json["entries"][0]["enabled"], false);
}
