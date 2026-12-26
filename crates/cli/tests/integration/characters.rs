//! Character cards keyed by UUID (ADR-0018), through the `admc` contract: name lookup at the input
//! boundaries and renaming in place.
#![expect(
    clippy::unwrap_used,
    reason = "test helpers: a failed setup step should panic at its call site"
)]

use std::path::Path;
use std::process::Command;
#[cfg(unix)]
use std::process::Output;

use adamantine_app::sessions_store::{self, NewChat};
#[cfg(unix)]
use adamantine_core::author_note::AuthorNote;
use adamantine_core::sampling::DEFAULT_SAMPLING_PRESET_ID;
use adamantine_storage::db::Database;

use crate::common;

fn plaintext_run(data: &Path) -> Command {
    let mut command = Command::new(common::client_bin());
    command
        .arg("-d")
        .arg(data)
        .arg("--no-encrypt")
        .env_remove("ADAMANTINE_PASSKEY");
    command
}

#[cfg(unix)]
fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Runs `admc edit character <name>` with `$EDITOR` running `script` on the file, whose path is
/// `$1`.
#[cfg(unix)]
fn edit_character(data: &Path, name: &str, script: &str) -> Output {
    let scripts = common::temp_dir();
    let editor = common::executable_script(scripts.path(), "editor", script);
    plaintext_run(data)
        .args(["edit", "character", name])
        .env("EDITOR", editor)
        .output()
        .unwrap()
}

/// Stores a one-character chat with the only stored card and returns its id.
fn chat_with_the_only_card(data: &Path) -> String {
    let mut db = Database::open(&data.join("data.db"), None).unwrap();
    let [(character, _)] = <[_; 1]>::try_from(db.list_characters().unwrap()).unwrap();
    sessions_store::create_chat(
        &mut db,
        &NewChat {
            character: &character,
            persona: None,
            sampling_preset: DEFAULT_SAMPLING_PRESET_ID,
        },
    )
    .unwrap()
}

/// The name on the card the session `id` is linked to.
#[cfg(unix)]
fn linked_card_name(data: &Path, id: &str) -> String {
    let db = Database::open(&data.join("data.db"), None).unwrap();
    let session = db.load_session(id).unwrap();
    db.load_character(session.character().unwrap())
        .unwrap()
        .name
}

#[cfg(unix)]
#[test]
fn renaming_a_card_with_admc_edit_keeps_its_sessions_linked() {
    let data = common::temp_dir();
    common::import_card(data.path(), "ada", "Ada");
    let session = chat_with_the_only_card(data.path());

    let edited = edit_character(
        data.path(),
        "ADA",
        r#"sed 's/"Ada"/"Ada Lovelace"/' "$1" > "$1.tmp" && mv "$1.tmp" "$1""#,
    );

    assert_success(&edited);
    assert_eq!(linked_card_name(data.path(), &session), "Ada Lovelace");
}

#[cfg(unix)]
#[test]
fn a_rename_onto_a_taken_name_is_refused_naming_that_card_and_changes_neither() {
    let data = common::temp_dir();
    common::import_card(data.path(), "ada", "Ada");
    common::import_card(data.path(), "bob", "Bob");

    let edited = edit_character(
        data.path(),
        "ada",
        r#"sed 's/"Ada"/"BOB"/' "$1" > "$1.tmp" && mv "$1.tmp" "$1""#,
    );

    assert!(!edited.status.success());
    let stderr = String::from_utf8_lossy(&edited.stderr);
    assert!(stderr.contains("\"Bob\""), "stderr: {stderr}");
    let db = Database::open(&data.path().join("data.db"), None).unwrap();
    let names: Vec<String> = db
        .list_characters()
        .unwrap()
        .into_iter()
        .map(|(_, name)| name)
        .collect();
    assert_eq!(names, ["Ada", "Bob"]);
}

#[cfg(unix)]
#[test]
fn an_edit_stores_an_authors_note_no_deeper_than_the_character_editor_takes() {
    let data = common::temp_dir();
    let db = Database::open(&data.path().join("data.db"), None).unwrap();
    let mut card = common::simple_character("Ada", "A mathematician.");
    card.author_note = Some(AuthorNote {
        text: "Stay in scene.".to_owned(),
        depth: 4,
    });
    let ada = db.insert_character(&card).unwrap();
    let edit_depth = |depth: u32| {
        let script = format!(
            r#"sed 's/"depth": [0-9]*/"depth": {depth}/' "$1" > "$1.tmp" && mv "$1.tmp" "$1""#
        );
        edit_character(data.path(), "Ada", &script)
    };

    assert_success(&edit_depth(999));
    let refused = edit_depth(1000);

    let stored = db.load_character(&ada).unwrap().author_note.unwrap();
    assert_eq!(stored.depth, 999);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("a depth from 0 to 999"), "stderr: {stderr}");
}

#[test]
fn continuing_a_chat_whose_character_was_deleted_is_refused_naming_it() {
    let data = common::temp_dir();
    common::import_card(data.path(), "ada", "Ada");
    let session = chat_with_the_only_card(data.path());
    let mut db = Database::open(&data.path().join("data.db"), None).unwrap();
    let ada = common::character_named(&db, "Ada");
    db.delete_character(&ada).unwrap();
    drop(db);

    let output = plaintext_run(data.path())
        .args(["--continue", &session, "-m", "Are you there?"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(
            "this session's character \"Ada\" was deleted; pass another card with -c/--character \
             and -p/--persona to continue it as a new session"
        ),
        "stderr: {stderr}"
    );
    let db = Database::open(&data.path().join("data.db"), None).unwrap();
    assert_eq!(db.load_session(&session).unwrap().tree.node_count(), 0);
}
