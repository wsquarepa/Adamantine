#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test helpers: a failed setup step should panic at its call site"
)]

use std::collections::BTreeMap;
use std::fs::Permissions;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use adamantine_core::character::{CharacterCard, CharacterId};
use adamantine_core::crypto::{DerivedKey, KeySet};
use adamantine_core::persona::PersonaFile;
use adamantine_core::persona::PersonaId;
use adamantine_core::session::{Message, MessageTree, Role, Session};
use adamantine_core::worldinfo::{Entry, WorldBook};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Create a temporary directory for a single test.
///
/// Returns a `TempDir` guard that deletes the directory when dropped.
/// All test I/O should target paths under this directory.
pub fn temp_dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("failed to create temp dir")
}

/// Every file below `dir`, by path, with its permissions and bytes.
pub fn files_below(dir: &Path) -> BTreeMap<PathBuf, (Permissions, Vec<u8>)> {
    let mut files = BTreeMap::new();
    let mut folders = vec![dir.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            let metadata = path.metadata().unwrap();
            if metadata.is_dir() {
                folders.push(path);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                files.insert(path, (metadata.permissions(), bytes));
            }
        }
    }
    files
}

/// Derive an encryption key from a fixed test passkey and a fresh salt.
///
/// Writes `root/.salt`. Callers that also need to satisfy the encrypted-mode
/// marker invariant enforced by `validate_data_dir` must create `root/data.db`
/// (typically by opening a `Database` with the returned key).
pub fn test_key(root: &Path) -> DerivedKey {
    let salt_path = root.join(".salt");
    let salt =
        adamantine_core::crypto::load_or_create_salt(&salt_path).expect("failed to create salt");
    adamantine_core::crypto::derive_key("test-passkey", &salt).expect("failed to derive key")
}

/// The keys that `passkey` gives with the salt in `root/.salt`, which is written if missing.
#[track_caller]
pub fn key_set(root: &Path, passkey: &str) -> KeySet {
    let salt = adamantine_core::crypto::load_or_create_salt(&root.join(".salt"))
        .expect("failed to create salt");
    adamantine_core::crypto::derive_key_set(zeroize::Zeroizing::new(passkey.into()), &salt)
        .expect("failed to derive keys")
}

/// Build a user message.
pub fn user_msg(content: &str) -> Message {
    Message::new(Role::User, content.to_string())
}

/// Build a `Session` with a linear chain of messages (no branching).
///
/// Messages are pushed sequentially so each is a child of the previous.
pub fn linear_session(messages: Vec<Message>) -> Session {
    let mut tree = MessageTree::new();
    for m in messages {
        let parent = tree.head();
        tree.push(parent, m);
    }
    Session {
        tree,
        worldbooks: Vec::new(),
        persona: None,
        scenario: None,
        characters: Vec::new(),
        chat_mode: adamantine_core::group_chat::ChatMode::default(),
        author_note: None,
    }
}

/// Build a minimal `CharacterCard` with only a name and description.
pub fn simple_character(name: &str, description: &str) -> CharacterCard {
    CharacterCard {
        name: name.to_string(),
        description: description.to_string(),
        creator_notes: None,
        personality: String::new(),
        scenario: String::new(),
        first_mes: String::new(),
        mes_example: String::new(),
        system_prompt: String::new(),
        post_history_instructions: String::new(),
        alternate_greetings: Vec::new(),
        author_note: None,
    }
}

/// Build a `WorldBook` with the given name and entries.
pub fn worldbook(name: &str, entries: Vec<Entry>) -> WorldBook {
    WorldBook {
        name: name.to_string(),
        entries,
    }
}

/// Build a single worldbook `Entry` with keyword triggers and content.
pub fn worldbook_entry(keys: Vec<&str>, content: &str) -> Entry {
    Entry {
        title: String::new(),
        keys: keys.into_iter().map(String::from).collect(),
        secondary_keys: Vec::new(),
        selective: false,
        content: content.to_string(),
        constant: false,
        enabled: true,
        order: 0,
        depth: 4,
        case_sensitive: false,
    }
}

/// Path to the compiled `admc` binary, resolved at compile time by Cargo.
///
/// Spawn it with `.output()`, not `.status()`, so a failing assertion can print its stderr.
pub fn client_bin() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_admc"))
}

/// `admc` on the plaintext data directory `data`, with no passkey in its environment and nothing
/// on its standard input.
pub fn plaintext_run(data: &Path) -> Command {
    let mut command = Command::new(client_bin());
    command
        .arg("-d")
        .arg(data)
        .arg("--no-encrypt")
        .env_remove("ADAMANTINE_PASSKEY")
        .env_remove("ADAMANTINE_ASKPASS")
        .stdin(Stdio::null());
    command
}

/// What [`plaintext_run`] with `args` did, whether it succeeded or not.
#[track_caller]
pub fn plaintext_output(data: &Path, args: &[&str]) -> Output {
    plaintext_run(data).args(args).output().expect("spawn admc")
}

/// [`plaintext_output`] of a run that must succeed.
#[track_caller]
pub fn plaintext_ok(data: &Path, args: &[&str]) -> Output {
    let output = plaintext_output(data, args);
    assert_success(&output);
    output
}

/// Fails the test, showing what the command printed, unless it succeeded.
#[track_caller]
pub fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "{}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Runs `command` on a blocking thread, which leaves the test's async runtime free.
pub async fn output_of(mut command: Command) -> Output {
    tokio::task::spawn_blocking(move || command.output())
        .await
        .expect("the run does not panic")
        .expect("spawn the command")
}

/// A mock completions server whose every reply is `reply`.
pub async fn replying(reply: &str) -> MockServer {
    streaming(reply, "[DONE]").await
}

/// A server whose every completion streams `reply` and then the event `ending`.
pub async fn streaming(reply: &str, ending: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            "data: {}\n\ndata: {ending}\n\n",
            serde_json::json!({ "choices": [{ "text": reply }] })
        )))
        .mount(&server)
        .await;
    server
}

/// The prompt of every completion request `server` received, in order.
pub async fn completion_prompts(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .expect("the server records its requests")
        .iter()
        .filter(|request| request.url.path() == "/completions")
        .map(|request| {
            let body: serde_json::Value =
                serde_json::from_slice(&request.body).expect("a request body in JSON");
            body["prompt"].as_str().expect("a prompt").to_owned()
        })
        .collect()
}

/// The role and text of every message on the current branch of the session `id`, stored in the
/// plaintext data directory `data`.
#[track_caller]
pub fn stored_branch(data: &Path, id: &str) -> Vec<(Role, String)> {
    let db = adamantine_storage::db::Database::open_for_reading(&data.join("data.db"), None)
        .expect("open the database");
    db.load_session(id)
        .expect("load the session")
        .tree
        .branch_path()
        .into_iter()
        .map(|message| (message.role, message.content.clone()))
        .collect()
}

/// The path of the file `name` in `tests/fixtures`.
pub fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[cfg(unix)]
pub use adamantine_config::test_support::executable_script;

/// [`executable_script`] named `askpass`, for use as `ADAMANTINE_ASKPASS`.
#[cfg(unix)]
#[track_caller]
pub fn askpass_script(dir: &Path, body: &str) -> std::path::PathBuf {
    executable_script(dir, "askpass", body)
}

/// Runs `command` at a terminal and types each of `answers`, which name the text to wait for first.
/// Returns the exit code and everything the terminal showed. Panics, after killing the command, when
/// it prints nothing for half a minute, as it does at a question without an answer.
#[cfg(target_os = "linux")]
pub fn answer_at_terminal(
    mut command: std::process::Command,
    answers: &[(&str, &str)],
) -> (Option<i32>, String) {
    use rustix::pty::{OpenptFlags, grantpt, ioctl_tiocgptpeer, openpt, unlockpt};
    use std::io::{Read as _, Write as _};

    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
    let controller = openpt(flags).expect("open a pseudoterminal");
    grantpt(&controller).expect("grant the pseudoterminal");
    unlockpt(&controller).expect("unlock the pseudoterminal");
    let terminal = ioctl_tiocgptpeer(&controller, flags).expect("open the terminal");
    let mut child = command
        .env("TERM", "xterm")
        .stdin(terminal.try_clone().unwrap())
        .stdout(terminal.try_clone().unwrap())
        .stderr(terminal)
        .spawn()
        .expect("spawn the command");
    // The terminal ends when its last copy is closed, and `command` holds some.
    drop(command);

    let mut keyboard = std::fs::File::from(controller);
    let mut screen = keyboard.try_clone().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buffer = [0; 4096];
        while let Ok(read @ 1..) = screen.read(&mut buffer) {
            if sender.send(buffer[..read].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut shown = Vec::new();
    let mut answered = 0;
    let mut answers = answers.iter().peekable();
    loop {
        match receiver.recv_timeout(std::time::Duration::from_secs(30)) {
            Ok(bytes) => shown.extend(bytes),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                child.kill().expect("kill the command");
                child.wait().expect("collect the command");
                panic!("still running: {}", String::from_utf8_lossy(&shown));
            }
        }
        if let Some((_, answer)) = answers
            .next_if(|(question, _)| String::from_utf8_lossy(&shown[answered..]).contains(question))
        {
            answered = shown.len();
            keyboard.write_all(answer.as_bytes()).unwrap();
        }
    }
    let code = child.wait().expect("collect the command").code();
    (code, String::from_utf8_lossy(&shown).into_owned())
}

/// Seed a fresh plain-text database with the given (display_name, role, content) rows.
///
/// Opens `Database` first to run migrations, drops it, then inserts rows via a raw
/// `rusqlite::Connection` (which is callable from outside the `adamantine-cli` crate).
/// Returns the `TempDir` guard; callers must keep it alive for the duration of the test.
pub fn seed_search_db(rows: &[(&str, &str, &str)]) -> tempfile::TempDir {
    let dir = temp_dir();
    let db_path = dir.path().join("data.db");
    {
        let _db = adamantine_storage::db::Database::open(&db_path, None).expect("open plain db");
    }
    let conn = rusqlite::Connection::open(&db_path).expect("open conn");
    let mut session_ids: std::collections::BTreeMap<String, i64> =
        std::collections::BTreeMap::new();
    for (display, role, content) in rows {
        let session_id = format!("sess-{display}");
        let display_owned = (*display).to_owned();
        if !session_ids.contains_key(&display_owned) {
            conn.execute(
                "INSERT INTO sessions (id, display_name, created_at, updated_at) \
                 VALUES (?1, ?2, 'now', 'now')",
                rusqlite::params![session_id, display],
            )
            .expect("insert session");
            session_ids.insert(display_owned.clone(), 0);
        }
        let next_id = session_ids.get_mut(&display_owned).unwrap();
        conn.execute(
            "INSERT INTO messages \
             (id, session_id, parent_id, preferred_child_id, role, content, timestamp) \
             VALUES (?1, ?2, NULL, NULL, ?3, ?4, '2026-01-01T00:00:00Z')",
            rusqlite::params![*next_id, session_id, role, content],
        )
        .expect("insert message");
        *next_id += 1;
    }
    dir
}

/// Opens (and migrates) a plaintext database at `db_path` and inserts one persona named
/// `alice`, so subcommand tests have a row to dump, restore, or list. Returns its id.
pub fn seed_persona_db(db_path: &Path) -> PersonaId {
    let db = adamantine_storage::db::Database::open(db_path, None).expect("open plain db");
    db.insert_persona(&PersonaFile {
        name: "alice".to_owned(),
        persona: "curious".to_owned(),
    })
    .expect("insert alice")
}

/// The id of the live card in `db` named `name` in any case.
pub fn character_named(db: &adamantine_storage::db::Database, name: &str) -> CharacterId {
    db.find_character(name)
        .unwrap()
        .unwrap_or_else(|| panic!("no character is named {name:?}"))
        .0
}

/// The id of the persona in `db` named `name` in any case.
pub fn persona_named(db: &adamantine_storage::db::Database, name: &str) -> PersonaId {
    db.find_persona(name)
        .unwrap()
        .unwrap_or_else(|| panic!("no persona is named {name:?}"))
        .0
}

/// Import a character card (minimal JSON) into `data_dir` using the CLI binary.
///
/// Creates a temporary JSON file named `{stem}.json` whose card is named `name`, spawns the
/// `import` subcommand, and asserts that it succeeds.
#[track_caller]
pub fn import_card(data_dir: &std::path::Path, stem: &str, name: &str) {
    let tmp = temp_dir();
    let card_path = tmp.path().join(format!("{stem}.json"));
    let json = format!(
        r#"{{"name":"{name}","description":"","personality":"","scenario":"","first_mes":"","mes_example":""}}"#
    );
    std::fs::write(&card_path, json).unwrap();
    plaintext_ok(data_dir, &["import", card_path.to_str().unwrap()]);
}

/// Import a persona (plain-text file) into `data_dir` using the CLI binary.
///
/// Creates a temporary `.txt` file named `{name}.txt`, spawns `import --type persona`, and
/// asserts success, which stores a persona named `name`. The persona text is minimal; only the
/// name matters for CLI validation tests.
#[track_caller]
pub fn import_persona(data_dir: &std::path::Path, name: &str) {
    let tmp = temp_dir();
    let persona_path = tmp.path().join(format!("{name}.txt"));
    std::fs::write(&persona_path, format!("Name: {name}\nA test persona.\n")).unwrap();
    let path = persona_path.to_str().unwrap();
    plaintext_ok(data_dir, &["import", "--type", "persona", path]);
}
