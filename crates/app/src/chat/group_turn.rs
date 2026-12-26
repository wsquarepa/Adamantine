//! What a group turn stores: the reply of the cast member who speaks (ADR-0019).

use adamantine_core::character::CharacterId;
use adamantine_core::group_chat::ActionValueSnapshot;
use adamantine_core::session::{Message, Role};

/// The reply `body` as a group reply by `speaker` is stored: the body alone, without the name the
/// prompt opened it with, recording `speaker` and `snapshot`, the action values of the cast as
/// they stood before the turn, when there is one.
pub(crate) fn group_reply(
    speaker: &CharacterId,
    snapshot: Option<&ActionValueSnapshot>,
    body: String,
) -> Message {
    Message {
        speaker: Some(speaker.clone()),
        pre_turn_action_points: snapshot.map(ActionValueSnapshot::encode),
        ..Message::new(Role::Assistant, body)
    }
}

#[cfg(test)]
mod tests {
    use adamantine_core::character::{CharacterCard, CharacterId};
    use adamantine_core::config::{CliOverrides, Config, GroupChatConfig};
    use adamantine_core::group_chat::{ActionValueSnapshot, CharacterAttachment};
    use adamantine_core::session::{Message, Role, Session};
    use adamantine_core::worldinfo::{Entry, WorldBook};
    use adamantine_storage::db::Database;
    use wiremock::MockServer;

    use crate::chat::one_shot::{OneShotError, OneShotRequest, SaveMode, send_one_shot};
    use crate::chat::tests::{api_url, prompts_sent, replying};
    use crate::presets::PresetLibrary;
    use crate::settings::{ConnectionFlags, Environment, resolve_connection};

    const SESSION: &str = "group";

    /// The prompt of the one completion request `server` received.
    async fn request_sent(server: &MockServer) -> String {
        let mut prompts = prompts_sent(server).await;
        assert_eq!(prompts.len(), 1, "one completion request");
        prompts.remove(0)
    }

    struct Group {
        _dir: tempfile::TempDir,
        db: Database,
        alice: CharacterId,
        bob: CharacterId,
    }

    /// A stored group of Alice and Bob, whose branch is a user message naming `{{char}}` and
    /// Bob's reply to it.
    fn group() -> Group {
        let dir = tempfile::tempdir().unwrap();
        let mut db = Database::open(&dir.path().join("data.db"), None).unwrap();
        let alice = db
            .insert_character(&CharacterCard {
                name: "Alice".to_owned(),
                ..CharacterCard::default()
            })
            .unwrap();
        let bob = db
            .insert_character(&CharacterCard {
                name: "Bob".to_owned(),
                ..CharacterCard::default()
            })
            .unwrap();
        let member = |id: &CharacterId, action_value| CharacterAttachment {
            action_points: action_value,
            ..CharacterAttachment::new(id.clone())
        };
        let mut session = Session {
            characters: vec![member(&alice, 0.25), member(&bob, 0.75)],
            ..Session::default()
        };
        let asked = session.tree.push(
            None,
            Message::new(Role::User, "Hello, {{char}}.".to_owned()),
        );
        session.tree.push(
            Some(asked),
            Message {
                speaker: Some(bob.clone()),
                ..Message::new(Role::Assistant, "Grr.".to_owned())
            },
        );
        db.insert_session(SESSION, &session, None).unwrap();
        Group {
            _dir: dir,
            db,
            alice,
            bob,
        }
    }

    /// Sends a message in the stored group for Alice to answer, to `server`, with `config`'s
    /// group settings, and returns what was written to stdout.
    async fn force(
        db: &mut Database,
        server: &MockServer,
        group_chat: GroupChatConfig,
    ) -> Result<String, OneShotError> {
        let working_dir = tempfile::tempdir().unwrap();
        let config = Config {
            api_url: Some(api_url(server)),
            group_chat,
            ..Config::default()
        };
        let request = OneShotRequest {
            text: "And you, {{char}}?".to_owned(),
            stdin: None,
            working_dir: working_dir.path(),
            config: &config,
            connection: &resolve_connection(
                &config,
                &Environment::default(),
                &ConnectionFlags::default(),
            ),
            overrides: CliOverrides::default(),
            presets: &PresetLibrary::builtin(),
            continue_session: Some(SESSION),
            speaker: Some("alice"),
            save_mode: SaveMode::Database {
                id: SESSION.to_owned(),
            },
            database_key: None,
        };
        let mut stdout = Vec::new();
        send_one_shot(request, db, &mut stdout, &mut Vec::new()).await?;
        Ok(String::from_utf8(stdout).unwrap())
    }

    #[tokio::test]
    async fn world_book_keys_match_char_as_the_speaker() {
        let Group { _dir, mut db, .. } = group();
        let lore = |key: &str| Entry {
            keys: vec![key.to_owned()],
            content: format!("{key}-LORE"),
            ..Entry::blank()
        };
        let book = db
            .insert_worldbook(&WorldBook {
                name: "Names".to_owned(),
                entries: vec![lore("Alice"), lore("Bob")],
            })
            .unwrap();
        db.set_session_worldbook(SESSION, book, true).unwrap();
        let server = replying(&["Hi."]).await;

        force(&mut db, &server, GroupChatConfig::default())
            .await
            .unwrap();

        let prompt = request_sent(&server).await;
        assert!(prompt.contains("Alice-LORE"), "{prompt}");
        assert!(!prompt.contains("Bob-LORE"), "{prompt}");
    }

    #[tokio::test]
    async fn an_empty_or_whitespace_nudge_sends_none() {
        for blank in ["", " \n\t "] {
            let Group { _dir, mut db, .. } = group();
            let server = replying(&["Hi."]).await;
            let silent = GroupChatConfig {
                nudge_prompt: blank.to_owned(),
                ..GroupChatConfig::default()
            };

            force(&mut db, &server, silent).await.unwrap();

            let prompt = request_sent(&server).await;
            assert!(
                !prompt.contains("[Write the next reply"),
                "{blank:?}: {prompt}"
            );
            assert!(prompt.ends_with("Alice: "), "{blank:?}: {prompt}");
        }
    }

    #[tokio::test]
    async fn a_forced_reply_stores_its_body_speaker_and_unchanged_snapshot() {
        let Group {
            _dir,
            mut db,
            alice,
            bob,
        } = group();
        let server = replying(&["Hi ", "there."]).await;

        let printed = force(&mut db, &server, GroupChatConfig::default())
            .await
            .unwrap();

        assert_eq!(printed, "Alice: Hi there.\n");
        let session = db.load_session(SESSION).unwrap();
        let path = session.tree.branch_path();
        assert_eq!(path[path.len() - 2].content, "And you, {{char}}?");
        let reply = path[path.len() - 1];
        assert_eq!(
            (reply.role, reply.content.as_str(), reply.speaker.as_ref()),
            (Role::Assistant, "Hi there.", Some(&alice))
        );
        let snapshot =
            ActionValueSnapshot::decode(reply.pre_turn_action_points.as_deref().unwrap()).unwrap();
        assert_eq!(
            [snapshot.get(&alice), snapshot.get(&bob)],
            [Some(0.25), Some(0.75)]
        );
        let action_values: Vec<(CharacterId, f32)> = session
            .characters
            .iter()
            .map(|member| (member.id.clone(), member.action_points))
            .collect();
        assert_eq!(action_values, [(alice, 0.25), (bob, 0.75)]);
    }
}
