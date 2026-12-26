use crate::common;

use adamantine_app::sessions;
use adamantine_core::group_chat::CharacterAttachment;
use adamantine_core::session::Session;

#[test]
fn session_metadata_loads_without_interface_state() {
    let dir = common::temp_dir();
    let mut db = adamantine_storage::db::Database::open(&dir.path().join("data.db"), None).unwrap();
    let mut card = common::simple_character("Alice", "An adventurer.");
    card.author_note = Some(adamantine_core::author_note::AuthorNote {
        text: "Stay in character.".to_owned(),
        depth: 4,
    });
    let alice = db.insert_character(&card).unwrap();
    let me = db
        .insert_persona(&adamantine_core::persona::PersonaFile {
            name: "Player".to_owned(),
            persona: "A traveller.".to_owned(),
        })
        .unwrap();
    let session = Session {
        characters: vec![CharacterAttachment::new(alice)],
        persona: Some(me),
        ..common::linear_session(vec![common::user_msg("hello")])
    };
    db.insert_session("metadata", &session, None).unwrap();
    let persona = sessions::load_active_persona(&session, &db)
        .unwrap()
        .unwrap();
    assert_eq!(persona.name, "Player");
    assert_eq!(persona.persona, "A traveller.");
    assert!(
        sessions::load_active_card_author_note(&session, &db)
            .unwrap()
            .is_some()
    );
}
