//! Author's notes: per-session and per-character-card instruction blocks
//! injected into the prompt at a configurable depth. Owns the `AuthorNote`
//! type, the depths a note can have, and the `inject_author_notes` function
//! that inserts both notes into a message vec before the API call.

use std::cmp::Reverse;

use crate::session::{Message, Role};
use serde::de::{Error as _, Unexpected};
use serde::{Deserialize, Deserializer, Serialize};

pub const DEFAULT_DEPTH: u32 = 4;

/// The largest depth an author's note can be inserted at.
pub const MAX_NOTE_DEPTH: u32 = 999;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorNote {
    pub text: String,
    /// How many messages from the end the note goes in, where 0 is above the whole history.
    /// Deserializing one deeper than [`MAX_NOTE_DEPTH`] is an error.
    #[serde(deserialize_with = "depth_in_range")]
    pub depth: u32,
}

fn depth_in_range<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let depth = u32::deserialize(deserializer)?;
    if depth > MAX_NOTE_DEPTH {
        return Err(D::Error::invalid_value(
            Unexpected::Unsigned(depth.into()),
            &format!("a depth from 0 to {MAX_NOTE_DEPTH}").as_str(),
        ));
    }
    Ok(depth)
}

impl AuthorNote {
    /// The stored note, or `None` when `text` is absent or [blank](Self::is_blank).
    pub fn from_row_parts(text: Option<String>, depth: u32) -> Option<Self> {
        text.map(|text| Self { text, depth })
            .filter(|note| !note.is_blank())
    }

    /// Whether the text is empty or only whitespace, which is no note: none is stored or sent.
    pub fn is_blank(&self) -> bool {
        self.text.trim().is_empty()
    }

    pub fn position(&self, message_count: usize) -> usize {
        let depth = self.depth as usize;
        if depth == 0 || depth >= message_count {
            0
        } else {
            message_count - depth
        }
    }
}

pub fn inject_author_notes(
    messages: &mut Vec<Message>,
    card_note: Option<&AuthorNote>,
    session_note: Option<&AuthorNote>,
) {
    let original_len = messages.len();
    let mut notes: Vec<(usize, &AuthorNote)> = [session_note, card_note]
        .into_iter()
        .flatten()
        .map(|note| (note.position(original_len), note))
        .collect();
    // From the end up, so that no insertion moves the place of the next. On a tie the stable sort
    // keeps the session's note first, which the card's then goes in above.
    notes.sort_by_key(|(position, _)| Reverse(*position));
    for (position, note) in notes {
        messages.insert(position, Message::new(Role::System, note.text.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Message, Role};

    fn user(content: &str) -> Message {
        Message {
            role: Role::User,
            content: content.to_owned(),
            timestamp: String::new(),
            thought_seconds: None,
            speaker: None,
            pre_turn_action_points: None,
        }
    }

    fn note(text: &str, depth: u32) -> AuthorNote {
        AuthorNote {
            text: text.to_owned(),
            depth,
        }
    }

    #[test]
    fn inject_no_notes_is_noop() {
        let mut messages = vec![user("a"), user("b"), user("c")];
        inject_author_notes(&mut messages, None, None);
        assert_eq!(messages.len(), 3);
    }

    #[test]
    fn inject_session_only_at_depth_2() {
        let mut messages = vec![user("a"), user("b"), user("c"), user("d")];
        let session = note("S", 2);
        inject_author_notes(&mut messages, None, Some(&session));
        assert_eq!(messages.len(), 5);
        assert_eq!(messages[2].content, "S");
        assert_eq!(messages[2].role, Role::System);
    }

    #[test]
    fn inject_card_only_at_depth_2() {
        let mut messages = vec![user("a"), user("b"), user("c"), user("d")];
        let card = note("C", 2);
        inject_author_notes(&mut messages, Some(&card), None);
        assert_eq!(messages.len(), 5);
        assert_eq!(messages[2].content, "C");
        assert_eq!(messages[2].role, Role::System);
    }

    #[test]
    fn inject_both_same_depth_session_after_card() {
        let mut messages = vec![user("a"), user("b"), user("c"), user("d")];
        let card = note("C", 2);
        let session = note("S", 2);
        inject_author_notes(&mut messages, Some(&card), Some(&session));
        assert_eq!(messages.len(), 6);
        let card_idx = messages.iter().position(|m| m.content == "C").unwrap();
        let session_idx = messages.iter().position(|m| m.content == "S").unwrap();
        assert!(
            session_idx > card_idx,
            "session must end up at a higher index than card; got card={card_idx} session={session_idx}"
        );
    }

    #[test]
    fn inject_both_different_depths_each_at_own_position() {
        let mut messages = vec![user("a"), user("b"), user("c"), user("d"), user("e")];
        let card = note("C", 4);
        let session = note("S", 1);
        inject_author_notes(&mut messages, Some(&card), Some(&session));
        let card_idx = messages.iter().position(|m| m.content == "C").unwrap();
        let session_idx = messages.iter().position(|m| m.content == "S").unwrap();
        assert_eq!(card_idx, 1, "card depth=4 against len=5 → position 1");
        assert!(
            session_idx > card_idx,
            "session at depth=1 should land further to the end than card"
        );
    }

    #[test]
    fn a_card_note_below_the_session_note_keeps_its_depth() {
        let mut messages = vec![user("a"), user("b"), user("c"), user("d"), user("e")];
        inject_author_notes(&mut messages, Some(&note("C", 1)), Some(&note("S", 4)));
        let order: Vec<&str> = messages.iter().map(|m| m.content.as_str()).collect();
        assert_eq!(order, ["a", "S", "b", "c", "d", "C", "e"]);
    }

    #[test]
    fn a_note_at_depth_0_lands_above_the_history() {
        let mut messages = vec![user("a"), user("b"), user("c")];
        let session = note("S", 0);
        inject_author_notes(&mut messages, None, Some(&session));
        assert_eq!(messages[0].content, "S");
    }

    #[test]
    fn inject_into_empty_messages_does_not_panic() {
        let mut messages: Vec<Message> = Vec::new();
        let session = note("S", 4);
        inject_author_notes(&mut messages, None, Some(&session));
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].content, "S");
    }

    #[test]
    fn from_row_parts_none_when_text_is_null() {
        assert_eq!(AuthorNote::from_row_parts(None, 4), None);
    }

    #[test]
    fn from_row_parts_none_when_text_is_whitespace() {
        assert_eq!(
            AuthorNote::from_row_parts(Some("   \t\n".to_owned()), 4),
            None
        );
    }

    #[test]
    fn from_row_parts_some_when_text_is_present() {
        let note = AuthorNote::from_row_parts(Some("steer".to_owned()), 6);
        assert_eq!(
            note,
            Some(AuthorNote {
                text: "steer".to_owned(),
                depth: 6,
            })
        );
    }

    #[test]
    fn position_zero_depth_clamps_to_zero() {
        let note = AuthorNote {
            text: "x".to_owned(),
            depth: 0,
        };
        assert_eq!(note.position(10), 0);
    }

    #[test]
    fn position_depth_equals_len_clamps_to_zero() {
        let note = AuthorNote {
            text: "x".to_owned(),
            depth: 10,
        };
        assert_eq!(note.position(10), 0);
    }

    #[test]
    fn position_depth_four_is_len_minus_four() {
        let note = AuthorNote {
            text: "x".to_owned(),
            depth: 4,
        };
        assert_eq!(note.position(10), 6);
    }
}
