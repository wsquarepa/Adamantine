//! Session metadata and group state.

use adamantine_core::character::CharacterId;
use adamantine_core::group_chat::{Candidates, Round, speaker_candidates};
use adamantine_core::persona::{PersonaFile, PersonaId};
use adamantine_core::session::Session;
use adamantine_storage::DbError;
use adamantine_storage::db::Database;
use adamantine_storage::error::optional;

/// What is known of who speaks next in a group, before the speaker mode chooses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum NextSpeaker {
    /// The mode chooses nobody: it is Directed, no member is eligible, or the session is no group.
    #[default]
    Nobody,
    /// It draws one of several members who are equally likely.
    Drawn,
    /// This member is more likely than every other, and certain when the mode draws nobody.
    Likely(CharacterId),
}

/// Who speaks next in `session` when a turn chain starts, as far as that can be told.
pub fn next_speaker(session: &Session) -> NextSpeaker {
    match candidates(session) {
        None => NextSpeaker::Nobody,
        Some(candidates) => candidates.favourite().map_or(NextSpeaker::Drawn, |likely| {
            NextSpeaker::Likely(likely.clone())
        }),
    }
}

/// The member whose prompt stands for the next turn of the group `session` before its speaker is
/// chosen, as [`Candidates::likely`] gives it. `None` where [`next_speaker`] says nobody speaks.
pub(crate) fn likely_next_speaker(session: &Session) -> Option<CharacterId> {
    candidates(session).map(|candidates| candidates.likely().clone())
}

/// The members of the group `session` its speaker mode may choose when a turn chain starts.
fn candidates(session: &Session) -> Option<Candidates> {
    if !session.is_group() {
        return None;
    }
    speaker_candidates(
        &session.characters,
        session.chat_mode,
        &Round::new(),
        &session.tree.branch_path(),
    )
}

/// The persona `id`, including a deleted persona with only its name, or `None` if missing. A persona
/// that exists but cannot be read is the error.
pub(crate) fn load_active_persona(
    id: Option<&PersonaId>,
    db: &Database,
) -> Result<Option<PersonaFile>, DbError> {
    match id {
        Some(id) => {
            optional(db.resolve_persona(id)).map(|resolved| resolved.map(|(persona, _)| persona))
        }
        None => Ok(None),
    }
}
