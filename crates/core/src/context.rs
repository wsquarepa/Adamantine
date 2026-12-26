//! Which messages of a branch are sent to the model: those from its last Summary on, less the
//! oldest ones that do not fit.

use crate::session::{Message, Role};

/// How many of the first rows of a branch, whose roles are `roles`, lie above its last Summary:
/// the rows that stay on screen and in an export but are no longer sent to the model. Zero when
/// there is no Summary.
pub fn condensed_count(
    mut roles: impl ExactSizeIterator<Item = Role> + DoubleEndedIterator,
) -> usize {
    roles.rposition(|role| role == Role::Summary).unwrap_or(0)
}

/// The messages of a branch that are sent to the model: `messages` from its last Summary on, that
/// Summary included, or all of them when there is none.
pub fn summary_aware_path<'a>(messages: &'a [&'a Message]) -> &'a [&'a Message] {
    let kept = &messages[condensed_count(messages.iter().map(|m| m.role))..];
    tracing::debug!(
        input_message_count = messages.len(),
        kept_after_boundary = kept.len(),
        "context.summary_boundary",
    );
    kept
}

/// Returns a copy of `messages` with the `k` oldest non-`Summary` messages removed.
/// `Role::Summary` rows are never droppable.
pub fn drop_oldest_non_summary<'a>(messages: &[&'a Message], k: usize) -> Vec<&'a Message> {
    let mut dropped = 0usize;
    messages
        .iter()
        .filter(|m| {
            if m.role == Role::Summary || dropped >= k {
                true
            } else {
                dropped += 1;
                false
            }
        })
        .copied()
        .collect()
}

/// Counts the droppable (non-Summary) messages in a path.
pub fn droppable_count(messages: &[&Message]) -> usize {
    messages.iter().filter(|m| m.role != Role::Summary).count()
}

#[cfg(test)]
mod tests {
    use Role::{Assistant, Summary, User};

    use super::*;

    fn user_msg(content: &str) -> Message {
        Message::new(Role::User, content.to_owned())
    }

    fn assistant_msg(content: &str) -> Message {
        Message::new(Role::Assistant, content.to_owned())
    }

    #[test]
    fn condensed_count_is_the_rows_above_the_last_summary() {
        assert_eq!(condensed_count([User, Assistant].into_iter()), 0);
        assert_eq!(condensed_count([Summary, User].into_iter()), 0);
        assert_eq!(
            condensed_count([User, Summary, User, Summary, User].into_iter()),
            3
        );
    }

    #[test]
    fn drop_oldest_non_summary_drops_k_from_front() {
        let a = user_msg("one");
        let b = assistant_msg("two");
        let c = user_msg("three");
        let refs: Vec<&_> = vec![&a, &b, &c];

        let result = drop_oldest_non_summary(&refs, 1);
        assert_eq!(result.len(), 2);
        assert!(std::ptr::eq(result[0], &b));
        assert!(std::ptr::eq(result[1], &c));
    }

    #[test]
    fn drop_oldest_non_summary_preserves_summary_rows() {
        let summary = Message::new(Role::Summary, "prior summary".to_owned());
        let a = user_msg("one");
        let b = assistant_msg("two");
        let refs: Vec<&_> = vec![&summary, &a, &b];

        let result = drop_oldest_non_summary(&refs, 2);
        assert_eq!(result.len(), 1);
        assert!(std::ptr::eq(result[0], &summary));
    }

    #[test]
    fn drop_oldest_non_summary_saturates_at_message_count() {
        let a = user_msg("one");
        let refs: Vec<&_> = vec![&a];
        let result = drop_oldest_non_summary(&refs, 5);
        assert!(result.is_empty());
    }

    #[test]
    fn summary_aware_path_starts_from_last_summary() {
        let a = user_msg("pre1");
        let b = user_msg("pre2");
        let summary = Message::new(Role::Summary, "mid".to_owned());
        let c = user_msg("post");
        let refs: Vec<&_> = vec![&a, &b, &summary, &c];
        let result = summary_aware_path(&refs);
        assert_eq!(result.len(), 2);
        assert!(std::ptr::eq(result[0], &summary));
    }

    #[test]
    fn droppable_count_skips_summary() {
        let a = user_msg("pre1");
        let summary = Message::new(Role::Summary, "mid".to_owned());
        let c = user_msg("post");
        let refs: Vec<&_> = vec![&a, &summary, &c];
        assert_eq!(droppable_count(&refs), 2);
    }
}
