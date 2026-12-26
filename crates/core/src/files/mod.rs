//! File attachments: reading one file as an attachment or refusing it, the snapshot
//! `Role::System` messages that store attachments above their user message (ADR-0030), and the
//! `@<path>` tokens that name files in an `admc` message.

mod attach;
mod classify;
mod error;
mod fold;
mod parse;
mod rewrite;
mod snapshot;
mod summary;

pub use attach::{ExtractedFile, STDIN_NAME, check_message_total, extract_file, extract_stdin};
pub use error::FileError;
pub use fold::{FoldedRow, RowKind, fold_file_snapshots};
pub use parse::{FileReference, expand_path, file_reference_ranges};
pub use rewrite::rewrite_user_message;
pub use snapshot::{
    SnapshotFile, build_snapshot_body, is_snapshot, snapshot_basename, snapshot_file,
    snapshot_inner_text,
};
pub use summary::{FileSummary, FileToSummarize};

/// The BLAKE3 hash of `bytes` as lowercase hex: the key under which `file_summaries` and
/// `dismissed_template_prompts` store what belongs to a text, so another algorithm would orphan
/// their rows.
pub fn content_hash_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Extract `FileToSummarize` inputs from the file snapshots in `messages`, as [`is_snapshot`]
/// recognises them, in order. Other messages, and file snapshots with no text, are skipped.
pub fn files_to_summarize_from_messages(
    messages: &[crate::session::Message],
) -> Vec<summary::FileToSummarize> {
    messages
        .iter()
        .filter_map(|m| snapshot::snapshot_file(m.role, &m.content))
        .filter(|file| !file.text.is_empty())
        .map(|file| summary::FileToSummarize::new(file.name.to_owned(), file.text.to_owned()))
        .collect()
}

#[cfg(test)]
mod files_to_summarize_tests {
    use super::*;
    use crate::session::{Message, Role};

    #[test]
    fn extracts_one_per_snapshot_message() {
        let body_a = snapshot::build_snapshot_body("a.md", "alpha");
        let body_b = snapshot::build_snapshot_body("b.md", "beta");
        let msgs = [
            Message::new(Role::User, "hi".to_owned()),
            Message::new(Role::System, body_a.clone()),
            Message::new(Role::System, body_b.clone()),
        ];
        let out = files_to_summarize_from_messages(&msgs);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].basename, "a.md");
        assert_eq!(out[0].body, "alpha");
        assert_eq!(out[1].basename, "b.md");
        assert_eq!(out[1].body, "beta");
    }

    #[test]
    fn skips_empty_snapshot_body() {
        let body = snapshot::build_snapshot_body("empty.md", "");
        let msgs = [Message::new(Role::System, body)];
        assert!(files_to_summarize_from_messages(&msgs).is_empty());
    }
}

#[cfg(test)]
mod mod_tests {
    use super::*;

    #[test]
    fn content_hash_hex_pins_persisted_digest() {
        assert_eq!(
            content_hash_hex(b"hello world"),
            "d74981efa70a0c880b8d8c1985d075dbcbf679b99a5f9914e5aaf96b831a9e24"
        );
        assert_eq!(
            content_hash_hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }
}
