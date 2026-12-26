//! The text of a user message as it is sent: `@<path>` tokens that name one of the message's
//! own attachments become `[basename]`. What is stored is never changed.

use std::path::Path;

use super::parse::{FileReference, file_reference_ranges};

/// `body` with every `@<path>` token whose basename is in `attached`, the basenames of the
/// message's own file snapshots, replaced by `[basename]`. Every other `@` text, including an
/// e-mail address and a `\@` with its backslash, is returned as typed.
pub fn rewrite_user_message(body: &str, attached: &[String]) -> String {
    let mut out = String::with_capacity(body.len());
    let mut cursor = 0;
    for token in file_reference_ranges(body) {
        let basename = token_basename(&token);
        if attached.iter().any(|name| name == basename) {
            out.push_str(&body[cursor..token.start]);
            out.push_str(&format!("[{basename}]"));
            cursor = token.end;
        }
    }
    out.push_str(&body[cursor..]);
    out
}

/// The final component of the token's path, or the whole path when it has none.
fn token_basename(reference: &FileReference) -> &str {
    let raw_path = reference.path();
    Path::new(raw_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(raw_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn a_message_with_no_attachments_is_sent_as_typed() {
        assert_eq!(
            rewrite_user_message("read @notes.md and @/tmp/a.md", &[]),
            "read @notes.md and @/tmp/a.md"
        );
    }

    #[test]
    fn a_token_naming_an_attached_file_becomes_its_basename() {
        assert_eq!(
            rewrite_user_message(
                "summarise @./src/notes.md then @/home/alice/plan.md",
                &names(&["notes.md", "plan.md"])
            ),
            "summarise [notes.md] then [plan.md]"
        );
    }

    #[test]
    fn only_tokens_whose_basename_is_attached_are_rewritten() {
        assert_eq!(
            rewrite_user_message("cmp @a.md with @b.md", &names(&["a.md"])),
            "cmp [a.md] with @b.md"
        );
    }

    #[test]
    fn email_addresses_and_escaped_tokens_are_sent_as_typed() {
        assert_eq!(
            rewrite_user_message("mail me@notes.md about \\@notes.md", &names(&["notes.md"])),
            "mail me@notes.md about \\@notes.md"
        );
    }

    #[test]
    fn the_stdin_token_becomes_stdin_when_stdin_is_attached() {
        assert_eq!(
            rewrite_user_message("summarise @stdin", &names(&["stdin"])),
            "summarise [stdin]"
        );
    }

    #[test]
    fn tokens_across_lines_are_rewritten_in_place() {
        assert_eq!(
            rewrite_user_message("start\n@a.md\nmid @b.md end", &names(&["a.md", "b.md"])),
            "start\n[a.md]\nmid [b.md] end"
        );
    }

    #[test]
    fn a_quoted_token_becomes_its_basename_without_quotes() {
        assert_eq!(
            rewrite_user_message(
                r#"read @"/home/alice/My Docs/Lecture 29.pdf" now"#,
                &names(&["Lecture 29.pdf"])
            ),
            "read [Lecture 29.pdf] now"
        );
    }
}
