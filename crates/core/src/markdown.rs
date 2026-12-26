//! How a message's Markdown is read, the same for all that shows, lists or exports it.

use std::ops::Range;
use std::panic::catch_unwind;

use markdown::mdast::Node;
use markdown::{ParseOptions, to_mdast};
use thiserror::Error;

/// Why a text has no syntax tree. It never holds any of the text.
#[derive(Debug, Error)]
pub enum MarkdownError {
    #[error("the Markdown parser refused the text by its rule {rule}")]
    Refused { rule: String },
    #[error("the Markdown parser panicked on the text")]
    Panicked,
}

/// The syntax tree of `text`, read as GitHub's Markdown with block math, which is what the
/// desktop app's toolkit draws.
///
/// Errors when the parser refuses the text or panics on it, which markdown-rs does on some input.
/// The panic hook still runs, and a slicing panic's message quotes the text.
pub fn parse(text: &str) -> Result<Node, MarkdownError> {
    let parsed = catch_unwind(|| {
        let mut options = ParseOptions::gfm();
        options.constructs.math_flow = true;
        to_mdast(text, &options)
    });
    match parsed {
        Ok(Ok(root)) => Ok(root),
        Ok(Err(message)) => Err(MarkdownError::Refused {
            rule: *message.rule_id,
        }),
        Err(_) => Err(MarkdownError::Panicked),
    }
}

/// The bytes of the parsed text that `node` was read from.
pub fn source_of(node: &Node) -> Option<Range<usize>> {
    node.position()
        .map(|position| position.start.offset..position.end.offset)
}
