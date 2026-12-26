//! How a message's Markdown is read, the same for all that shows, lists or exports it.

use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind};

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
    #[error("the text nests more than {MAX_NESTING} levels deep")]
    TooDeep {
        /// The bytes of each top-level block that does, in order.
        blocks: Vec<Range<usize>>,
    },
}

/// How many levels may nest in a tree from [`parse`], the top-level blocks being the first.
///
/// All that reads or drops a tree calls itself for each level, on a stack of 2 MiB, or of 1 MiB on
/// the main thread of Windows. In a debug build the desktop app's toolkit overflowed 2 MiB at 300
/// levels of lists, and at 400 of emphasis or quotes.
pub const MAX_NESTING: usize = 50;

/// The syntax tree of `text`, read as GitHub's Markdown with block math, which is what the
/// desktop app's toolkit draws.
///
/// Errors when the text nests deeper than [`MAX_NESTING`], and when the parser refuses it or panics
/// on it, which markdown-rs does on some input. The panic hook still runs, and a slicing panic's
/// message quotes the text.
pub fn parse(text: &str) -> Result<Node, MarkdownError> {
    parse_with(text, &with_block_math())
}

/// [`parse`] for a caller that reads `text` by `options` of its own.
pub fn parse_with(text: &str, options: &ParseOptions) -> Result<Node, MarkdownError> {
    let root = parse_unbounded(text, options)?;
    let blocks: Vec<_> = (root.children().into_iter().flatten())
        .filter(|block| is_too_deep(block))
        .filter_map(source_of)
        .collect();
    if blocks.is_empty() {
        return Ok(root);
    }
    take_apart(root);
    Err(MarkdownError::TooDeep { blocks })
}

/// Whether `block`, a top-level one, has more than [`MAX_NESTING`] levels.
fn is_too_deep(block: &Node) -> bool {
    let mut unread = vec![(block, 1)];
    while let Some((node, level)) = unread.pop() {
        if level > MAX_NESTING {
            return true;
        }
        let children = node.children().into_iter().flatten();
        unread.extend(children.map(|child| (child, level + 1)));
    }
    false
}

/// Drops `root` without a call for each level of it.
fn take_apart(root: Node) {
    let mut unread = vec![root];
    while let Some(mut node) = unread.pop() {
        if let Some(children) = node.children_mut() {
            unread.append(children);
        }
    }
}

/// [`parse`] for a caller that neither reads nor drops the tree by a call for each level of it: it
/// may nest as deep as `text` has marks.
pub fn parse_at_any_depth(text: &str) -> Result<Node, MarkdownError> {
    parse_unbounded(text, &with_block_math())
}

fn with_block_math() -> ParseOptions {
    let mut options = ParseOptions::gfm();
    options.constructs.math_flow = true;
    options
}

fn parse_unbounded(text: &str, options: &ParseOptions) -> Result<Node, MarkdownError> {
    match catch_unwind(AssertUnwindSafe(|| to_mdast(text, options))) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_nested_deeper_than_the_stack_could_follow_names_its_deep_blocks() {
        const LEVELS: usize = 2000;
        const STACK_BYTES: usize = 256 * 1024;
        let emphasis = format!("{}b{}", "*a ".repeat(LEVELS), " c*".repeat(LEVELS));
        let quotes = format!("{}b", "> ".repeat(LEVELS));
        let text = format!("{emphasis}\n\n*a*\n\n{quotes}");

        let parsed = std::thread::Builder::new()
            .stack_size(STACK_BYTES)
            .spawn({
                let text = text.clone();
                move || parse(&text)
            })
            .expect("the thread starts")
            .join()
            .expect("the text is read");

        let Err(MarkdownError::TooDeep { blocks }) = parsed else {
            panic!("the text is not too deep: {parsed:?}");
        };
        let blocks: Vec<_> = blocks.into_iter().map(|block| &text[block]).collect();
        assert_eq!(blocks, [&emphasis, &quotes]);
    }

    #[test]
    fn a_text_as_deep_as_is_allowed_is_read() {
        // The paragraph and its text are two more levels.
        let quotes = |levels: usize| format!("{}b", "> ".repeat(levels - 2));

        assert!(parse(&quotes(MAX_NESTING)).is_ok());
        assert!(parse(&quotes(MAX_NESTING + 1)).is_err());
    }
}
