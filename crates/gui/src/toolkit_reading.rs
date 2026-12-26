//! What the toolkit reads in the Markdown it is handed, which has to stay shallow for its stack.
//!
//! gpui-base 1.1 also reads inline math, which cannot be turned off, and reads a text that grew
//! from its last block on. Marks can nest in either reading that do not in the tree of the whole
//! text without that math. A toolkit bump must compare this module and `markdown.rs` with how the
//! new release reads Markdown, or a hostile text can overflow the stack and end the app.

use std::collections::{BTreeMap, BTreeSet};

use adamantine_core::markdown::{MAX_NESTING, MarkdownError, parse_with, source_of};
use markdown::ParseOptions;
use markdown::mdast::Node;

use crate::markdown::{element_name, levels};

/// The syntax tree that gpui-base 1.1 draws `markdown` from when it reads nothing else with it.
///
/// Errors as [`parse_with`] does, but counts the levels that HTML adds as well. The toolkit shows a
/// text as plain when the error is another than [`MarkdownError::TooDeep`].
pub(crate) fn read(markdown: &str) -> Result<Node, MarkdownError> {
    let mut options = ParseOptions::gfm();
    options.constructs.math_text = true;
    options.constructs.math_flow = true;
    let mut root = parse_with(markdown, &options)?;
    let blocks: Vec<_> = (root.children_mut().into_iter().flatten())
        .filter_map(|block| {
            let fits = read_as_drawn(block, markdown).is_ok() && levels(block) <= MAX_NESTING;
            (!fits).then(|| source_of(block)).flatten()
        })
        .collect();
    if blocks.is_empty() {
        Ok(root)
    } else {
        Err(MarkdownError::TooDeep { blocks })
    }
}

/// Changes the parsed `node` as the toolkit does before it draws it: inline math becomes the
/// Markdown between its dollar signs, and a tag's name ends at its first hyphen.
///
/// Errors when the Markdown between two dollar signs nests too deep.
fn read_as_drawn(node: &mut Node, markdown: &str) -> Result<(), MarkdownError> {
    if let Node::Html(html) = node {
        if element_name(&html.value).is_some_and(|name| name.contains('-')) {
            html.value = html.value.replacen('-', " ", 1);
        }
        return Ok(());
    }
    let Some(children) = node.children_mut() else {
        return Ok(());
    };
    for child in std::mem::take(children) {
        let mut drawn = prose_of_math(&child, markdown)?.unwrap_or_else(|| vec![child]);
        for node in &mut drawn {
            read_as_drawn(node, markdown)?;
        }
        children.append(&mut drawn);
    }
    Ok(())
}

/// What the toolkit draws in place of `node`: `None` when that is the node itself.
fn prose_of_math(node: &Node, markdown: &str) -> Result<Option<Vec<Node>>, MarkdownError> {
    let Node::InlineMath(_) = node else {
        return Ok(None);
    };
    let Some(source) = source_of(node) else {
        return Ok(None);
    };
    let mut root = match parse_with(&markdown[source], &ParseOptions::gfm()) {
        Ok(root) => root,
        Err(error @ MarkdownError::TooDeep { .. }) => return Err(error),
        // The toolkit then draws the text between the dollar signs.
        Err(MarkdownError::Refused { .. } | MarkdownError::Panicked) => return Ok(None),
    };
    Ok(match root.children_mut().map(Vec::as_mut_slice) {
        Some([Node::Paragraph(paragraph)]) => Some(std::mem::take(&mut paragraph.children)),
        _ => None,
    })
}

/// Where the last block of `markdown` starts, from which the toolkit reads on once the text has
/// grown. `None` when a block nests too deep for the toolkit to read it at all.
fn last_block_start(markdown: &str) -> Option<usize> {
    match read(markdown) {
        Ok(root) => {
            let last = root.children().and_then(|blocks| blocks.last());
            Some(
                last.and_then(source_of)
                    .map_or(markdown.len(), |block| block.start),
            )
        }
        Err(MarkdownError::TooDeep { .. }) => None,
        // The toolkit shows the text as one plain paragraph.
        Err(MarkdownError::Refused { .. } | MarkdownError::Panicked) => Some(0),
    }
}

/// The Markdown a text view was handed last, and what the toolkit read to draw it.
///
/// The toolkit extends what it drew when the text it is handed begins with the former one, and
/// replaces it otherwise.
#[derive(Default)]
pub(crate) struct HandedMarkdown {
    markdown: String,
    /// Where the last block of the text that the toolkit holds may start, from which it reads on,
    /// and how many bytes the longest text has in which it starts there. The toolkit reads in the
    /// background, so it can hold an earlier text, which `markdown` begins with. Empty until a text
    /// that replaced another is first extended, as most never are.
    last_blocks: BTreeMap<usize, usize>,
    /// How many bytes the text had that last replaced another. Until the toolkit is known to have
    /// read more, it may read that text and what was added to it since as one.
    replacement_len: usize,
}

impl HandedMarkdown {
    pub(crate) fn as_str(&self) -> &str {
        &self.markdown
    }

    /// Takes the place of the former text and returns what to hand the toolkit for `markdown`, in
    /// which no block nests too deep when it is read from its start. `read` is how many bytes the
    /// toolkit is known to have read since it was last handed a text that replaced another.
    ///
    /// When a block would nest too deep read from the last one on, a blank line is put before the
    /// text, so that the toolkit replaces what it drew instead of extending it.
    pub(crate) fn hand(&mut self, mut markdown: String, read: usize) -> &str {
        self.last_blocks.retain(|_, len| *len >= read);
        let extends = !self.markdown.is_empty() && markdown.starts_with(&self.markdown);
        // The toolkit also reads a text whole that defines a footnote from its last block on.
        let may_be_read_whole = read <= self.replacement_len || markdown.contains("[^");
        let extended = extends
            .then(|| self.last_blocks_once_extended(&markdown, may_be_read_whole))
            .flatten();
        self.last_blocks = extended.unwrap_or_else(|| {
            if extends {
                markdown.insert(0, '\n');
            }
            self.replacement_len = markdown.len();
            BTreeMap::new()
        });
        self.markdown = markdown;
        &self.markdown
    }

    /// `last_blocks` once the toolkit is handed `markdown`, which begins with the former text.
    /// `None` when a block nests too deep where the toolkit may read on, or in the whole text if
    /// `may_be_read_whole`.
    fn last_blocks_once_extended(
        &self,
        markdown: &str,
        may_be_read_whole: bool,
    ) -> Option<BTreeMap<usize, usize>> {
        let mut last_blocks = self.last_blocks.clone();
        if self.markdown.len() == self.replacement_len {
            last_blocks.insert(last_block_start(&self.markdown)?, self.replacement_len);
        }
        let starts: BTreeSet<_> = (last_blocks.keys().copied())
            .chain(may_be_read_whole.then_some(0))
            .collect();
        for start in starts {
            let last_block = start + last_block_start(&markdown[start..])?;
            last_blocks.insert(last_block, markdown.len());
        }
        Some(last_blocks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_stands_between_dollar_signs_is_read_on_its_own() {
        const LEVELS: usize = MAX_NESTING + 10;
        for (open, close) in [("*a ", " b*"), ("<b-x>", "</b-x>")] {
            let nested = format!("{}y{}", open.repeat(LEVELS), close.repeat(LEVELS));
            for (text, is_shallow) in [
                (format!("` {nested} `"), true),
                (format!("$ ` $ {nested} $ ` $"), false),
                (format!("$ {nested} $"), false),
                (format!("$ ` {nested} ` $"), true),
            ] {
                assert_eq!(read(&text).is_ok(), is_shallow, "{text:?}");
            }
        }
    }

    #[test]
    fn a_reply_is_extended_as_it_grows() {
        let reply = "# One\n\nIt is $5 or $6 [here][r], `$HOME`.\n\n[r]: u\n[s]: v\n\n- *a*\n- [b][s]\n\n| a |\n| - |\n| b |\n\n```\nc\n```\n\nEnd[^n].\n\n[^n]: d";
        for read in [0, usize::MAX] {
            let mut handed = HandedMarkdown::default();
            for end in 1..=reply.len() {
                let markdown = &reply[..end];
                let read = read.min(handed.as_str().len());
                assert_eq!(handed.hand(markdown.to_owned(), read), markdown);
            }
        }
    }

    #[test]
    fn a_block_that_grows_while_the_toolkit_lags_is_read_on_from_one_place() {
        let list = "- *a*\n- b\n- c\n- `d`";
        let mut handed = HandedMarkdown::default();
        for end in 1..=list.len() {
            handed.hand(list[..end].to_owned(), 0);
        }

        assert_eq!(handed.last_blocks, BTreeMap::from([(0, list.len())]));
    }

    #[test]
    fn a_reply_that_nests_too_deep_from_its_last_block_on_replaces_what_was_drawn() {
        let nested = "[*a ][r]".repeat(60) + &"[ b*][r]".repeat(60);
        let mut handed = HandedMarkdown::default();
        handed.hand("[r]: u\n\nSee:".to_owned(), 0);
        // The toolkit may not have read this yet.
        let next = "[r]: u\n\nSee:\n\nb";
        assert_eq!(handed.hand(next.to_owned(), 0), next);

        let whole = format!("{next} {nested}");
        for end in [whole.len() - 1, whole.len()] {
            let before = handed.as_str().to_owned();
            let after = handed.hand(whole[..end].to_owned(), before.len());
            assert!(!after.starts_with(&before));
            assert_eq!(after.trim_start(), &whole[..end]);
        }
    }
}
