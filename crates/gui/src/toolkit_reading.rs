//! What the toolkit reads in the Markdown it is handed, which has to stay shallow for its stack.
//!
//! gpui-base 1.1 also reads inline math, which cannot be turned off. Marks can nest there that do
//! not in the tree of the text without that math.

use adamantine_core::markdown::{MAX_NESTING, MarkdownError, parse_with, source_of};
use markdown::ParseOptions;
use markdown::mdast::Node;

use crate::markdown::{element_name, levels};

/// The syntax tree that gpui-base 1.1 draws `markdown` from.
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
}
