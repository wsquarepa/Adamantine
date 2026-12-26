//! Read-only Markdown shared by the chat, Library, and new-chat wizard.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::{Range, RangeInclusive};
use std::sync::LazyLock;

use adamantine_core::markdown::{self, MAX_NESTING, MarkdownError, source_of};
use gpui::{App, Context, Entity, Window};
use gpui_component::text::{
    InlineElement, InlineRenderContext, MarkdownExtensions, MarkdownNode, MarkdownParseContext,
    MarkdownPlugin, TextView, TextViewState, TextViewStyle, markdown_ast::Node,
};
use html5ever::ParseOpts;
use html5ever::tendril::TendrilSink;
use markup5ever_rcdom::RcDom;

use crate::code_block_header::{CodeBlockHeader, below_the_header};
use crate::line_breaks::keep_line_breaks;
use crate::links::open_link;
use crate::theme;
use crate::toolkit_reading;

// The leading element decides whether the block stays with gpui-base 1.1's HTML renderer.
// Ceiling: elements nested inside such a block are not checked against this list, so an
// unsupported one follows that renderer's rules and is not shown literally. A toolkit fallback
// that draws unsupported elements within HTML blocks as written would remove the limit.
const NATIVE_HTML_BLOCK_ELEMENTS: &[&str] = &[
    "a",
    "address",
    "article",
    "aside",
    "b",
    "blockquote",
    "body",
    "br",
    "code",
    "del",
    "details",
    "dialog",
    "div",
    "dl",
    "em",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "header",
    "hr",
    "html",
    "i",
    "img",
    "li",
    "main",
    "mark",
    "nav",
    "ol",
    "p",
    "pre",
    "s",
    "section",
    "strong",
    "summary",
    "table",
    "u",
    "ul",
];

/// The inline elements gpui-base 1.1 draws as formatting when their tags pair up, besides an `a`
/// with a target.
const TOOLKIT_INLINE_MARKS: &[&str] = &[
    "b", "code", "del", "em", "i", "ins", "kbd", "mark", "q", "s", "samp", "strike", "strong",
    "sub", "sup", "tt", "u", "var",
];

/// An inline tag that may be one of a pair of formatting marks.
struct ToolkitTag<'a> {
    closing: bool,
    /// Its name, lowercased.
    name: String,
    /// What follows its name.
    attributes: &'a str,
}

impl ToolkitTag<'_> {
    /// Whether gpui-base 1.1 draws what is between this tag and its closing one as formatting.
    fn opens_formatting(&self) -> bool {
        !self.closing && (TOOLKIT_INLINE_MARKS.contains(&self.name.as_str()) || self.opens_link())
    }

    fn opens_link(&self) -> bool {
        !self.closing && self.name == "a" && has_link_target(self.attributes)
    }
}

static EXTENSIONS: LazyLock<MarkdownExtensions> = LazyLock::new(|| {
    MarkdownExtensions::default()
        .plugin(LiteralInlineHtml)
        .block_parser(literal_html_block)
});

/// A text for [`read_only_markdown`], which tells where it drew what.
pub(crate) fn markdown_state(markdown: &str, cx: &mut Context<TextViewState>) -> TextViewState {
    TextViewState::markdown(markdown, cx).hit_testable(true)
}

/// Draws `state`, a [`markdown_state`] whose text [`prepare`] made, as read-only Markdown, with
/// `header` over each fenced code block.
pub(crate) fn read_only_markdown(
    state: &Entity<TextViewState>,
    header: CodeBlockHeader,
    window: &Window,
    cx: &App,
) -> TextView {
    // The toolkit draws indented code and display math as code blocks too. Their spans index the
    // source of the parse being drawn, which can trail the text the owner holds.
    let drawn = state.read(cx).rendered_text();
    let view = TextView::new(state)
        .markdown_extensions(EXTENSIONS.clone())
        .style(TextViewStyle::default().code_block(below_the_header()))
        .code_block_actions(move |block, window, cx| {
            header.render(
                block
                    .span
                    .map(|span| span.start)
                    .filter(|&start| is_fenced_code_at(drawn.source(), start)),
                block.lang(),
                block.code(),
                window,
                cx,
            )
        });
    theme::focus_ring(
        view,
        window.last_input_was_keyboard() && state.read(cx).focus_handle().is_focused(window),
        cx,
    )
    .on_link_click(open_link)
}

/// A code block of rendered markdown, as the toolkit draws it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodeBlockSource {
    /// Where the block starts in the markdown.
    pub(crate) start: usize,
    /// The language on its fence, as written.
    pub(crate) lang: Option<String>,
    /// The code between its fences, without the indentation of a list item or block quote it
    /// is in.
    pub(crate) code: String,
}

/// The fenced code blocks of `markdown`, in order. Empty for markdown that cannot be parsed.
pub(crate) fn code_blocks(markdown: &str) -> Vec<CodeBlockSource> {
    let mut blocks = Vec::new();
    if let Some(root) = parse(markdown) {
        collect_code_blocks(markdown, &root, &mut blocks);
    }
    blocks
}

fn collect_code_blocks(markdown: &str, node: &Node, blocks: &mut Vec<CodeBlockSource>) {
    match node {
        Node::Code(code) => {
            if let Some(position) = &code.position
                && is_fenced_code_at(markdown, position.start.offset)
            {
                blocks.push(CodeBlockSource {
                    start: position.start.offset,
                    lang: code.lang.clone(),
                    code: code.value.clone(),
                });
            }
        }
        _ => {
            for child in node.children().into_iter().flatten() {
                collect_code_blocks(markdown, child, blocks);
            }
        }
    }
}

/// A part of markdown that is drawn as Tab stops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TabStops {
    /// Where it stands in the markdown, if that is known.
    pub(crate) source: Option<Range<usize>>,
    /// How many Tab stops it may be drawn as.
    pub(crate) count: RangeInclusive<usize>,
}

/// Links of which neither the number nor the places are known.
const UNKNOWN_LINKS: TabStops = TabStops {
    source: None,
    count: 0..=usize::MAX,
};

/// What is drawn as Tab stops in rendered `markdown`, in the order it is drawn: links, and fenced
/// code blocks for their Copy buttons. Empty for markdown that cannot be parsed.
pub(crate) fn tab_stops(markdown: &str) -> Vec<TabStops> {
    let mut stops = Vec::new();
    if let Some(root) = parse(markdown) {
        collect_tab_stops(markdown, &root, None, &mut stops);
        // The footnotes are drawn after all else, each with links back to its marks.
        if holds(&root, &|node| matches!(node, Node::FootnoteDefinition(_))) {
            stops.push(UNKNOWN_LINKS);
        }
    }
    stops
}

/// Collects the Tab stops of `node`. For one within a line of text, `in_pieces` tells whether the
/// toolkit draws that text in pieces, with a Tab stop for each piece of a link: one starts at each
/// new line, and where words turn into code. In any other text a link has one for each line that it
/// has in `markdown`.
fn collect_tab_stops(
    markdown: &str,
    node: &Node,
    in_pieces: Option<bool>,
    stops: &mut Vec<TabStops>,
) {
    let count = match node {
        Node::Link(_) | Node::LinkReference(_) => {
            let least = least_pieces(children_of(node));
            let most = if in_pieces == Some(true) {
                usize::MAX
            } else {
                least
            };
            // The toolkit lets no key reach a link that is only a picture.
            (least > 0).then_some(least..=most)
        }
        Node::FootnoteReference(_) => Some(1..=1),
        Node::Code(code) => (code.position.as_ref())
            .is_some_and(|position| is_fenced_code_at(markdown, position.start.offset))
            .then_some(1..=1),
        Node::Html(html) => {
            if in_pieces.is_none() && !is_drawn_literally(&html.value) {
                stops.push(UNKNOWN_LINKS);
            }
            None
        }
        Node::FootnoteDefinition(_) => None,
        _ => {
            let in_pieces = match node {
                Node::Paragraph(_) | Node::Heading(_) | Node::TableCell(_) => {
                    Some(holds(node, &breaks_into_pieces))
                }
                _ => in_pieces,
            };
            let children = children_of(node);
            // The toolkit draws each HTML block on its own, so tags in two of them make no link.
            let link_ends = match in_pieces {
                Some(_) => closing_tags(children, |tag| tag.opens_link()),
                None => vec![None; children.len()],
            };
            let mut index = 0;
            while let Some(child) = children.get(index) {
                if let Some(close) = link_ends[index] {
                    stops.push(TabStops {
                        source: source_of(child)
                            .zip(source_of(&children[close]))
                            .map(|(open, close)| open.start..close.end),
                        count: least_pieces(&children[index + 1..close])..=usize::MAX,
                    });
                    index = close;
                } else {
                    collect_tab_stops(markdown, child, in_pieces, stops);
                }
                index += 1;
            }
            None
        }
    };
    stops.extend(count.map(|count| TabStops {
        source: source_of(node),
        count,
    }));
}

fn children_of(node: &Node) -> &[Node] {
    node.children().map_or(&[], Vec::as_slice)
}

/// Whether a text that holds `node` is drawn in pieces.
fn breaks_into_pieces(node: &Node) -> bool {
    matches!(
        node,
        Node::InlineCode(_)
            | Node::Image(_)
            | Node::ImageReference(_)
            | Node::FootnoteReference(_)
            | Node::Html(_)
    )
}

/// Whether `is_it` is true of `node` or of anything in it.
fn holds(node: &Node, is_it: &dyn Fn(&Node) -> bool) -> bool {
    is_it(node) || (node.children().into_iter().flatten()).any(|child| holds(child, is_it))
}

/// How many pieces the text of a link, `text`, is drawn in at least, which is when none of its
/// lines is wrapped.
fn least_pieces(text: &[Node]) -> usize {
    /// Counts on from `pieces`. `in_code` tells of the last one, unless it has ended.
    fn count(node: &Node, pieces: &mut usize, in_code: &mut Option<bool>) {
        let (text, is_code) = match node {
            Node::Text(text) => (&text.value, false),
            Node::InlineCode(code) => (&code.value, true),
            Node::Image(_) | Node::ImageReference(_) | Node::Break(_) => {
                *in_code = None;
                return;
            }
            _ => {
                for child in node.children().into_iter().flatten() {
                    count(child, pieces, in_code);
                }
                return;
            }
        };
        if !text.trim().is_empty() && *in_code != Some(is_code) {
            *pieces += 1;
            *in_code = Some(is_code);
        }
    }
    let mut pieces = 0;
    let mut in_code = None;
    for node in text {
        count(node, &mut pieces, &mut in_code);
    }
    pieces
}

/// Whether the code block that starts at byte `start` of `markdown` is fenced, by backticks or
/// tildes. A fence's block starts at the fence, past any indentation, while indented code starts
/// with its indentation and display math with `$$`. `false` for a `start` outside `markdown`.
fn is_fenced_code_at(markdown: &str, start: usize) -> bool {
    markdown
        .get(start..)
        .is_some_and(|block| block.starts_with("```") || block.starts_with("~~~"))
}

/// Markdown that renders as `text` exactly, every ASCII punctuation character escaped so that
/// none of it is read as markup.
pub(crate) fn literal_markdown(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len() * 2);
    for ch in text.chars() {
        if ch.is_ascii_punctuation() {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

/// The syntax tree of `text`, as [`markdown::parse`] reads it. `None` when it cannot be parsed,
/// which is logged.
pub(crate) fn parse(text: &str) -> Option<Node> {
    markdown::parse(text)
        .inspect_err(|error| tracing::warn!(%error, "markdown.parse"))
        .ok()
}

/// How many times [`prepare`] reads a text to find the blocks that nest too deep. Showing one as
/// written can make another nest too deep, so a text can be made to need a reading for each block.
const MAX_READINGS: usize = 4;

/// A message's text as the markdown renderer is handed it.
pub(crate) struct PreparedMarkdown {
    /// The text with its single newlines kept as line breaks (see [`keep_line_breaks`]).
    pub(crate) markdown: String,
    /// Whether the text has a table anywhere in it, written as markdown or as HTML, which needs
    /// the whole width of the message's column. `false` for text that cannot be parsed.
    pub(crate) has_table: bool,
}

/// Prepares `text` for the renderer. An inline tag that is shown as written is escaped into
/// ordinary text, which wraps in a narrow column where the toolkit would shrink a kept tag to fit.
///
/// The toolkit calls itself for each level that blocks, marks and tags nest, and a stack that
/// overflows ends the app. So a top-level block that nests deeper than [`MAX_NESTING`] is shown as
/// written, whether it does so in `text` or only in what the toolkit reads for it. When there are
/// more such blocks than [`MAX_READINGS`] find, all of `text` is shown as written.
pub(crate) fn prepare(text: &str) -> PreparedMarkdown {
    let mut shown = Cow::Borrowed(text);
    // Without a deep block's link definitions, marks in another block may pair up and nest deeper.
    for _ in 0..MAX_READINGS {
        match prepare_shallow(&shown) {
            Ok(prepared) => return prepared,
            Err(blocks) => shown = Cow::Owned(with_blocks_as_written(&shown, &blocks)),
        }
    }
    let written = with_blocks_as_written(text, std::slice::from_ref(&(0..text.len())));
    PreparedMarkdown {
        markdown: keep_line_breaks(&written, parse(&written).as_ref(), &[]).into_owned(),
        has_table: false,
    }
}

/// [`prepare`] for a text in which no block nests too deep. Errors with the bytes of each top-level
/// block of `text` that does, in order.
fn prepare_shallow(text: &str) -> Result<PreparedMarkdown, Vec<Range<usize>>> {
    let (root, literal) = match read_shallow(text) {
        Ok(read) => Some(read),
        Err(MarkdownError::TooDeep { blocks }) => return Err(blocks),
        Err(error) => {
            tracing::warn!(%error, "markdown.parse");
            None
        }
    }
    .unzip();
    let markdown = keep_line_breaks(text, root.as_ref(), literal.as_deref().unwrap_or_default());
    // The toolkit reads other marks than this did only where there is math, or where a blank
    // line written as `\r\r\n` came out as the one line ending `\r\n`.
    if (markdown.contains('$') || text.contains('\r'))
        && let Err(MarkdownError::TooDeep { blocks }) = toolkit_reading::read(&markdown)
    {
        return Err(same_lines(text, &markdown, &blocks));
    }
    Ok(PreparedMarkdown {
        markdown: markdown.into_owned(),
        has_table: root.as_ref().is_some_and(contains_table),
    })
}

/// The lines of `text` that `blocks`, bytes of `prepared` in order, stand on, as bytes of `text` in
/// order and apart. `prepared` is `text` as [`keep_line_breaks`] returns it, line for line.
fn same_lines(text: &str, prepared: &str, blocks: &[Range<usize>]) -> Vec<Range<usize>> {
    let newlines_in = |text: &str| text.matches('\n').count();
    let lines: Vec<_> = (text.split_inclusive('\n'))
        .scan(0, |end, line| {
            let start = *end;
            *end += line.len();
            Some(start..*end)
        })
        .collect();
    let mut spans: Vec<Range<usize>> = Vec::new();
    for block in blocks {
        let first = newlines_in(&prepared[..block.start]);
        let last = first + newlines_in(prepared[block.clone()].trim_end());
        // A lone carriage return parts two blocks as well, and leaves them on one of these lines.
        let start = spans
            .last()
            .map_or(0, |span| span.end)
            .max(lines[first].start);
        if start < lines[last].end {
            spans.push(start..lines[last].end);
        }
    }
    spans
}

/// The syntax tree of `text` and the spans of its inline tags that are shown as written, in order.
///
/// Errors as [`markdown::parse`] does, but counts the levels that HTML adds as well.
fn read_shallow(text: &str) -> Result<(Node, Vec<Range<usize>>), MarkdownError> {
    let root = markdown::parse(text)?;
    let mut literal = Vec::new();
    let blocks: Vec<_> = (children_of(&root).iter())
        .filter(|block| collect_literal_inline_html(block, 1, &mut literal) > MAX_NESTING)
        .filter_map(source_of)
        .collect();
    if blocks.is_empty() {
        Ok((root, literal))
    } else {
        Err(MarkdownError::TooDeep { blocks })
    }
}

/// `text` with each of `blocks`, the bytes of top-level blocks in order, made into paragraphs that
/// show it as written but for its indentation.
fn with_blocks_as_written(text: &str, blocks: &[Range<usize>]) -> String {
    let mut output = String::with_capacity(text.len() * 2);
    let mut written = 0;
    for block in blocks {
        output.push_str(&text[written..block.start]);
        output.push_str("\n\n");
        for line in text[block.clone()].lines() {
            output.push_str(&literal_markdown(line.trim()));
            output.push('\n');
        }
        output.push('\n');
        written = block.end;
    }
    output.push_str(&text[written..]);
    output
}

/// `text`, a reply still streaming in, without the line endings it stops at for now.
///
/// Only the text after a newline tells whether [`prepare`] makes it a hard break, which puts
/// spaces before it. Drawn early, the newline would leave the renderer with text that the next
/// line does not extend, so it would replace the whole reply and drop the selection in it.
pub(crate) fn without_trailing_line_endings(text: &str) -> &str {
    text.trim_end_matches(['\r', '\n'])
}

/// How many levels nest in `block`, a top-level one, those of its HTML included.
pub(crate) fn levels(block: &Node) -> usize {
    collect_literal_inline_html(block, 1, &mut Vec::new())
}

/// Adds the spans of the inline tags under `node`, which is at `level`, that are shown as written,
/// in order. Returns the deepest level under it, those of its HTML included.
fn collect_literal_inline_html(node: &Node, level: usize, spans: &mut Vec<Range<usize>>) -> usize {
    match node {
        // An HTML block is the toolkit's, or drawn as written by `literal_html_block`. The toolkit
        // reads that one's elements as well, before it is first drawn with this app's extensions.
        Node::Html(html) => level + html_levels(&html.value),
        Node::Paragraph(_) | Node::Heading(_) | Node::TableCell(_) => {
            collect_inline_html(node, level, spans)
        }
        _ => (children_of(node).iter())
            .map(|child| collect_literal_inline_html(child, level + 1, spans))
            .fold(level, usize::max),
    }
}

fn collect_inline_html(node: &Node, level: usize, spans: &mut Vec<Range<usize>>) -> usize {
    match node {
        Node::Html(html) => {
            if let Some(position) = &html.position
                && is_inline_tag_drawn_as_written(&html.value)
            {
                spans.push(position.start.offset..position.end.offset);
            }
            level
        }
        _ => collect_sibling_html(children_of(node), level, spans),
    }
}

/// Adds the spans of the tags among `siblings`, the children of a node at `level`, that are shown
/// as written, and returns the deepest level among them. A formatting mark the toolkit pairs with
/// its closing tag among the same siblings is drawn as formatting, so its two tags are left alone
/// and what is between them is a level deeper; one it cannot pair is drawn as written, as one item
/// that cannot wrap.
fn collect_sibling_html(siblings: &[Node], level: usize, spans: &mut Vec<Range<usize>>) -> usize {
    let closing = closing_tags(siblings, |tag| tag.opens_formatting());
    // Where the marks around the current sibling close, the innermost last.
    let mut ends = Vec::new();
    let mut deepest = level;
    for (index, sibling) in siblings.iter().enumerate() {
        let end = ends.last().copied().unwrap_or(siblings.len());
        if index == end {
            ends.pop();
        } else if let Some(close) = closing[index].filter(|close| *close < end) {
            ends.push(close);
        } else {
            deepest = deepest.max(collect_inline_html(sibling, level + ends.len() + 1, spans));
        }
    }
    deepest
}

/// How many levels the elements of `html` nest, read with the parser that the toolkit reads it with.
fn html_levels(html: &str) -> usize {
    let page = html5ever::parse_document(RcDom::default(), ParseOpts::default()).one(html);
    let mut deepest = 0;
    // `page` keeps the document: the first of its nodes to be dropped empties all those under it.
    let mut unread = vec![(page.document.clone(), 0)];
    while let Some((node, level)) = unread.pop() {
        deepest = deepest.max(level);
        let children = node.children.borrow();
        unread.extend(children.iter().map(|child| (child.clone(), level + 1)));
    }
    deepest
}

/// For each of `siblings` the position of the tag among them that closes it, paired as gpui-base
/// 1.1 pairs it: the first closing tag of the same name not taken by a nested one. `None` for one
/// that nothing closes, or that is no tag for which `opens` is true.
///
/// Within a pair the toolkit looks no further than its closing tag, so there a position past it
/// counts as `None`.
fn closing_tags(siblings: &[Node], opens: fn(&ToolkitTag<'_>) -> bool) -> Vec<Option<usize>> {
    let mut closing = vec![None; siblings.len()];
    let mut unclosed: HashMap<String, Vec<(usize, bool)>> = HashMap::new();
    for (index, sibling) in siblings.iter().enumerate() {
        let Some(tag) = toolkit_tag(sibling) else {
            continue;
        };
        let is_wanted = opens(&tag);
        let same_name = unclosed.entry(tag.name).or_default();
        if !tag.closing {
            same_name.push((index, is_wanted));
        } else if let Some((open, true)) = same_name.pop() {
            closing[open] = Some(index);
        }
    }
    closing
}

/// Reads `node` as gpui-base 1.1's `inline_html_tag` does, but for a name with a hyphen, which that
/// cuts at the hyphen: an element like `<code-x>` is no `code`. `None` for a node that is not an
/// inline tag, a self-closing tag, or a tag without a name.
fn toolkit_tag(node: &Node) -> Option<ToolkitTag<'_>> {
    let Node::Html(html) = node else {
        return None;
    };
    let name = element_name(&html.value)?;
    let inner = html.value.trim().strip_prefix('<')?.strip_suffix('>')?;
    if inner.ends_with('/') {
        return None;
    }
    let closing = inner.starts_with('/');
    Some(ToolkitTag {
        closing,
        name: name.to_ascii_lowercase(),
        attributes: &inner[usize::from(closing) + name.len()..],
    })
}

/// Whether `attributes`, those of an inline tag, give a link a target as gpui-base 1.1's
/// `inline_html_attr` reads them: their first `href` counts, in any case, and has to have a value.
fn has_link_target(attributes: &str) -> bool {
    let mut rest = attributes.trim_start();
    while !rest.is_empty() {
        let name_end = rest
            .find(|ch: char| ch.is_whitespace() || ch == '=')
            .unwrap_or(rest.len());
        let (name, after_name) = rest.split_at(name_end);
        let (value, after) = match after_name.trim_start().strip_prefix('=') {
            Some(value) => attribute_value(value.trim_start()),
            None => ("", after_name),
        };
        if name.eq_ignore_ascii_case("href") {
            return !value.is_empty();
        }
        rest = after.trim_start();
    }
    false
}

/// The attribute value that `text` starts with, quoted or not, and what follows it.
fn attribute_value(text: &str) -> (&str, &str) {
    for quote in ['"', '\''] {
        if let Some(quoted) = text.strip_prefix(quote) {
            return quoted.split_once(quote).unwrap_or((quoted, ""));
        }
    }
    text.split_at(text.find(char::is_whitespace).unwrap_or(text.len()))
}

/// Whether an inline `html` tag is shown as written. The toolkit draws a break or an image,
/// and hides a comment, a processing instruction or a declaration.
fn is_inline_tag_drawn_as_written(html: &str) -> bool {
    element_name(html).is_some_and(|name| {
        !(name.eq_ignore_ascii_case("br")
            || (name.eq_ignore_ascii_case("img") && !html.starts_with("</")))
    })
}

fn contains_table(node: &Node) -> bool {
    match node {
        Node::Table(_) => true,
        // Inline HTML such as a `<table>` mentioned in prose renders literally, never as a table.
        Node::Paragraph(_) | Node::Heading(_) => false,
        // The toolkit renders an HTML table as it does a markdown one.
        Node::Html(html) => !is_drawn_literally(&html.value) && has_table_element(&html.value),
        _ => node
            .children()
            .is_some_and(|children| children.iter().any(contains_table)),
    }
}

struct LiteralInlineHtml;

impl MarkdownPlugin for LiteralInlineHtml {
    fn name(&self) -> &str {
        "literal-inline-html"
    }

    fn parse(&self, node: &Node, _: &MarkdownParseContext<'_>) -> Option<MarkdownNode> {
        let Node::Html(html) = node else {
            return None;
        };
        // The toolkit has already consumed paired formatting tags, and `prepare` escapes the
        // other kept tags into text. This keeps what reaches it anyway, from text `prepare`
        // could not parse, as one item that cannot wrap.
        is_inline_tag_drawn_as_written(&html.value)
            .then(|| MarkdownNode::new(self.name(), ()).text(html.value.clone()))
    }

    fn render_inline(
        &self,
        _: &MarkdownNode,
        _: &InlineRenderContext,
        _: &mut Window,
        _: &mut App,
    ) -> Option<InlineElement> {
        None
    }
}

pub(crate) fn element_name(html: &str) -> Option<&str> {
    let tag = html.trim_start().strip_prefix('<')?;
    let name = tag
        .strip_prefix('/')
        .unwrap_or(tag)
        .split(|ch: char| ch.is_ascii_whitespace() || matches!(ch, '/' | '>'))
        .next()?;
    name.starts_with(|ch: char| ch.is_ascii_alphabetic())
        .then_some(name)
}

/// Whether an HTML block is shown as written, which its leading element decides. A block that
/// starts with a comment, a declaration or text is left to the toolkit.
fn is_drawn_literally(html: &str) -> bool {
    element_name(html).is_some_and(|name| {
        !NATIVE_HTML_BLOCK_ELEMENTS
            .iter()
            .any(|element| name.eq_ignore_ascii_case(element))
    })
}

fn literal_html_block(node: &Node, _: &MarkdownParseContext<'_>) -> Option<MarkdownNode> {
    let Node::Html(html) = node else {
        return None;
    };
    is_drawn_literally(&html.value)
        .then(|| MarkdownNode::new("literal-html-block", ()).text(html.value.clone()))
}

/// Whether `html` has the start tag of a `table` element outside comments and attribute values,
/// where comments are read as the toolkit's HTML parser reads them.
///
/// Ceiling: this reads tags only, so a `<table>` inside the raw text of a nested `script`,
/// `style` or `textarea` element counts as one. Reading the toolkit's parsed HTML tree, should
/// it expose one, would remove the limit.
fn has_table_element(html: &str) -> bool {
    let mut rest = html;
    while let Some(start) = rest.find('<') {
        rest = &rest[start..];
        if let Some(comment) = rest.strip_prefix("<!--") {
            rest = after_comment(comment);
            continue;
        }
        // HTML reads a CDATA section, a processing instruction or a declaration outside SVG
        // and MathML as a comment that ends at the first `>`.
        if rest.starts_with("<!") || rest.starts_with("<?") {
            rest = rest.split_once('>').map_or("", |(_, after)| after);
            continue;
        }
        let name = element_name(rest);
        let is_end_tag = rest.starts_with("</");
        if !is_end_tag && name.is_some_and(|name| name.eq_ignore_ascii_case("table")) {
            return true;
        }
        rest = match name {
            Some(_) => after_tag(rest),
            None => &rest['<'.len_utf8()..],
        };
    }
    false
}

/// What follows the comment whose text, after its `<!--`, is `comment`. HTML ends `<!-->` and
/// `<!--->` at their first `>`, and any other comment at the first `-->`. Empty when the comment
/// never ends.
fn after_comment(comment: &str) -> &str {
    comment
        .strip_prefix('>')
        .or_else(|| comment.strip_prefix("->"))
        .unwrap_or_else(|| comment.split_once("-->").map_or("", |(_, after)| after))
}

/// What follows the `>` that ends the tag `tag` starts with, where a `>` inside a quoted
/// attribute value ends nothing. Empty when the tag never ends.
fn after_tag(tag: &str) -> &str {
    let mut open_quote = None;
    let mut value_is_next = false;
    for (index, ch) in tag.char_indices() {
        if let Some(quote) = open_quote {
            if ch == quote {
                open_quote = None;
            }
            continue;
        }
        match ch {
            '>' => return &tag[index + ch.len_utf8()..],
            '"' | '\'' if value_is_next => {
                open_quote = Some(ch);
                value_is_next = false;
            }
            '=' => value_is_next = true,
            _ if !ch.is_ascii_whitespace() => value_is_next = false,
            _ => {}
        }
    }
    ""
}

#[cfg(test)]
mod tests {
    use super::{
        CodeBlockSource, MAX_READINGS, code_blocks, literal_markdown, parse, prepare, tab_stops,
        without_trailing_line_endings,
    };

    #[test]
    fn tab_stops_are_counted_as_the_toolkit_draws_them() {
        const MANY: usize = usize::MAX;
        for (text, expected) in [
            (
                "[a **b** c](u) and [d](v)",
                vec![(Some("[a **b** c](u)"), 1..=1), (Some("[d](v)"), 1..=1)],
            ),
            ("[a `b` c](u)", vec![(Some("[a `b` c](u)"), 3..=MANY)]),
            ("`a` [b](u)", vec![(Some("[b](u)"), 1..=MANY)]),
            (
                "[![a](p)](u) [![a](p) b](u)",
                vec![(Some("[![a](p) b](u)"), 1..=MANY)],
            ),
            (
                "a <a href=\"u\">b</a> <a>c</a> [d](v)",
                vec![
                    (Some("<a href=\"u\">b</a>"), 1..=MANY),
                    (Some("[d](v)"), 1..=MANY),
                ],
            ),
            (
                "<a href=\"u\">a <a href=\"v\">b <b>c</a> d</b>",
                vec![(Some("<a href=\"v\">b <b>c</a>"), 1..=MANY)],
            ),
            (
                "<a href=\"u\">\n\nb\n\n[c](v)\n\n```\nd\n```\n\n</a>",
                vec![
                    (None, 0..=MANY),
                    (Some("[c](v)"), 1..=1),
                    (Some("```\nd\n```"), 1..=1),
                    (None, 0..=MANY),
                ],
            ),
            ("```\na\n```\n\n    b", vec![(Some("```\na\n```"), 1..=1)]),
            ("<div><a href=\"u\">a</a></div>", vec![(None, 0..=MANY)]),
            (
                "[^n]: [a](u)\n\nb[^n]",
                vec![(Some("[^n]"), 1..=1), (None, 0..=MANY)],
            ),
        ] {
            let found: Vec<_> = tab_stops(text)
                .into_iter()
                .map(|stops| (stops.source.map(|source| &text[source]), stops.count))
                .collect();
            assert_eq!(found, expected, "{text:?}");
        }
    }

    #[test]
    fn a_block_is_escaped_once_its_marks_and_tags_nest_past_the_limit() {
        for (open, close, most) in [
            ("*a ", " b*", 48),
            ("> ", "", 48),
            ("- ", "", 24),
            ("a <b>", "</b>", 48),
            ("a <sub>*b ", " c*</sub>", 24),
            ("<div>", "</div>", 46),
            ("<x>\n", "</x>\n", 46),
        ] {
            let nested = |times: usize| format!("{}y{}", open.repeat(times), close.repeat(times));

            assert_eq!(prepare(&nested(most)).markdown, nested(most), "{open:?}");
            assert_ne!(
                prepare(&nested(most + 1)).markdown,
                nested(most + 1),
                "{open:?}"
            );
        }
    }

    #[test]
    fn a_block_that_nests_too_deep_only_with_inline_math_is_escaped_alone() {
        let deep = format!("$ ` $ {}y{} $ ` $", "*a ".repeat(60), " b*".repeat(60));
        let text = format!("a <x>\r\n*b*\r\n\r\n{deep}\r\n\r\n*c*");

        assert_eq!(
            prepare(&text)
                .markdown
                .split_whitespace()
                .collect::<Vec<_>>(),
            format!("a \\<x\\> *b* {} *c*", literal_markdown(&deep))
                .split_whitespace()
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_text_whose_blocks_nest_too_deep_one_after_the_other_is_escaped_whole() {
        // Each block defines the link that keeps the next one shallow.
        let chain = |blocks: usize| {
            let blocks = (0..blocks).map(|block| {
                let next = block + 1;
                format!(
                    "> {}y{}\n>\n> [r{next}]: u\n\n",
                    format!("[*a ][r{block}]").repeat(60),
                    format!("[ b*][r{block}]").repeat(60)
                )
            });
            format!("{}*c*", blocks.collect::<String>())
        };
        let words = |text: &str| {
            text.split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };

        assert!(prepare(&chain(MAX_READINGS - 1)).markdown.ends_with("*c*"));
        let long = chain(MAX_READINGS);
        assert_eq!(
            words(&prepare(&long).markdown),
            words(&literal_markdown(&long))
        );
    }

    #[test]
    fn a_block_that_nests_too_deep_once_its_line_endings_are_changed_is_escaped() {
        let (open, close) = ("*a ".repeat(60), " b*".repeat(60));

        assert!(
            !prepare(&format!("{open}\r\r\n{close}"))
                .markdown
                .contains(&open)
        );
    }

    #[test]
    fn a_tag_shown_as_written_is_escaped_into_text_and_formatting_is_left_alone() {
        for (text, expected) in [
            ("a <x-y z=\"*q*\"> b", "a \\<x\\-y z\\=\\\"\\*q\\*\\\"\\> b"),
            ("a </span> b", "a \\<\\/span\\> b"),
            ("a </img> b", "a \\<\\/img\\> b"),
            (
                "<b>bold</b> and <br> and <img src=x>",
                "<b>bold</b> and <br> and <img src=x>",
            ),
            ("a <!-- note --> b", "a <!-- note --> b"),
            ("a <b>b <i>c</b> d", "a <b>b \\<i\\>c</b> d"),
            ("<b><b>x</b></b> </b>", "<b><b>x</b></b> \\<\\/b\\>"),
            ("<b>a <i>b</b> c</i>", "<b>a \\<i\\>b</b> c\\<\\/i\\>"),
            (
                "<sub>a <SUB>b <sup>c</sub> d",
                "\\<sub\\>a <SUB>b \\<sup\\>c</sub> d",
            ),
            (
                "<i>a <a href=\"u\">b</a> <kbd>c</kbd></i>",
                "<i>a <a href=\"u\">b</a> <kbd>c</kbd></i>",
            ),
            (
                "<a href=\"u\">a <a>b</a> c",
                "\\<a href\\=\\\"u\\\"\\>a \\<a\\>b\\<\\/a\\> c",
            ),
            ("> quoted <x\n> y=1> b", "> quoted \\<x  \n> y\\=1\\> b"),
            ("<div>\n<x>\n</div>", "<div>\n<x>\n</div>"),
        ] {
            assert_eq!(prepare(text).markdown, expected, "{text:?}");
        }
    }

    #[test]
    fn each_line_of_a_streaming_paragraph_extends_what_was_drawn_before_it() {
        for line_ending in ["\n", "\r\n"] {
            let paragraph = ["one", "two", "three", "four"].join(line_ending);
            let mut drawn = String::new();
            for end in 1..=paragraph.len() {
                let next = prepare(without_trailing_line_endings(&paragraph[..end])).markdown;
                assert!(next.starts_with(&drawn), "{drawn:?} became {next:?}");
                drawn = next;
            }
        }
    }

    fn holds_table(text: &str) -> bool {
        prepare(text).has_table
    }

    #[test]
    fn a_delimiter_row_without_pipes_still_holds_a_table() {
        assert!(holds_table("first column\n:---\nvalue"));
    }

    #[test]
    fn a_table_tag_mentioned_in_prose_holds_no_table() {
        assert!(!holds_table("Wrap the rows in a <table> element."));
    }

    #[test]
    fn a_table_element_in_an_html_block_drawn_as_html_holds_a_table() {
        for text in [
            "<table><tr><td>cell</td></tr></table>",
            "<div>\n<TABLE>\n<tr><td>cell</td></tr>\n</TABLE>\n</div>",
            "<!-- note --><table><tr><td>cell</td></tr></table>",
            "<div data-note='a > b'><table></table></div>",
            "> <table><tr><td>cell</td></tr></table>",
        ] {
            assert!(holds_table(text), "{text:?}");
        }
    }

    #[test]
    fn an_html_block_drawn_literally_holds_no_table() {
        assert!(!holds_table(
            "<think>\n<table><tr><td>cell</td></tr></table>\n</think>"
        ));
    }

    #[test]
    fn a_tag_whose_name_only_starts_with_table_holds_no_table() {
        assert!(!holds_table("<div>\n<tablet>device</tablet>\n</div>"));
    }

    #[test]
    fn a_table_tag_that_is_not_an_element_holds_no_table() {
        for text in [
            "<!-- <table> -->",
            "<div>\n<!-- <table> -->\n</div>",
            "<div title=\"<table>\">text</div>",
            "<div>\n</table>\n</div>",
            "<div>\n<![CDATA[<table>]]>\n</div>",
            "<div>\n<?pi <table> ?>\n</div>",
        ] {
            assert!(!holds_table(text), "{text:?}");
        }
    }

    #[test]
    fn a_comment_closed_at_once_hides_nothing_after_it() {
        for comment in ["<!-->", "<!--->"] {
            let text = format!("<div>\n{comment}\n<table><tr><td>cell</td></tr></table>\n</div>");
            assert!(holds_table(&text), "{text:?}");
        }
    }

    #[test]
    fn literal_markdown_renders_as_the_text_it_was_made_from() {
        let text = "500. # Not *emphasis* <b>or</b> [a](link) `code` & so on\\";
        let root = parse(&literal_markdown(text)).expect("escaped text parses");

        assert_eq!(root.to_string(), text);
    }

    #[test]
    fn a_code_blocks_code_leaves_out_its_fences_and_the_indentation_of_its_container() {
        let markdown = "Top:\n\n```Python extra\nprint(1)\n```\n\n- item\n\n  ```rust\n  fn a() {}\n  ```\n\n> ```\n> quoted\n>   indented\n> ```\n\n   ~~~\n   tilde\n   ~~~";
        let fence =
            |from: usize, written: &str| from + markdown[from..].find(written).expect("written");

        assert_eq!(
            code_blocks(markdown),
            [
                CodeBlockSource {
                    start: fence(0, "```Python"),
                    lang: Some("Python".to_owned()),
                    code: "print(1)".to_owned(),
                },
                CodeBlockSource {
                    start: fence(0, "```rust"),
                    lang: Some("rust".to_owned()),
                    code: "fn a() {}".to_owned(),
                },
                CodeBlockSource {
                    start: fence(fence(0, "> "), "```"),
                    lang: None,
                    code: "quoted\n  indented".to_owned(),
                },
                CodeBlockSource {
                    start: fence(0, "~~~"),
                    lang: None,
                    code: "tilde".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn inline_code_indented_code_and_display_math_are_no_code_blocks() {
        for markdown in [
            "Run `ls` now.",
            "Run:\n\n    ls",
            "Run:\n\n    ```\n    ls\n    ```",
            "Run:\n\n\t```\n\tls",
            "$$\nx^2\n$$",
        ] {
            assert_eq!(code_blocks(markdown), [], "{markdown:?}");
        }
    }
}
