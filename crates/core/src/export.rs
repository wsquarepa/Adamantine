//! Session and character export to Markdown, HTML, and JSONL formats.

use std::ops::Range;

use ::markdown::mdast::Node;

use crate::files::RowKind;
use crate::markdown;
use crate::preset::ReasoningPreset;
use crate::session::{self, Role};
use crate::text::format_size;
use crate::thought;

/// The JSONL `name` of a file snapshot line, which is a System message.
const FILE_SNAPSHOT_SPEAKER: &str = "System";
/// The divider that opens a run of condensed messages.
const NOT_SENT_DIVIDER: &str = "Not sent to the model";
/// The speaker of a "File" row.
pub const FILE_ROW_SPEAKER: &str = "File";

/// What a conversation export shows, with every name already resolved, so the renderers name
/// and substitute nothing themselves.
pub struct ExportDescription<'a> {
    pub meta: ExportMeta<'a>,
    /// The exported messages in order.
    pub messages: &'a [ExportMessage],
    /// How many of the first `messages` lie above the last Summary, so are no longer sent to the
    /// model.
    pub condensed: usize,
    /// Splits an assistant message's thinking from its reply in Markdown and HTML. `None` leaves
    /// thinking markers in the text.
    pub reasoning: Option<&'a ReasoningPreset>,
}

/// One exported message, its speaker and text resolved the way the chat view resolves them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportMessage {
    pub role: Role,
    /// The label the message is exported under in every format, the JSONL `name` included.
    pub speaker: String,
    /// The text as exported: name placeholders already filled where the chat fills them, and left
    /// raw where it leaves them.
    pub content: String,
    pub timestamp: String,
    pub thought_seconds: Option<u32>,
    /// The file snapshots right above a user message, in order, or a "File" row's whole run.
    pub attachments: Vec<ExportAttachment>,
    /// A [`RowKind::Files`] row is a System row whose `timestamp` is its last snapshot's and
    /// whose `content` is empty, exported as its attachments alone.
    pub kind: RowKind,
}

/// A file snapshot as an export shows it: Markdown and HTML list its name and size, JSONL keeps
/// the whole stored text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportAttachment {
    pub name: String,
    /// The bytes of the file's text, which the attachment chip shows.
    pub size: u64,
    /// The snapshot message's content exactly as stored.
    pub stored: String,
    pub timestamp: String,
}

impl ExportAttachment {
    /// The line that lists the file, its name rendered as `name`.
    fn line(&self, name: &str) -> String {
        format!("Attached: {name} ({})", format_size(self.size))
    }
}

/// The characters that CommonMark gives a meaning inline (emphasis, code, links, HTML, entities)
/// or GitHub's dialect does (strikethrough).
const MARKDOWN_METACHARACTERS: &[char] = &['\\', '`', '*', '_', '[', ']', '<', '>', '~', '&'];

/// `text` with each Markdown metacharacter backslash-escaped, so a name renders as typed.
fn markdown_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if MARKDOWN_METACHARACTERS.contains(&ch) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// The messages of `messages` that are part of the conversation: all but the "File" rows.
fn conversation(messages: &[ExportMessage]) -> impl Iterator<Item = &ExportMessage> {
    messages
        .iter()
        .filter(|message| message.kind == RowKind::Message)
}

/// The conversation-wide metadata of an export.
///
/// `character` and `persona` are `None` when the conversation has no such identity, or when its
/// reference no longer resolves; the renderer omits those fields from the metadata block and
/// falls back to "Assistant" and "User" where the title or the JSONL header needs a name.
pub struct ExportMeta<'a> {
    pub character: Option<&'a str>,
    /// The live names of a group chat's cast, in cast order. Non-empty replaces `character` in
    /// the title, the metadata and the JSONL header; empty for a session that is not a group.
    pub cast: &'a [String],
    pub persona: Option<&'a str>,
    pub model: Option<&'a str>,
    pub template: Option<&'a str>,
    /// The names of the World books that apply to the session, resolved from their UUIDs when
    /// the export is made, so a renamed book shows its current name. Empty omits the field.
    pub worldbooks: &'a [String],
    pub exported_at: &'a str,
}

impl<'a> ExportMeta<'a> {
    fn character_label(&self) -> String {
        if self.cast.is_empty() {
            self.character.unwrap_or("Assistant").to_owned()
        } else {
            self.cast.join(", ")
        }
    }

    fn has_character(&self) -> bool {
        self.character.is_some() || !self.cast.is_empty()
    }

    fn persona_label(&self) -> &str {
        self.persona.unwrap_or("User")
    }

    fn title(&self) -> String {
        self.title_with(str::to_owned)
    }

    fn markdown_title(&self) -> String {
        self.title_with(markdown_escape)
    }

    /// The title, each name in it rendered by `render`.
    fn title_with(&self, render: impl Fn(&str) -> String) -> String {
        if self.persona.is_none() && !self.has_character() {
            "Session".to_owned()
        } else {
            format!(
                "{} & {}",
                render(self.persona_label()),
                render(&self.character_label())
            )
        }
    }
}

fn thought_label(seconds: Option<u32>) -> String {
    match seconds {
        Some(1) => "Thought for 1 second".to_owned(),
        Some(n) => format!("Thought for {n} seconds"),
        None => "Thought for a moment".to_owned(),
    }
}

fn period_range(messages: &[ExportMessage]) -> Option<(String, String)> {
    let first = conversation(messages).next()?.timestamp.clone();
    let last = conversation(messages).last()?.timestamp.clone();
    Some((first, last))
}

fn markdown_format_assistant_body(
    content: &str,
    msg: &ExportMessage,
    preset: Option<&ReasoningPreset>,
) -> String {
    let split = thought::split_first_think_block(content, preset);
    let Some(thought) = split.thought else {
        return content.to_owned();
    };
    if !split.closed {
        return thought.to_owned();
    }
    let label = thought_label(msg.thought_seconds);
    if split.after.is_empty() {
        format!("<details>\n<summary>{label}</summary>\n\n{thought}\n\n</details>")
    } else {
        format!(
            "<details>\n<summary>{label}</summary>\n\n{thought}\n\n</details>\n\n{}",
            split.after
        )
    }
}

fn export_fields(meta: &ExportMeta, messages: &[ExportMessage]) -> Vec<(&'static str, String)> {
    let mut fields = Vec::new();
    fields.push(("Exported", meta.exported_at.to_owned()));
    if let Some(model) = meta.model {
        fields.push(("Model", model.to_owned()));
    }
    if let Some(template) = meta.template {
        fields.push(("Template", template.to_owned()));
    }
    match (meta.cast, meta.character) {
        ([], Some(character)) => fields.push(("Character", character.to_owned())),
        ([], None) => {}
        ([member], _) => fields.push(("Character", member.clone())),
        (cast, _) => fields.push(("Characters", cast.join(", "))),
    }
    if let Some(persona) = meta.persona {
        fields.push(("Persona", persona.to_owned()));
    }
    if !meta.worldbooks.is_empty() {
        fields.push(("Worldbooks", meta.worldbooks.join(", ")));
    }
    fields.push(("Messages", conversation(messages).count().to_string()));
    fields
}

fn markdown_metadata_block(meta: &ExportMeta, messages: &[ExportMessage]) -> String {
    let mut lines: Vec<String> = export_fields(meta, messages)
        .into_iter()
        .map(|(label, value)| format!("- **{label}:** {}", markdown_escape(&value)))
        .collect();
    if let Some((first, last)) = period_range(messages) {
        if first == last {
            lines.push(format!("- **Recorded:** {first}"));
        } else {
            lines.push(format!("- **Period:** {first} – {last}"));
        }
    }
    lines.join("\n")
}

/// `description` as a Markdown document: the title, the metadata, then one section per message
/// headed by its speaker and timestamp, an assistant message's closed thinking folded away.
pub fn render_markdown(description: &ExportDescription) -> String {
    let ExportDescription {
        meta,
        messages,
        condensed,
        reasoning,
    } = description;
    let _span = tracing::info_span!("export.markdown", row_count = messages.len()).entered();
    let mut out = String::new();

    out.push_str(&format!("# {}\n\n", meta.markdown_title()));
    out.push_str(&markdown_metadata_block(meta, messages));
    out.push_str("\n\n---\n\n");

    if !messages.is_empty() && *condensed > 0 {
        out.push_str(&format!("*{NOT_SENT_DIVIDER}*\n\n---\n\n"));
    }
    for (idx, msg) in messages.iter().enumerate() {
        let body = if msg.role == Role::Assistant {
            markdown_format_assistant_body(&msg.content, msg, *reasoning)
        } else {
            msg.content.clone()
        };
        let attached = msg
            .attachments
            .iter()
            .map(|file| format!("*{}*", file.line(&markdown_escape(&file.name))));
        let sections: Vec<String> = (msg.kind == RowKind::Message)
            .then_some(body)
            .into_iter()
            .chain(attached)
            .collect();
        out.push_str(&format!(
            "## {} · {}{}\n\n{}\n\n---\n\n",
            markdown_escape(&msg.speaker),
            msg.timestamp,
            if idx < *condensed {
                " · condensed"
            } else {
                ""
            },
            sections.join("\n\n")
        ));
    }
    tracing::info!(phase = "done", output_bytes = out.len(), "export.markdown");
    out
}

/// `description` as a self-contained HTML page with no external resources: the title, the
/// metadata, then one turn per message under its speaker, an assistant message's closed thinking
/// folded away.
pub fn render_html(description: &ExportDescription) -> String {
    let ExportDescription {
        meta,
        messages,
        condensed,
        reasoning,
    } = description;
    let _span = tracing::info_span!("export.html", row_count = messages.len()).entered();

    let mut turns = String::new();
    if !messages.is_empty() && *condensed > 0 {
        turns.push_str(&format!(
            "      <li class=\"divider\">{NOT_SENT_DIVIDER}</li>\n"
        ));
    }
    for (idx, msg) in messages.iter().enumerate() {
        let formatted = if msg.role == Role::Assistant {
            html_format_assistant_body(&msg.content, msg, *reasoning)
        } else {
            html_format_content(&msg.content)
        };
        let class = match msg.role {
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::System | Role::Summary => "system",
        };
        let faint = if idx < *condensed { " condensed" } else { "" };
        turns.push_str(&format!(
            "      <li class=\"turn {class}{faint}\">\n\
             \x20       <div class=\"speaker\">{}</div>\n\
             \x20       <div class=\"utterance\">\n\
             {body}{attached}\
             \x20         <time>{}</time>\n\
             \x20       </div>\n\
             \x20     </li>\n",
            html_escape(&msg.speaker),
            html_escape(&msg.timestamp),
            body = match msg.kind {
                RowKind::Files => String::new(),
                RowKind::Message => format!("          <div class=\"body\">{formatted}</div>\n"),
            },
            attached = msg
                .attachments
                .iter()
                .map(|file| {
                    format!(
                        "          <div class=\"attached\">{}</div>\n",
                        html_escape(&file.line(&file.name))
                    )
                })
                .collect::<String>(),
        ));
    }

    let dossier = render_dossier(meta, messages);
    let dateline = render_dateline(messages);
    let title_text = meta.title();
    let title_escaped = html_escape(&title_text);
    let masthead = render_masthead(meta, &title_escaped);

    let out = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title_escaped} — Transcript</title>
  <style>
    :root {{
      --paper: #f3ead4;
      --paper-shadow: #ebe0c2;
      --ink: #1a1410;
      --ink-soft: #574c41;
      --ink-faint: #968a78;
      --ink-condensed: #6b5f50;
      --rule: #d6c9a4;
      --accent: #a23a2a;
      --user-tone: #2c5044;
      --char-tone: #6b3a5a;
    }}

    @media (prefers-color-scheme: dark) {{
      :root {{
        --paper: #15171c;
        --paper-shadow: #1d1f25;
        --ink: #ece4cf;
        --ink-soft: #b6ad96;
        --ink-faint: #74705e;
        --ink-condensed: #8f8a78;
        --rule: #2f3138;
        --accent: #d76a55;
        --user-tone: #a8c4b0;
        --char-tone: #d09bb6;
      }}
    }}

    *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}

    html {{ background: var(--paper); }}

    body {{
      background: var(--paper);
      color: var(--ink);
      font-family: Iowan Old Style, Georgia, 'Times New Roman', serif;
      font-size: 1.0625rem;
      line-height: 1.65;
      font-feature-settings: 'kern', 'liga', 'onum';
      text-rendering: optimizeLegibility;
      -webkit-font-smoothing: antialiased;
      -moz-osx-font-smoothing: grayscale;
    }}

    .transcript {{
      max-width: 60rem;
      margin: 0 auto;
      padding: 5rem 2.5rem 6rem;
    }}

    .masthead {{
      text-align: center;
      padding-bottom: 2.5rem;
      border-bottom: 1px solid var(--rule);
    }}

    .overline {{
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      text-transform: uppercase;
      letter-spacing: 0.45em;
      font-size: 0.68rem;
      color: var(--ink-faint);
      padding-left: 0.45em;
      margin-bottom: 1.5rem;
    }}

    .masthead h1 {{
      font-family: 'Iowan Old Style', Georgia, serif;
      font-weight: 380;
      font-size: clamp(2.4rem, 7.5vw, 4.75rem);
      line-height: 1.02;
      letter-spacing: -0.02em;
    }}

    .masthead h1 .ampersand {{
      display: inline-block;
      margin: 0 0.18em;
      font-weight: 300;
      font-style: italic;
      color: var(--accent);
      transform: translateY(-0.04em);
    }}

    .dateline {{
      margin-top: 1.5rem;
      font-family: ui-monospace, monospace;
      font-size: 0.72rem;
      letter-spacing: 0.22em;
      text-transform: uppercase;
      color: var(--ink-soft);
    }}

    .dossier {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(11rem, 1fr));
      gap: 1.5rem 2.5rem;
      padding: 2rem 0 2.5rem;
      margin-bottom: 3.5rem;
      border-bottom: 1px solid var(--rule);
    }}

    .dossier .field {{ display: flex; flex-direction: column; gap: 0.35rem; }}

    .dossier dt {{
      font-family: ui-monospace, monospace;
      text-transform: uppercase;
      letter-spacing: 0.18em;
      font-size: 0.62rem;
      color: var(--ink-faint);
    }}

    .dossier dd {{
      font-family: Georgia, serif;
      font-size: 1rem;
      font-weight: 500;
      color: var(--ink);
      word-break: break-word;
    }}

    .dialogue {{
      list-style: none;
      display: flex;
      flex-direction: column;
      gap: 2.75rem;
    }}

    .turn {{
      display: grid;
      grid-template-columns: 9rem 1fr;
      gap: 2.25rem;
    }}

    .speaker {{
      font-family: ui-monospace, monospace;
      font-size: 0.72rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.2em;
      padding-top: 0.35rem;
      text-align: right;
      align-self: start;
      position: sticky;
      top: 1.25rem;
      word-break: break-word;
    }}

    .turn.user .speaker {{ color: var(--user-tone); }}
    .turn.assistant .speaker {{ color: var(--char-tone); }}
    .turn.system .speaker {{ color: var(--accent); }}

    .utterance {{
      border-left: 1px solid var(--rule);
      padding-left: 2rem;
    }}

    .turn.user .utterance {{ border-left-color: var(--user-tone); }}
    .turn.assistant .utterance {{ border-left-color: var(--char-tone); }}
    .turn.system .utterance {{ border-left-color: var(--accent); }}

    .body {{
      white-space: pre-wrap;
      word-wrap: break-word;
      hyphens: auto;
    }}

    .turn.system .body {{
      font-style: italic;
      color: var(--ink-soft);
      font-size: 0.97rem;
    }}

    .body q {{
      quotes: '\201C' '\201D' '\2018' '\2019';
      color: var(--accent);
      font-style: italic;
    }}

    .divider {{
      list-style: none;
      margin: 0 0 2.5rem;
      padding-bottom: 0.75rem;
      border-bottom: 1px solid var(--rule);
      font-family: ui-monospace, monospace;
      font-size: 0.72rem;
      letter-spacing: 0.22em;
      text-transform: uppercase;
      text-align: center;
      color: var(--ink-faint);
    }}

    .turn.condensed .speaker,
    .turn.condensed .utterance,
    .turn.condensed .utterance * {{ color: var(--ink-condensed); }}

    .turn.condensed .utterance {{ border-left-color: var(--rule); }}

    .attached {{
      margin-top: 0.5rem;
      font-family: ui-monospace, monospace;
      font-size: 0.78rem;
      color: var(--ink-faint);
      word-break: break-word;
    }}

    .body strong {{ font-weight: 600; }}
    .body em {{ font-style: italic; color: var(--ink-soft); }}

    time {{
      display: block;
      margin-top: 1rem;
      font-family: ui-monospace, monospace;
      font-size: 0.68rem;
      letter-spacing: 0.14em;
      color: var(--ink-faint);
    }}

    details.thought {{
      margin-bottom: 1.25rem;
      padding: 0.85rem 1.1rem 1rem;
      background: var(--paper-shadow);
      border-left: 2px solid var(--ink-faint);
      font-size: 0.95rem;
      color: var(--ink-soft);
    }}

    details.thought summary {{
      cursor: pointer;
      list-style: none;
      font-family: ui-monospace, monospace;
      font-size: 0.68rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.18em;
      color: var(--ink-faint);
    }}

    details.thought summary::-webkit-details-marker {{ display: none; }}

    details.thought summary::before {{
      content: '+';
      display: inline-block;
      width: 1em;
      margin-right: 0.4em;
      transition: transform 200ms ease;
    }}

    details.thought[open] summary::before {{
      content: '−';
    }}

    details.thought > *:not(summary) {{
      margin-top: 0.7rem;
      font-style: italic;
      white-space: pre-wrap;
    }}

    .colophon {{
      margin-top: 5rem;
      padding-top: 2rem;
      border-top: 1px solid var(--rule);
      text-align: center;
      font-family: ui-monospace, monospace;
      font-size: 0.68rem;
      letter-spacing: 0.3em;
      text-transform: uppercase;
      color: var(--ink-faint);
    }}

    .colophon .mark {{
      display: block;
      font-family: Georgia, serif;
      font-style: italic;
      font-size: 1.5rem;
      letter-spacing: 0;
      color: var(--accent);
      margin-bottom: 0.75rem;
    }}

    @media (max-width: 760px) {{
      .transcript {{ padding: 2.5rem 1.25rem 4rem; }}
      .turn {{
        grid-template-columns: 1fr;
        gap: 0.65rem;
      }}
      .speaker {{
        text-align: left;
        position: static;
        padding-top: 0;
      }}
      .utterance {{ padding-left: 1.1rem; }}
      .dossier {{ gap: 1.25rem 1.5rem; padding: 1.5rem 0 2rem; margin-bottom: 2.5rem; }}
    }}
  </style>
</head>
<body>
  <article class="transcript">
    <header class="masthead">
      <p class="overline">A Transcript</p>
{masthead}      <p class="dateline">{dateline}</p>
    </header>
    <dl class="dossier">
{dossier}    </dl>
    <ol class="dialogue">
{turns}    </ol>
    <footer class="colophon">
      <span class="mark">§</span>
      Exported from Adamantine Chat
    </footer>
  </article>
</body>
</html>
"#
    );
    tracing::info!(phase = "done", output_bytes = out.len(), "export.html");
    out
}

fn render_masthead(meta: &ExportMeta, title_escaped: &str) -> String {
    if meta.persona.is_none() && !meta.has_character() {
        format!("      <h1>{title_escaped}</h1>\n")
    } else {
        let persona = html_escape(meta.persona_label());
        let character = html_escape(&meta.character_label());
        format!(
            "      <h1>\n\
             \x20       <span class=\"user\">{persona}</span><span class=\"ampersand\">&amp;</span><span class=\"character\">{character}</span>\n\
             \x20     </h1>\n"
        )
    }
}

fn render_dossier(meta: &ExportMeta, messages: &[ExportMessage]) -> String {
    let mut out = String::new();
    for (label, value) in export_fields(meta, messages) {
        out.push_str(&format!(
            "      <div class=\"field\"><dt>{}</dt><dd>{}</dd></div>\n",
            html_escape(label),
            html_escape(&value),
        ));
    }
    out
}

fn render_dateline(messages: &[ExportMessage]) -> String {
    let count = conversation(messages).count();
    let exchange_word = if count == 1 { "exchange" } else { "exchanges" };
    match period_range(messages) {
        Some((first, last)) if first == last => {
            html_escape(&format!("{first} · {count} {exchange_word}"))
        }
        Some((first, last)) => html_escape(&format!("{first} → {last} · {count} {exchange_word}")),
        None => html_escape(&format!("{count} {exchange_word}")),
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// `content` as HTML text: the marks of its emphasis replaced by tags, `"quoted speech"` within one
/// line in a `<q>`, and all else escaped as written, HTML tags and links included. Text that cannot
/// be parsed is only escaped, and that is logged.
fn html_format_content(content: &str) -> String {
    let text = content.lines().collect::<Vec<_>>().join("\n");
    let mut tags = match markdown::parse(&text) {
        Ok(root) => {
            let (mut tags, quotes) = emphasis_and_quotes(&text, root);
            collect_speech(&text, &quotes, &mut tags);
            tags
        }
        Err(error) => {
            tracing::warn!(%error, "export.html_unformatted");
            Vec::new()
        }
    };
    tags.sort_by_key(|(mark, _)| mark.start);

    let mut out = String::with_capacity(text.len());
    let mut written = 0;
    for (mark, tag) in tags {
        out.push_str(&html_escape(&text[written..mark.start]));
        out.push_str(tag);
        written = mark.end;
    }
    out.push_str(&html_escape(&text[written..]));
    out
}

/// A part of a text and the HTML tag that replaces it.
type TagEdit = (Range<usize>, &'static str);

/// The marks of all emphasis under `root`, the tree of `text`, and the place of each `"` in its text
/// that is in no emphasis, in order.
///
/// Emphasis nests as deep as a message has marks, and a tree is dropped by a call for each level.
/// So this neither calls itself nor leaves any of the tree to drop.
fn emphasis_and_quotes(text: &str, root: Node) -> (Vec<TagEdit>, Vec<usize>) {
    let mut tags = Vec::new();
    let mut quotes = Vec::new();
    let mut unread = vec![(root, false)];
    while let Some((mut node, in_emphasis)) = unread.pop() {
        let mark = match node {
            Node::Emphasis(_) => Some(("<em>", "</em>", "*".len())),
            Node::Strong(_) => Some(("<strong>", "</strong>", "**".len())),
            _ => None,
        };
        if let Some(Range { start, end }) = markdown::source_of(&node) {
            if let Some((open, close, width)) = mark {
                tags.push((start..start + width, open));
                tags.push((end - width..end, close));
            } else if !in_emphasis && matches!(node, Node::Text(_)) {
                let found = text[start..end].match_indices('"');
                quotes.extend(found.map(|(offset, _)| start + offset));
            }
        }
        let children = node.children_mut().map(std::mem::take);
        let in_emphasis = in_emphasis || mark.is_some();
        unread.extend((children.into_iter().flatten().rev()).map(|child| (child, in_emphasis)));
    }
    (tags, quotes)
}

/// Adds to `tags` each two of `quotes` that follow each other on one line of `text`.
fn collect_speech(text: &str, quotes: &[usize], tags: &mut Vec<TagEdit>) {
    let mut opening = None;
    for &quote in quotes {
        match opening {
            Some(start) if !text[start..quote].contains('\n') => {
                tags.push((start..start + 1, "<q>"));
                tags.push((quote..quote + 1, "</q>"));
                opening = None;
            }
            _ => opening = Some(quote),
        }
    }
}

fn html_format_assistant_body(
    content: &str,
    msg: &ExportMessage,
    preset: Option<&ReasoningPreset>,
) -> String {
    let split = thought::split_first_think_block(content, preset);
    let Some(thought) = split.thought else {
        return html_format_content(content);
    };
    if !split.closed {
        return html_format_content(thought);
    }
    let label = html_escape(&thought_label(msg.thought_seconds));
    let thought_formatted = html_format_content(thought);
    if split.after.is_empty() {
        format!(
            "<details class=\"thought\"><summary>{label}</summary>\n{thought_formatted}\n</details>"
        )
    } else {
        let after_formatted = html_format_content(split.after);
        format!(
            "<details class=\"thought\"><summary>{label}</summary>\n{thought_formatted}\n</details>\n{after_formatted}"
        )
    }
}

fn jsonl_line(name: &str, role: Role, mes: &str, send_date: &str, condensed: bool) -> String {
    let mut entry = serde_json::json!({
        "name": name,
        "is_user": role == Role::User,
        "is_system": role == Role::System,
        "role": role.to_string(),
        "mes": mes,
        "send_date": send_date,
    });
    if condensed {
        entry["condensed"] = true.into();
    }
    entry.to_string()
}

/// The SillyTavern chat-log lines of `description`: a header naming the persona and character
/// (or "User" and "Assistant" without them), then one line per message. Reasoning is not split.
pub fn render_jsonl(description: &ExportDescription) -> String {
    let ExportDescription {
        meta,
        messages,
        condensed,
        ..
    } = description;
    let _span = tracing::info_span!("export.jsonl", row_count = messages.len()).entered();
    let mut lines = Vec::new();

    let header = serde_json::json!({
        "user_name": meta.persona_label(),
        "character_name": meta.character_label(),
        "create_date": session::now_compact(),
    });
    lines.push(header.to_string());

    for (idx, msg) in messages.iter().enumerate() {
        let faint = idx < *condensed;
        for file in &msg.attachments {
            lines.push(jsonl_line(
                FILE_SNAPSHOT_SPEAKER,
                Role::System,
                &file.stored,
                &file.timestamp,
                faint,
            ));
        }
        if msg.kind == RowKind::Message {
            lines.push(jsonl_line(
                &msg.speaker,
                msg.role,
                &msg.content,
                &msg.timestamp,
                faint,
            ));
        }
    }

    let mut result = lines.join("\n");
    result.push('\n');
    tracing::info!(phase = "done", output_bytes = result.len(), "export.jsonl");
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exported(role: Role, speaker: &str, content: &str, timestamp: &str) -> ExportMessage {
        ExportMessage {
            role,
            speaker: speaker.to_owned(),
            content: content.to_owned(),
            timestamp: timestamp.to_owned(),
            thought_seconds: None,
            attachments: Vec::new(),
            kind: RowKind::Message,
        }
    }

    fn user_msg(content: &str) -> ExportMessage {
        exported(Role::User, "User", content, "2026-01-15T10:00:00Z")
    }

    fn assistant_msg(content: &str) -> ExportMessage {
        exported(
            Role::Assistant,
            "Assistant",
            content,
            "2026-01-15T10:00:05Z",
        )
    }

    fn system_msg(content: &str) -> ExportMessage {
        exported(Role::System, "System", content, "2026-01-15T10:00:05Z")
    }

    fn described<'a>(
        meta: ExportMeta<'a>,
        messages: &'a [ExportMessage],
        reasoning: Option<&'a ReasoningPreset>,
    ) -> ExportDescription<'a> {
        ExportDescription {
            meta,
            messages,
            condensed: 0,
            reasoning,
        }
    }

    fn deepseek() -> ReasoningPreset {
        ReasoningPreset {
            name: "DeepSeek".to_owned(),
            prefix: "<think>\n".to_owned(),
            suffix: "\n</think>".to_owned(),
        }
    }

    fn attachment(name: &str, size: u64, stored: &str, timestamp: &str) -> ExportAttachment {
        ExportAttachment {
            name: name.to_owned(),
            size,
            stored: stored.to_owned(),
            timestamp: timestamp.to_owned(),
        }
    }

    /// A user message with a 2048 byte "a<b.txt" above it, then a "File" row of "late.md".
    fn with_files() -> [ExportMessage; 3] {
        [
            ExportMessage {
                attachments: vec![attachment(
                    "a<b.txt",
                    2048,
                    "STORED A",
                    "2026-01-15T09:59:00Z",
                )],
                ..user_msg("look")
            },
            assistant_msg("seen"),
            ExportMessage {
                attachments: vec![attachment("late.md", 7, "STORED L", "2026-01-15T11:00:00Z")],
                kind: RowKind::Files,
                ..exported(Role::System, FILE_ROW_SPEAKER, "", "2026-01-15T11:00:00Z")
            },
        ]
    }

    #[test]
    fn markdown_lists_attachments_in_italics_and_a_file_row_has_no_body() {
        let messages = with_files();
        let out = render_markdown(&described(meta_blank(), &messages, None));
        assert!(
            out.contains("\n\nlook\n\n*Attached: a\\<b.txt (2.0 KB)*\n\n---"),
            "{out}"
        );
        assert!(
            out.contains("## File · 2026-01-15T11:00:00Z\n\n*Attached: late.md (7 B)*\n\n---"),
            "{out}"
        );
        assert!(!out.contains("STORED"), "{out}");
        assert!(out.contains("- **Messages:** 2"), "{out}");
        assert!(
            out.contains("- **Period:** 2026-01-15T10:00:00Z – 2026-01-15T10:00:05Z"),
            "{out}"
        );
    }

    #[test]
    fn html_lists_attachments_escaped_and_counts_only_messages() {
        let messages = with_files();
        let out = render_html(&described(meta_blank(), &messages, None));
        assert!(
            out.contains("<div class=\"attached\">Attached: a&lt;b.txt (2.0 KB)</div>"),
            "{out}"
        );
        assert!(
            out.contains("<div class=\"attached\">Attached: late.md (7 B)</div>"),
            "{out}"
        );
        assert!(!out.contains("STORED"), "{out}");
        assert!(out.contains("2 exchanges"), "{out}");
    }

    #[test]
    fn jsonl_puts_each_snapshot_line_above_its_message_and_skips_the_file_row_itself() {
        let messages = with_files();
        let lines: Vec<serde_json::Value> = render_jsonl(&described(meta_blank(), &messages, None))
            .lines()
            .skip(1)
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let mes: Vec<&str> = lines.iter().map(|l| l["mes"].as_str().unwrap()).collect();
        assert_eq!(mes, ["STORED A", "look", "seen", "STORED L"]);
        assert_eq!(lines[0]["name"], "System");
        assert_eq!(lines[0]["is_system"], true);
        assert_eq!(lines[0]["send_date"], "2026-01-15T09:59:00Z");
    }

    #[test]
    fn jsonl_is_system_is_set_only_for_system_messages() {
        let messages = [
            system_msg("rules"),
            user_msg("hi"),
            assistant_msg("hello"),
            exported(Role::Summary, "Summary", "earlier", "2026-01-15T10:00:05Z"),
        ];
        let flags: Vec<bool> = render_jsonl(&described(meta_blank(), &messages, None))
            .lines()
            .skip(1)
            .map(|line| {
                let entry: serde_json::Value = serde_json::from_str(line).unwrap();
                entry["is_system"].as_bool().unwrap()
            })
            .collect();
        assert_eq!(flags, [true, false, false, false]);
    }

    /// Bob's message and Alice's reply, each naming the other through a placeholder the
    /// description leaves raw.
    fn test_messages() -> Vec<ExportMessage> {
        vec![
            exported(Role::User, "Bob", "Hello {{char}}", "2026-01-15T10:00:00Z"),
            exported(
                Role::Assistant,
                "Alice",
                "Hi {{user}}!",
                "2026-01-15T10:00:05Z",
            ),
        ]
    }

    fn meta_with(character: &'static str, persona: &'static str) -> ExportMeta<'static> {
        ExportMeta {
            character: Some(character),
            cast: &[],
            persona: Some(persona),
            model: None,
            template: None,
            worldbooks: &[],
            exported_at: "2026-05-05T12:00:00Z",
        }
    }

    fn meta_blank() -> ExportMeta<'static> {
        ExportMeta {
            character: None,
            cast: &[],
            persona: None,
            model: None,
            template: None,
            worldbooks: &[],
            exported_at: "2026-05-05T12:00:00Z",
        }
    }

    #[test]
    fn markdown_escapes_the_metacharacters_of_names() {
        let messages = [ExportMessage {
            attachments: vec![attachment(
                "my_`notes`*.md",
                7,
                "STORED",
                "2026-01-15T09:59:00Z",
            )],
            ..exported(Role::User, "*Bo_b`", "hi", "2026-01-15T10:00:00Z")
        }];
        let meta = meta_with("A*l_i`ce", "*Bo_b`");

        let out = render_markdown(&described(meta, &messages, None));

        assert!(
            out.starts_with("# \\*Bo\\_b\\` & A\\*l\\_i\\`ce\n"),
            "{out}"
        );
        assert!(out.contains("- **Character:** A\\*l\\_i\\`ce\n"), "{out}");
        assert!(
            out.contains("## \\*Bo\\_b\\` · 2026-01-15T10:00:00Z\n"),
            "{out}"
        );
        assert!(
            out.contains("*Attached: my\\_\\`notes\\`\\*.md (7 B)*"),
            "{out}"
        );
    }

    #[test]
    fn markdown_emits_title_and_metadata() {
        let msgs = test_messages();
        let meta = meta_with("Alice", "Bob");
        let result = render_markdown(&described(meta, &msgs, None));
        assert!(result.starts_with("# Bob & Alice\n\n"));
        assert!(result.contains("- **Exported:** 2026-05-05T12:00:00Z"));
        assert!(result.contains("- **Character:** Alice"));
        assert!(result.contains("- **Persona:** Bob"));
        assert!(result.contains("- **Messages:** 2"));
        assert!(result.contains("- **Period:** 2026-01-15T10:00:00Z – 2026-01-15T10:00:05Z"));
    }

    #[test]
    fn markdown_headings_carry_each_messages_speaker_and_timestamp_over_its_text_as_given() {
        let msgs = test_messages();
        let meta = meta_with("Carol", "Dan");
        let result = render_markdown(&described(meta, &msgs, None));
        assert!(result.contains("## Bob · 2026-01-15T10:00:00Z\n\nHello {{char}}\n"));
        assert!(result.contains("## Alice · 2026-01-15T10:00:05Z\n\nHi {{user}}!\n"));
    }

    #[test]
    fn markdown_includes_optional_metadata_when_present() {
        let msgs = test_messages();
        let worldbooks = vec!["Lore".to_owned(), "Settings".to_owned()];
        let meta = ExportMeta {
            character: Some("Alice"),
            cast: &[],
            persona: Some("Bob"),
            model: Some("gpt-test"),
            template: Some("chatml"),
            worldbooks: &worldbooks,
            exported_at: "2026-05-05T12:00:00Z",
        };
        let result = render_markdown(&described(meta, &msgs, None));
        assert!(result.contains("- **Model:** gpt-test"));
        assert!(result.contains("- **Template:** chatml"));
        assert!(result.contains("- **Worldbooks:** Lore, Settings"));
    }

    #[test]
    fn markdown_omits_optional_metadata_when_absent() {
        let msgs = test_messages();
        let meta = meta_with("Alice", "Bob");
        let result = render_markdown(&described(meta, &msgs, None));
        assert!(!result.contains("- **Model:**"));
        assert!(!result.contains("- **Template:**"));
        assert!(!result.contains("- **Worldbooks:**"));
    }

    #[test]
    fn markdown_omits_character_and_persona_when_unset() {
        let msgs = test_messages();
        let meta = meta_blank();
        let result = render_markdown(&described(meta, &msgs, None));
        assert!(result.starts_with("# Session\n\n"));
        assert!(!result.contains("- **Character:**"));
        assert!(!result.contains("- **Persona:**"));
        assert!(result.contains("## Bob · 2026-01-15T10:00:00Z\n\nHello {{char}}\n"));
    }

    #[test]
    fn markdown_includes_character_only_when_persona_unset() {
        let msgs = test_messages();
        let meta = ExportMeta {
            character: Some("Alice"),
            cast: &[],
            persona: None,
            model: None,
            template: None,
            worldbooks: &[],
            exported_at: "2026-05-05T12:00:00Z",
        };
        let result = render_markdown(&described(meta, &msgs, None));
        assert!(result.starts_with("# User & Alice\n\n"));
        assert!(result.contains("- **Character:** Alice"));
        assert!(!result.contains("- **Persona:**"));
    }

    #[test]
    fn markdown_system_message() {
        let msgs = [system_msg("You are helpful.")];
        let meta = meta_with("Char", "User");
        let result = render_markdown(&described(meta, &msgs, None));
        assert!(result.contains("## System · "));
        assert!(result.contains("You are helpful."));
    }

    #[test]
    fn markdown_empty_still_renders_header() {
        let msgs = [];
        let meta = meta_with("Char", "User");
        let result = render_markdown(&described(meta, &msgs, None));
        assert!(result.starts_with("# User & Char\n\n"));
        assert!(result.contains("- **Character:** Char"));
        assert!(result.contains("- **Persona:** User"));
        assert!(result.contains("- **Messages:** 0"));
        assert!(!result.contains("- **Period:**"));
        assert!(!result.contains("- **Recorded:**"));
    }

    #[test]
    fn markdown_recorded_when_single_message() {
        let msgs = [user_msg("Hello")];
        let meta = meta_with("Char", "User");
        let result = render_markdown(&described(meta, &msgs, None));
        assert!(result.contains("- **Recorded:** "));
        assert!(!result.contains("- **Period:**"));
    }

    #[test]
    fn html_escapes_content() {
        let msgs = [user_msg("<script>alert('xss')</script>")];
        let meta = meta_with("Char", "User");
        let result = render_html(&described(meta, &msgs, None));
        assert!(result.contains("&lt;script&gt;"));
        assert!(!result.contains("<script>alert"));
    }

    #[test]
    fn html_has_structure() {
        let msgs = test_messages();
        let meta = meta_with("Alice", "Bob");
        let result = render_html(&described(meta, &msgs, None));
        assert!(result.starts_with("<!DOCTYPE html>"));
        assert!(result.contains("class=\"transcript\""));
        assert!(result.contains("class=\"masthead\""));
        assert!(result.contains("class=\"dossier\""));
        assert!(result.contains("class=\"dialogue\""));
        assert!(result.contains("class=\"turn user\""));
        assert!(result.contains("class=\"turn assistant\""));
        assert!(result.contains("class=\"colophon\""));
    }

    #[test]
    fn html_dossier_includes_optional_metadata() {
        let msgs = test_messages();
        let worldbooks = vec!["Lore".to_owned()];
        let meta = ExportMeta {
            character: Some("Alice"),
            cast: &[],
            persona: Some("Bob"),
            model: Some("gpt-test"),
            template: Some("chatml"),
            worldbooks: &worldbooks,
            exported_at: "2026-05-05T12:00:00Z",
        };
        let result = render_html(&described(meta, &msgs, None));
        assert!(result.contains("<dt>Model</dt><dd>gpt-test</dd>"));
        assert!(result.contains("<dt>Template</dt><dd>chatml</dd>"));
        assert!(result.contains("<dt>Worldbooks</dt><dd>Lore</dd>"));
        assert!(result.contains("<dt>Character</dt><dd>Alice</dd>"));
        assert!(result.contains("<dt>Persona</dt><dd>Bob</dd>"));
        assert!(result.contains("<dt>Messages</dt><dd>2</dd>"));
        assert!(result.contains("<dt>Exported</dt><dd>2026-05-05T12:00:00Z</dd>"));
    }

    #[test]
    fn html_dossier_omits_absent_optional_metadata() {
        let msgs = test_messages();
        let meta = meta_with("Alice", "Bob");
        let result = render_html(&described(meta, &msgs, None));
        assert!(!result.contains("<dt>Model</dt>"));
        assert!(!result.contains("<dt>Template</dt>"));
        assert!(!result.contains("<dt>Worldbooks</dt>"));
    }

    #[test]
    fn html_omits_character_and_persona_when_unset() {
        let msgs = test_messages();
        let meta = meta_blank();
        let result = render_html(&described(meta, &msgs, None));
        assert!(result.contains("<title>Session — Transcript</title>"));
        assert!(result.contains("<h1>Session</h1>"));
        assert!(!result.contains("<dt>Character</dt>"));
        assert!(!result.contains("<dt>Persona</dt>"));
        assert!(!result.contains("class=\"ampersand\""));
        assert!(result.contains("<div class=\"speaker\">Bob</div>"));
        assert!(result.contains("<div class=\"speaker\">Alice</div>"));
    }

    #[test]
    fn html_dateline_includes_period_and_count() {
        let msgs = test_messages();
        let meta = meta_with("Alice", "Bob");
        let result = render_html(&described(meta, &msgs, None));
        assert!(result.contains("2026-01-15T10:00:00Z"));
        assert!(result.contains("2026-01-15T10:00:05Z"));
        assert!(result.contains("2 exchanges"));
    }

    #[test]
    fn html_hides_no_message_while_the_page_opens() {
        let result = render_html(&described(meta_blank(), &test_messages(), None));
        for hiding in ["animation", "opacity"] {
            assert!(!result.contains(hiding), "{hiding}");
        }
    }

    #[test]
    fn html_renders_each_message_under_its_speaker_with_its_text_as_given() {
        let msgs = test_messages();
        let meta = meta_with("Carol", "Dan");
        let result = render_html(&described(meta, &msgs, None));
        assert!(result.contains("<div class=\"speaker\">Bob</div>"));
        assert!(result.contains("Hello {{char}}"));
        assert!(result.contains("Hi {{user}}!"));
    }

    #[test]
    fn html_formats_bold() {
        let msgs = [user_msg("This is **bold** text")];
        let meta = meta_with("Char", "User");
        let result = render_html(&described(meta, &msgs, None));
        assert!(result.contains("<strong>bold</strong>"));
        assert!(!result.contains("**bold**"));
    }

    #[test]
    fn html_formats_italic() {
        let msgs = [user_msg("This is *italic* text")];
        let meta = meta_with("Char", "User");
        let result = render_html(&described(meta, &msgs, None));
        assert!(result.contains("<em>italic</em>"));
        assert!(!result.contains("*italic*"));
    }

    #[test]
    fn html_replaces_only_the_marks_of_emphasis() {
        for (text, expected) in [
            ("2 * 3 * 4", "2 * 3 * 4"),
            ("2 ** 3 ** 4", "2 ** 3 ** 4"),
            ("* hello *world*", "* hello <em>world</em>"),
            ("`a * b * c`", "`a * b * c`"),
            ("*a `*` b*", "<em>a `*` b</em>"),
            (
                "```\n*a* \"b\"\n\n**c**\n```",
                "```\n*a* &quot;b&quot;\n\n**c**\n```",
            ),
            ("***a** b*", "<em><strong>a</strong> b</em>"),
            ("\"a *b* c\" d", "<q>a <em>b</em> c</q> d"),
            ("\"a *b\" c*", "&quot;a <em>b&quot; c</em>"),
            ("a \"b\nc\" d", "a &quot;b\nc&quot; d"),
            (
                "*<a href=\"javascript:x\">a</a>*",
                "<em>&lt;a href=&quot;javascript:x&quot;&gt;a&lt;/a&gt;</em>",
            ),
        ] {
            assert_eq!(html_format_content(text), expected, "{text:?}");
        }
    }

    #[test]
    fn html_formats_emphasis_nested_deeper_than_the_stack_could_follow() {
        const LEVELS: usize = 2000;
        const STACK_BYTES: usize = 256 * 1024;
        let text = format!("{}b{}", "*a ".repeat(LEVELS), " c*".repeat(LEVELS));

        let formatted = std::thread::Builder::new()
            .stack_size(STACK_BYTES)
            .spawn(move || html_format_content(&text))
            .expect("the thread starts")
            .join()
            .expect("the text is formatted");

        assert_eq!(
            formatted,
            format!("{}b{}", "<em>a ".repeat(LEVELS), " c</em>".repeat(LEVELS))
        );
    }

    #[test]
    fn html_formats_dialogue() {
        let msgs = [assistant_msg("She said \"hello there\" softly")];
        let meta = meta_with("Char", "User");
        let result = render_html(&described(meta, &msgs, None));
        assert!(result.contains("<q>hello there</q>"));
    }

    #[test]
    fn html_formats_mixed_markdown() {
        let msgs = [user_msg("**bold** and *italic* and \"dialogue\"")];
        let meta = meta_with("Char", "User");
        let result = render_html(&described(meta, &msgs, None));
        assert!(result.contains("<strong>bold</strong>"));
        assert!(result.contains("<em>italic</em>"));
        assert!(result.contains("<q>dialogue</q>"));
    }

    #[test]
    fn jsonl_has_header() {
        let msgs = test_messages();
        let result = render_jsonl(&described(meta_with("Alice", "Bob"), &msgs, None));
        let first_line = result.lines().next().unwrap();
        let header: serde_json::Value = serde_json::from_str(first_line).unwrap();
        assert_eq!(header["user_name"], "Bob");
        assert_eq!(header["character_name"], "Alice");
        assert!(header["create_date"].is_string());
    }

    fn group_meta(cast: &[String]) -> ExportMeta<'_> {
        ExportMeta {
            cast,
            ..meta_with("Solo", "Bob")
        }
    }

    fn cast() -> [String; 2] {
        ["Alice".to_owned(), "Carol".to_owned()]
    }

    #[test]
    fn a_group_titles_and_lists_its_cast_in_order_instead_of_the_single_character() {
        let msgs = test_messages();
        let cast = cast();
        let description = described(group_meta(&cast), &msgs, None);

        let markdown = render_markdown(&description);
        let html = render_html(&description);

        assert!(markdown.starts_with("# Bob & Alice, Carol\n"), "{markdown}");
        assert!(markdown.contains("- **Characters:** Alice, Carol\n"));
        assert!(!markdown.contains("- **Character:**"));
        assert!(html.contains("<title>Bob &amp; Alice, Carol"), "{html}");
        assert!(html.contains("<dt>Characters</dt><dd>Alice, Carol</dd>"));
        assert!(html.contains("<span class=\"character\">Alice, Carol</span>"));
    }

    #[test]
    fn a_group_jsonl_header_joins_the_cast_names() {
        let msgs = test_messages();
        let cast = cast();
        let result = render_jsonl(&described(group_meta(&cast), &msgs, None));
        let header: serde_json::Value =
            serde_json::from_str(result.lines().next().unwrap()).unwrap();
        assert_eq!(header["character_name"], "Alice, Carol");
    }

    #[test]
    fn jsonl_header_names_user_and_assistant_without_a_persona_or_character() {
        let msgs = test_messages();
        let result = render_jsonl(&described(meta_blank(), &msgs, None));
        let header: serde_json::Value =
            serde_json::from_str(result.lines().next().unwrap()).unwrap();
        assert_eq!(header["user_name"], "User");
        assert_eq!(header["character_name"], "Assistant");
    }

    #[test]
    fn jsonl_message_fields_carry_each_speaker_and_text_as_given() {
        let msgs = test_messages();
        let result = render_jsonl(&described(meta_with("Carol", "Dan"), &msgs, None));
        let lines: Vec<&str> = result.lines().collect();
        assert_eq!(lines.len(), 3);

        let user_entry: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(user_entry["name"], "Bob");
        assert_eq!(user_entry["is_user"], true);
        assert_eq!(user_entry["mes"], "Hello {{char}}");
        assert_eq!(user_entry["send_date"], "2026-01-15T10:00:00Z");

        let asst_entry: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(asst_entry["name"], "Alice");
        assert_eq!(asst_entry["is_user"], false);
        assert_eq!(asst_entry["mes"], "Hi {{user}}!");
    }

    #[test]
    fn jsonl_system_message() {
        let msgs = [system_msg("System prompt")];
        let result = render_jsonl(&described(meta_with("Char", "User"), &msgs, None));
        let lines: Vec<&str> = result.lines().collect();
        let sys_entry: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(sys_entry["name"], "System");
        assert_eq!(sys_entry["is_user"], false);
        assert_eq!(sys_entry["is_system"], true);
    }

    fn assistant_thought_msg(content: &str, thought_seconds: Option<u32>) -> ExportMessage {
        ExportMessage {
            thought_seconds,
            ..assistant_msg(content)
        }
    }

    #[test]
    fn markdown_collapses_explicit_thought_block() {
        let msgs = [assistant_thought_msg(
            "<think>planning</think>Answer",
            Some(12),
        )];
        let preset = deepseek();
        let meta = meta_with("Char", "User");
        let result = render_markdown(&described(meta, &msgs, Some(&preset)));
        assert!(result.contains("<details>\n<summary>Thought for 12 seconds</summary>"));
        assert!(result.contains("\n\nplanning\n\n"));
        assert!(result.contains("</details>\n\nAnswer"));
        assert!(!result.contains("<think>"));
    }

    #[test]
    fn markdown_uses_moment_label_when_duration_unknown() {
        let msgs = [assistant_thought_msg("<think>musing</think>Answer", None)];
        let preset = deepseek();
        let meta = meta_with("Char", "User");
        let result = render_markdown(&described(meta, &msgs, Some(&preset)));
        assert!(result.contains("<summary>Thought for a moment</summary>"));
        assert!(result.contains("</details>\n\nAnswer"));
    }

    #[test]
    fn markdown_content_without_opener_is_not_collapsed() {
        let msgs = [assistant_thought_msg("musing</think>Answer", Some(5))];
        let preset = deepseek();
        let meta = meta_with("Char", "User");
        let result = render_markdown(&described(meta, &msgs, Some(&preset)));
        assert!(!result.contains("<details>"));
        assert!(result.contains("musing</think>Answer"));
    }

    #[test]
    fn markdown_unclosed_explicit_thought_drops_opening_marker() {
        let msgs = [assistant_thought_msg("<think>still thinking", None)];
        let preset = deepseek();
        let meta = meta_with("Char", "User");
        let result = render_markdown(&described(meta, &msgs, Some(&preset)));
        assert!(!result.contains("<think>"));
        assert!(!result.contains("<details>"));
        assert!(result.contains("still thinking"));
    }

    #[test]
    fn markdown_leaves_later_literal_think_tags_in_body() {
        let msgs = [assistant_thought_msg(
            "<think>a</think>code: <think>b</think>",
            Some(3),
        )];
        let preset = deepseek();
        let meta = meta_with("Char", "User");
        let result = render_markdown(&described(meta, &msgs, Some(&preset)));
        assert!(result.contains("</details>\n\ncode: <think>b</think>"));
    }

    #[test]
    fn markdown_without_preset_preserves_raw_think_tags() {
        let msgs = [assistant_thought_msg(
            "<think>planning</think>Answer",
            Some(12),
        )];
        let meta = meta_with("Char", "User");
        let result = render_markdown(&described(meta, &msgs, None));
        assert!(!result.contains("<details>"));
        assert!(result.contains("<think>planning</think>Answer"));
    }

    #[test]
    fn html_collapses_explicit_thought_block() {
        let msgs = [assistant_thought_msg("<think>planning</think>Hi!", Some(7))];
        let preset = deepseek();
        let meta = meta_with("Char", "User");
        let result = render_html(&described(meta, &msgs, Some(&preset)));
        assert!(
            result.contains("<details class=\"thought\"><summary>Thought for 7 seconds</summary>")
        );
        assert!(result.contains("</summary>\nplanning\n</details>"));
        assert!(result.contains("Hi!"));
    }

    #[test]
    fn html_assistant_without_thought_is_unaffected() {
        let msgs = [assistant_thought_msg("Just an answer", None)];
        let preset = deepseek();
        let meta = meta_with("Char", "User");
        let result = render_html(&described(meta, &msgs, Some(&preset)));
        assert!(!result.contains("<details"));
        assert!(result.contains("Just an answer"));
    }

    #[test]
    fn html_has_no_external_links() {
        let msgs = test_messages();
        let meta = meta_with("Alice", "Bob");
        let result = render_html(&described(meta, &msgs, None));
        assert!(!result.contains("fonts.googleapis.com"));
        assert!(!result.contains("fonts.gstatic.com"));
        assert!(!result.contains("preconnect"));
        assert!(!result.contains("<link"));
    }

    #[test]
    fn condensed_messages_are_divided_marked_and_tagged_in_every_format() {
        let summary = exported(Role::Summary, "Summary", "gist", "2026-01-15T10:00:09Z");
        let messages = [user_msg("old <b>"), summary];
        let description = ExportDescription {
            condensed: 1,
            ..described(meta_blank(), &messages, None)
        };

        let markdown = render_markdown(&description);
        assert!(
            markdown.contains("---\n\n*Not sent to the model*\n\n---\n\n## User · 2026-01-15T10:00:00Z · condensed\n"),
            "{markdown}"
        );
        assert!(
            markdown.contains("## Summary · 2026-01-15T10:00:09Z\n"),
            "{markdown}"
        );

        let html = render_html(&description);
        assert!(
            html.contains("<li class=\"divider\">Not sent to the model</li>"),
            "{html}"
        );
        assert!(html.contains("class=\"turn user condensed\""), "{html}");
        assert!(html.contains("old &lt;b&gt;"), "{html}");

        let jsonl = render_jsonl(&description);
        let lines: Vec<serde_json::Value> = jsonl
            .lines()
            .skip(1)
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines[0]["role"], "user");
        assert_eq!(lines[0]["condensed"], true);
        assert_eq!(lines[1]["role"], "summary");
        assert!(lines[1].get("condensed").is_none());
    }

    /// The value of the CSS custom property `name` in `block`, a `#rrggbb` colour.
    fn css_colour(block: &str, name: &str) -> [u8; 3] {
        let start = block.find(&format!("{name}: #")).unwrap() + name.len() + 3;
        let hex = &block[start..start + 6];
        [0, 2, 4].map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
    }

    /// The WCAG 2 relative luminance of `rgb`.
    fn luminance(rgb: [u8; 3]) -> f64 {
        let [r, g, b] = rgb.map(|channel| {
            let c = f64::from(channel) / 255.0;
            if c <= 0.039_28 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        });
        0.2126 * r + 0.7152 * g + 0.0722 * b
    }

    fn contrast(a: [u8; 3], b: [u8; 3]) -> f64 {
        let (light, dark) = (
            luminance(a).max(luminance(b)),
            luminance(a).min(luminance(b)),
        );
        (light + 0.05) / (dark + 0.05)
    }

    #[test]
    fn condensed_text_reaches_aa_contrast_on_both_backgrounds_in_both_schemes() {
        let html = render_html(&described(meta_blank(), &[], None));
        let dark_at = html.find("@media (prefers-color-scheme: dark)").unwrap();
        let (light, dark) = html.split_at(dark_at);
        let dark = &dark[..dark.find("}\n    }").unwrap()];

        for (scheme, block) in [("light", light), ("dark", dark)] {
            let ink = css_colour(block, "--ink-condensed");
            for background in ["--paper", "--paper-shadow"] {
                let ratio = contrast(ink, css_colour(block, background));
                assert!(ratio >= 4.5, "{scheme} {background}: {ratio:.2}:1");
            }
        }
    }
}
