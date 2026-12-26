//! `admc search <query>`: full-text search across every stored message.

use adamantine_core::text::{error_chain, folds_to_space};
use std::error::Error;
use std::io::{self, IsTerminal, Write};

use adamantine_storage::search::{
    self, HIGHLIGHT_END, HIGHLIGHT_START, HighlightSegment, SearchError, query as search_query,
    query::CompileError, strip_terminal_controls,
};
use anyhow::{Context, Result};
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

use crate::cli::Args;
use crate::validation::UnlockSources;

pub(crate) fn dispatch(
    args: &Args,
    passkey: Option<Zeroizing<String>>,
    sources: UnlockSources<'_>,
    query: &str,
    limit: usize,
    json: bool,
    full: bool,
) -> Result<()> {
    adamantine_storage::db::suppress_sqlcipher_log();
    let db = crate::data_dir::open_read_only(args, passkey, sources)?;
    let compiled = match search_query::compile(query, &db) {
        Ok(c) => c,
        Err(CompileError::Query(err)) => refuse_query(&err),
        Err(err) => return Err(err).context("search execution failed"),
    };
    let hits = match search::search(&db, &compiled, limit) {
        Ok(hits) => hits,
        Err(err @ SearchError::InvalidMatch(_)) => refuse_query(&err),
        Err(err) => return Err(err).context("search execution failed"),
    };

    if json {
        write_json(&hits)?;
    } else {
        write_text(&hits, full)?;
    }
    Ok(())
}

/// Prints why the query cannot be searched and ends the process as an invalid request.
fn refuse_query(error: &dyn Error) -> ! {
    eprintln!("{}", error_chain(error));
    std::process::exit(crate::exit::INVALID_REQUEST)
}

#[expect(
    clippy::expect_used,
    reason = "message timestamps were written by this app and are within the RFC 3339 range"
)]
fn write_text(hits: &[search::SearchHit], full: bool) -> Result<()> {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    let tty = handle.is_terminal();

    for hit in hits {
        let name = strip_terminal_controls(&hit.session_name);
        writeln!(
            handle,
            "[{} | {} | {}]",
            name,
            hit.role,
            hit.timestamp.format(&Rfc3339).expect("RFC 3339 format")
        )?;
        let body = if full {
            render_hl(&hit.full_text, tty)
        } else {
            render_hl(&hit.snippet, tty)
        };
        writeln!(handle, "  {body}")?;
        writeln!(handle)?;
    }
    let noun = if hits.len() == 1 { "hit" } else { "hits" };
    writeln!(handle, "{} {noun}.", hits.len())?;
    Ok(())
}

/// `segments` as one line for the terminal, matched runs in bold on a TTY and between `**`
/// otherwise. The segments are joined with the index markers and stripped as one text, so an
/// escape sequence that a match splits is dropped whole, matched part included, and only the
/// markers left after stripping become delimiters.
fn render_hl(segments: &[HighlightSegment], tty: bool) -> String {
    let (open, close) = if tty {
        ("\x1b[1m", "\x1b[0m")
    } else {
        ("**", "**")
    };
    let mut out = String::new();
    for c in strip_terminal_controls(&fold_line_breaks(&to_marked(segments))).chars() {
        match c {
            HIGHLIGHT_START => out.push_str(open),
            HIGHLIGHT_END => out.push_str(close),
            other => out.push(other),
        }
    }
    out
}

/// `text` with each run of line breaks and other whitespace controls as one space, since
/// [`strip_terminal_controls`] drops them and would join the words on either side.
fn fold_line_breaks(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut after_fold = false;
    for c in text.chars() {
        let folds = folds_to_space(c);
        if !folds {
            out.push(c);
        } else if !after_fold {
            out.push(' ');
        }
        after_fold = folds;
    }
    out
}

/// The segments as one string with each matched run between the raw index markers, the form
/// `--json` has always emitted.
fn to_marked(segments: &[HighlightSegment]) -> String {
    let mut out = String::new();
    for segment in segments {
        if segment.matched {
            out.push(HIGHLIGHT_START);
            out.push_str(&segment.text);
            out.push(HIGHLIGHT_END);
        } else {
            out.push_str(&segment.text);
        }
    }
    out
}

#[expect(
    clippy::expect_used,
    reason = "message timestamps were written by this app and are within the RFC 3339 range"
)]
fn write_json(hits: &[search::SearchHit]) -> Result<()> {
    let entries: Vec<serde_json::Value> = hits
        .iter()
        .map(|h| {
            serde_json::json!({
                "session_id": h.session_id,
                "session_display_name": h.session_name,
                "message_id": h.message_id,
                "role": h.role.to_string(),
                "timestamp": h.timestamp.format(&Rfc3339).expect("RFC 3339 format"),
                "snippet": to_marked(&h.snippet),
                "preview_text": to_marked(&h.full_text),
                "score": h.score,
            })
        })
        .collect();
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    serde_json::to_writer(&mut handle, &entries).context("failed to write JSON")?;
    handle.write_all(b"\n").context("failed to flush newline")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{HighlightSegment, render_hl};

    fn segment(text: &str, matched: bool) -> HighlightSegment {
        HighlightSegment {
            text: text.to_owned(),
            matched,
        }
    }

    fn injected_bold_around_a_match() -> Vec<HighlightSegment> {
        vec![
            segment("\x1b[1m", false),
            segment("hi", true),
            segment("\x1b[0m", false),
        ]
    }

    #[test]
    fn render_hl_strips_csi_and_marks_matches_non_tty() {
        assert_eq!(render_hl(&injected_bold_around_a_match(), false), "**hi**");
    }

    #[test]
    fn render_hl_strips_csi_and_marks_matches_tty() {
        let result = render_hl(&injected_bold_around_a_match(), true);
        assert_eq!(
            result, "\x1b[1mhi\x1b[0m",
            "attacker-supplied sequences must not appear; renderer codes must appear once"
        );
    }

    #[test]
    fn render_hl_strips_osc52_from_input() {
        let result = render_hl(
            &[segment("before\x1b]52;c;U0VDUkVU\x07after", false)],
            false,
        );
        assert_eq!(result, "beforeafter");
    }
}
