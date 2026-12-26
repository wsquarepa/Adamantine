//! Pickers and questions at a terminal, in the look of `dialoguer`.
//!
//! Esc and Ctrl+C both leave one without an answer, as `Ok(None)`. The prompts of `dialoguer` itself
//! cannot do so: a Ctrl+C there ends the process with the cursor hidden.

use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write};

use anyhow::{Context, Result};
use dialoguer::console::{Key, Style, Term, style, truncate_str};
use dialoguer::theme::{ColorfulTheme, Theme as _};

const ARROW_VISIBLE: usize = 9;
const ARROW_ABOVE: usize = 4;

/// Returns true when both stdin and stderr are TTYs.
///
/// Prompts are written to stderr and read keys from stdin; both must be terminals for arrow-key
/// selection to function.
pub fn is_interactive() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

/// Runs `prompt` at the terminal with its cursor hidden, and shows the cursor again also when that
/// fails. Errors when stderr is no terminal.
fn with_hidden_cursor<T>(prompt: impl FnOnce(&Term) -> Result<T>) -> Result<T> {
    let term = Term::stderr();
    if !term.is_term() {
        anyhow::bail!("a prompt needs a terminal");
    }
    term.hide_cursor().context("failed to hide cursor")?;
    let outcome = prompt(&term);
    let shown = term.show_cursor().context("failed to restore cursor");
    let answer = outcome?;
    shown?;
    Ok(answer)
}

/// The next key, with Ctrl+C as a key like any other.
fn read_key(term: &Term) -> Result<Key> {
    term.read_key_raw().context("failed to read key")
}

/// What moving on from the first or the last row of a picker does.
#[derive(Clone, Copy)]
enum Ends {
    Stop,
    Wrap,
}

impl Ends {
    fn next(self, selected: usize, count: usize) -> usize {
        match self {
            Self::Stop => (selected + 1).min(count - 1),
            Self::Wrap => (selected + 1) % count,
        }
    }

    fn previous(self, selected: usize, count: usize) -> usize {
        match self {
            Self::Stop => selected.saturating_sub(1),
            Self::Wrap => (selected + count - 1) % count,
        }
    }
}

/// Shows the lines of `frame`, each cut to one row of the terminal, and returns how many rows it is.
fn show_frame(term: &Term, frame: &str) -> Result<usize> {
    let (_, columns) = term.size();
    for line in frame.lines() {
        term.write_line(&truncate_str(line, usize::from(columns), "…"))
            .context("failed to render selector")?;
    }
    Ok(frame.lines().count())
}

/// Lets the user move from row `start` through `count` rows. `frame` gives the lines to show for the
/// selected row, which are cleared in the end. Returns the row one of the keys `choosing` was
/// pressed at, or `None` on Esc / Ctrl+C / `q`, and when there are no rows.
fn pick(
    count: usize,
    start: usize,
    ends: Ends,
    choosing: &[Key],
    frame: impl Fn(usize) -> String,
) -> Result<Option<usize>> {
    if count == 0 {
        return Ok(None);
    }
    with_hidden_cursor(|term| {
        let mut selected = start;
        loop {
            let rows = show_frame(term, &frame(selected))?;
            let key = read_key(term)?;
            term.clear_last_lines(rows)
                .context("failed to clear selector frame")?;
            match key {
                key if choosing.contains(&key) => return Ok(Some(selected)),
                Key::ArrowDown | Key::Tab | Key::Char('j') => {
                    selected = ends.next(selected, count);
                }
                Key::ArrowUp | Key::BackTab | Key::Char('k') => {
                    selected = ends.previous(selected, count);
                }
                Key::Escape | Key::CtrlC | Key::Char('q') => return Ok(None),
                _ => {}
            }
        }
    })
}

/// Show an arrow-key selector of a few `items`, all visible, and return the chosen index.
/// Up/Down wrap around at the ends, and Enter or Space chooses.
///
/// Returns `Ok(None)` when the user cancels with Esc, Ctrl+C or `q`.
/// Returns `Err` only on I/O failures at the terminal.
pub fn select<T: std::fmt::Display>(prompt: &str, items: &[T]) -> Result<Option<usize>> {
    let theme = ColorfulTheme::default();
    let choosing = [Key::Enter, Key::Char(' ')];
    pick(items.len(), 0, Ends::Wrap, &choosing, |selected| {
        let mut frame = String::new();
        let _ = theme.format_select_prompt(&mut frame, prompt);
        frame.push('\n');
        for (index, item) in items.iter().enumerate() {
            let active = index == selected;
            let _ = theme.format_select_prompt_item(&mut frame, &item.to_string(), active);
            frame.push('\n');
        }
        frame
    })
}

/// Show a yes/no confirm prompt.
///
/// Returns `Ok(None)` when the user cancels with Esc, Ctrl+C or `q`.
pub fn confirm(prompt: &str, default: bool) -> Result<Option<bool>> {
    let theme = ColorfulTheme::default();
    let mut question = String::new();
    let _ = theme.format_confirm_prompt(&mut question, prompt, Some(default));
    with_hidden_cursor(|term| {
        term.write_str(&question)
            .context("failed to show confirm prompt")?;
        let answer = loop {
            match read_key(term)? {
                Key::Char('y' | 'Y') => break Some(true),
                Key::Char('n' | 'N') => break Some(false),
                Key::Enter => break Some(default),
                Key::Escape | Key::CtrlC | Key::Char('q') => break None,
                _ => {}
            }
        };
        let mut answered = String::new();
        let _ = theme.format_confirm_prompt_selection(&mut answered, prompt, answer);
        term.clear_line()
            .and_then(|()| term.write_line(&answered))
            .context("failed to show the answer")?;
        Ok(answer)
    })
}

/// The answer a question takes for an empty line or the end of input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultAnswer {
    Yes,
    No,
}

impl DefaultAnswer {
    fn hint(self) -> &'static str {
        match self {
            Self::Yes => "[Y/n]",
            Self::No => "[y/N]",
        }
    }

    /// Whether `line` says yes: `y` or `yes` in any case, or nothing when that is the default.
    fn accepts(self, line: &str) -> bool {
        match line.trim() {
            "" => self == Self::Yes,
            answer => answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"),
        }
    }
}

/// Asks `question` on stderr and reads one line from stdin, also when that is no terminal. Errors
/// when the question cannot be shown or the answer cannot be read.
pub fn ask(question: &str, default: DefaultAnswer) -> Result<bool> {
    eprint!("{question} {} ", default.hint());
    io::stderr().flush().context("failed to flush stderr")?;
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .context("failed to read the answer")?;
    Ok(default.accepts(&line))
}

/// First index shown in the [`arrow_select`] viewport, given the current selection.
///
/// When `n > ARROW_VISIBLE`, the cursor stays at slot 4 while the viewport
/// scrolls, except near the edges of the list where the viewport freezes
/// (against `0` at the top and against `n - ARROW_VISIBLE` at the bottom)
/// and the cursor moves into the edge slots. Otherwise returns `0`.
fn arrow_window_start(sel: usize, n: usize) -> usize {
    if n <= ARROW_VISIBLE {
        return 0;
    }
    let max_start = n - ARROW_VISIBLE;
    sel.saturating_sub(ARROW_ABOVE).min(max_start)
}

/// Selector that always shows up to 9 rows with the cursor centered when
/// possible. Up/Down clamp at the ends instead of wrapping, and only Enter chooses.
///
/// Returns `Ok(None)` on Esc / Ctrl+C / `q`. `default` is clamped into range.
pub fn arrow_select(prompt: &str, items: &[String], default: usize) -> Result<Option<usize>> {
    let n = items.len();
    let prompt_q = style("?".to_string()).for_stderr().yellow();
    let prompt_text = Style::new().for_stderr().bold();
    let cursor = style(">".to_string()).for_stderr().cyan().bold();
    let active_item = Style::new().for_stderr().cyan();

    let start = default.min(n.saturating_sub(1));
    let outcome = pick(n, start, Ends::Stop, &[Key::Enter], |sel_idx| {
        let window_start = arrow_window_start(sel_idx, n);
        let visible = ARROW_VISIBLE.min(n);
        let cursor_slot = sel_idx - window_start;
        let mut buf = String::new();
        let _ = writeln!(buf, "{} {}", prompt_q, prompt_text.apply_to(prompt));
        for slot in 0..ARROW_VISIBLE {
            if slot < visible {
                let idx = window_start + slot;
                if slot == cursor_slot {
                    let _ = writeln!(buf, "{} {}", cursor, active_item.apply_to(&items[idx]));
                } else {
                    let _ = writeln!(buf, "  {}", items[idx]);
                }
            } else {
                buf.push('\n');
            }
        }
        buf
    })?;

    if let Some(idx) = outcome {
        let summary_q = style("?".to_string()).for_stderr().green();
        let value = Style::new().for_stderr().green().apply_to(&items[idx]);
        eprintln!("{} {} {}", summary_q, prompt_text.apply_to(prompt), value);
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_yes_spelled_out_or_the_default() {
        for (line, yes_by_default, no_by_default) in [
            ("y\n", true, true),
            (" YES \r\n", true, true),
            ("n\n", false, false),
            ("yep\n", false, false),
            ("\n", true, false),
            ("", true, false),
        ] {
            let accepted = [DefaultAnswer::Yes, DefaultAnswer::No].map(|d| d.accepts(line));
            assert_eq!(accepted, [yes_by_default, no_by_default], "{line:?}");
        }
    }

    #[test]
    fn window_centers_selection_when_list_exceeds_viewport() {
        let start = arrow_window_start(10, 20);
        assert_eq!(start, 6);
        assert_eq!(10 - start, ARROW_ABOVE);
    }

    #[test]
    fn window_freezes_at_top_when_selection_near_start() {
        let n = 20;
        assert_eq!(arrow_window_start(0, n), 0);
        assert_eq!(arrow_window_start(1, n), 0);
        assert_eq!(arrow_window_start(ARROW_ABOVE, n), 0);
        assert_eq!(arrow_window_start(ARROW_ABOVE + 1, n), 1);
    }

    #[test]
    fn window_freezes_at_bottom_when_selection_near_end() {
        let n = 20;
        let max_start = n - ARROW_VISIBLE;
        assert_eq!(arrow_window_start(n - 1, n), max_start);
        assert_eq!(arrow_window_start(n - 2, n), max_start);
        assert_eq!(
            arrow_window_start(n - ARROW_VISIBLE + ARROW_ABOVE, n),
            max_start
        );
    }

    #[test]
    fn window_starts_at_zero_when_below_viewport() {
        assert_eq!(arrow_window_start(2, 5), 0);
        assert_eq!(arrow_window_start(0, 5), 0);
        assert_eq!(arrow_window_start(4, 5), 0);
    }

    #[test]
    fn window_starts_at_zero_when_exactly_viewport_size() {
        assert_eq!(arrow_window_start(3, ARROW_VISIBLE), 0);
        assert_eq!(arrow_window_start(ARROW_VISIBLE - 1, ARROW_VISIBLE), 0);
    }
}
