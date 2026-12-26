//! `admc db shell`: interactive SQL REPL.
//!
//! Uses rustyline for line editing, history, and Ctrl+R reverse search on a
//! TTY. On non-TTY stdin, rustyline transparently falls back to a line-buffered
//! reader, which is what lets integration tests script the REPL.
//!
//! Bash's `HISTCONTROL=ignorespace` semantics: a statement whose first input
//! line begins with whitespace is excluded from both on-disk and in-memory
//! history.
//!
//! Only a plaintext directory keeps history on disk: the file is never encrypted, and statements
//! quote what the database holds.

use std::io::{self, IsTerminal as _, Write};

use adamantine_core::text::error_chain;
use adamantine_storage::db::{Database, QueryRows};
use anyhow::{Context, Result};
use rustyline::DefaultEditor;
use rustyline::error::ReadlineError;

use super::format::Format;
use super::parser::{is_finished, split_open_statement};
use super::{DbContext, advise};

const HISTORY_FILE: &str = ".db_shell_history";
const PROMPT_PRIMARY: &str = "admc> ";
const PROMPT_CONTINUE: &str = "   ...> ";

struct ShellState {
    db: Database,
    write_allowed: bool,
    format: Format,
    show_headers: bool,
    timer: bool,
}

enum DotCommandOutcome {
    Continue,
    Quit,
}

pub fn run(ctx: &mut DbContext, write: bool, private: bool) -> Result<()> {
    let db = ctx.open_database(write)?;
    db.execute_batch("PRAGMA query_only = ON;")
        .context("failed to engage query_only mode")?;

    let mut state = ShellState {
        db,
        write_allowed: write,
        format: Format::Table,
        show_headers: true,
        timer: false,
    };

    let history_path = ctx.data_dir.join(HISTORY_FILE);
    let kept_history = (ctx.key.is_none() && !private).then_some(&history_path);

    let mut editor = DefaultEditor::new().context("failed to create line editor")?;
    if let Some(path) = kept_history
        && path.exists()
        && let Err(err) = editor.load_history(path)
    {
        tracing::debug!(error = %error_chain(&err), path = %path.display(), "shell.history.load_failed");
    }

    let mut buffer = String::new();

    loop {
        let prompt = if buffer.is_empty() {
            PROMPT_PRIMARY
        } else {
            PROMPT_CONTINUE
        };
        match editor.readline(prompt) {
            Ok(line) => {
                let line = match line.strip_prefix('\u{feff}') {
                    Some(unmarked) if buffer.is_empty() => unmarked,
                    _ => &line,
                };
                if buffer.is_empty() {
                    let trimmed = line.trim_start();
                    if trimmed.starts_with('.') {
                        match handle_dot_command(&mut state, trimmed) {
                            Ok(DotCommandOutcome::Quit) => break,
                            Ok(DotCommandOutcome::Continue) => {}
                            Err(err) => eprintln!("{err:#}"),
                        }
                        continue;
                    }
                }
                if !buffer.is_empty() {
                    buffer.push('\n');
                }
                buffer.push_str(line);
                if is_finished(&buffer) {
                    submit(&state, &mut editor, &std::mem::take(&mut buffer));
                }
            }
            Err(ReadlineError::Interrupted) => {
                buffer.clear();
                eprintln!("(interrupted)");
            }
            Err(ReadlineError::Eof) => {
                if !io::stdin().is_terminal() {
                    submit(&state, &mut editor, &buffer);
                } else if !buffer.is_empty() {
                    eprintln!("(unfinished statement dropped)");
                }
                break;
            }
            Err(err) => {
                eprintln!("readline error: {err:#}");
                break;
            }
        }
    }

    if let Some(path) = kept_history
        && let Err(err) = editor.save_history(path)
    {
        eprintln!("warning: failed to save shell history: {err}");
    }
    Ok(())
}

/// Runs the `sql` the user entered, which joins the history unless it starts with a space.
fn submit(state: &ShellState, editor: &mut DefaultEditor, sql: &str) {
    if !sql.starts_with([' ', '\t'])
        && let Err(err) = editor.add_history_entry(sql.trim_end())
    {
        tracing::debug!(error = %error_chain(&err), "shell.history.add_failed");
    }
    if let Err(err) = run_statements(state, sql) {
        eprintln!("{err:#}");
    }
}

fn handle_dot_command(state: &mut ShellState, line: &str) -> Result<DotCommandOutcome> {
    let mut parts = line.splitn(2, |c: char| c.is_whitespace());
    let cmd = parts.next().unwrap_or(".help");
    let arg = parts.next().map(str::trim);

    match cmd {
        ".help" => {
            print_help();
            Ok(DotCommandOutcome::Continue)
        }
        ".quit" | ".exit" => Ok(DotCommandOutcome::Quit),
        ".tables" => {
            let rows = state
                .db
                .execute_query("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")?;
            print_rows(state, &rows)?;
            Ok(DotCommandOutcome::Continue)
        }
        ".schema" => {
            let rows = match arg {
                Some(name) if !name.is_empty() => {
                    let sql = format!(
                        "SELECT sql FROM sqlite_master WHERE type IN ('table','index') AND sql IS NOT NULL AND name = '{}'",
                        name.replace('\'', "''")
                    );
                    state.db.execute_query(&sql)?
                }
                _ => state.db.execute_query(
                    "SELECT sql FROM sqlite_master WHERE type IN ('table','index') AND sql IS NOT NULL",
                )?,
            };
            print_rows(state, &rows)?;
            Ok(DotCommandOutcome::Continue)
        }
        ".read" => {
            let path = arg.context(".read requires a file path")?;
            let contents =
                std::fs::read_to_string(path).with_context(|| format!("failed to read {path}"))?;
            // Text that spans lines is stored with the line breaks the app itself writes.
            run_statements(state, &contents.replace("\r\n", "\n"))?;
            Ok(DotCommandOutcome::Continue)
        }
        ".write" => {
            let value = arg.unwrap_or("");
            match value {
                "on" => {
                    if !state.write_allowed {
                        anyhow::bail!(
                            "shell launched without --write; restart with --write to enable mutations"
                        );
                    }
                    state.db.execute_batch("PRAGMA query_only = OFF;")?;
                    Ok(DotCommandOutcome::Continue)
                }
                "off" => {
                    state.db.execute_batch("PRAGMA query_only = ON;")?;
                    Ok(DotCommandOutcome::Continue)
                }
                _ => anyhow::bail!(".write expects 'on' or 'off'"),
            }
        }
        ".mode" => {
            let value = arg.context(".mode requires a format name")?;
            let format = Format::parse(value).with_context(|| {
                format!("unknown mode: {value} (expected: table, pipe, csv, json)")
            })?;
            state.format = format;
            Ok(DotCommandOutcome::Continue)
        }
        ".headers" => {
            let value = arg.context(".headers expects 'on' or 'off'")?;
            state.show_headers = match value {
                "on" => true,
                "off" => false,
                _ => anyhow::bail!(".headers expects 'on' or 'off'"),
            };
            Ok(DotCommandOutcome::Continue)
        }
        ".timer" => {
            let value = arg.context(".timer expects 'on' or 'off'")?;
            state.timer = match value {
                "on" => true,
                "off" => false,
                _ => anyhow::bail!(".timer expects 'on' or 'off'"),
            };
            Ok(DotCommandOutcome::Continue)
        }
        other => anyhow::bail!("unknown dot-command: {other}"),
    }
}

fn print_help() {
    eprintln!(
        ".help                show this message
.quit, .exit         exit the shell
.tables              list tables
.schema [name]       show table/index DDL
.read <file>         execute SQL from a file
.write on|off        toggle mutation gate (requires --write)
.mode <format>       table | pipe | csv | json
.headers on|off      toggle column headers in output
.timer on|off        print elapsed wall time per statement"
    );
}

/// Runs the statements of `sql`, printing what each gave, up to the first that fails. One with a
/// quote or comment that has no end fails without running.
fn run_statements(state: &ShellState, sql: &str) -> Result<()> {
    let (sql, open) = split_open_statement(sql);
    let mut started = std::time::Instant::now();
    let print = |rows: QueryRows| {
        if rows.headers.is_empty() {
            eprintln!("{} row(s) affected", rows.affected);
        } else {
            print_rows(state, &rows)?;
        }
        if state.timer {
            let elapsed = started.elapsed();
            eprintln!("({elapsed:?})");
        }
        started = std::time::Instant::now();
        Ok(())
    };
    state.db.execute_script(sql, print).map_err(advise)?;
    match open.and_then(|open| open.lines().next()) {
        Some(line) => anyhow::bail!(
            "not run from here on, because a quote or comment is never closed: {line}"
        ),
        None => Ok(()),
    }
}

fn print_rows(state: &ShellState, rows: &QueryRows) -> Result<()> {
    let output = state
        .format
        .render(&rows.headers, &rows.rows, state.show_headers);
    io::stdout()
        .write_all(output.as_bytes())
        .context("failed to write query output")
}
