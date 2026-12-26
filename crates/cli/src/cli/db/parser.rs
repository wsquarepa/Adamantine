//! Tells from the text alone whether SQL is finished, and whether it is one statement.
//!
//! Where a statement ends is for SQLite to say, when it prepares the SQL to run it. Two questions
//! come before that. Preparing SQL cannot tell whether the user has finished typing it, because a
//! table that does not exist is reported before an end that is missing. And `db sql` refuses what is
//! not one statement before it opens the database, which can create it.
//!
//! `rusqlite` offers no safe call of `sqlite3_complete`, so this module follows its rules: a
//! statement ends with its `;`, and a trigger with the `;` after the `END` that closes its body. It
//! departs from them for a byte order mark, and for a vertical tab after other whitespace, which
//! SQLite skips when it prepares the SQL and `sqlite3_complete` takes for part of the statement.

use adamantine_storage::DbError;
use thiserror::Error;

/// SQL has a quote or comment without its end. It takes in all that follows, so where its statement
/// was meant to end is not known.
#[derive(Debug, Error)]
#[error("a quote or comment is never closed: {first_line}")]
pub struct NeverClosed {
    /// The first line of the statement that holds it.
    first_line: String,
}

/// Where in the statements read so far the next token comes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    BetweenStatements,
    Statement,
    Explain,
    Create,
    Trigger,
    TriggerAfterSemicolon,
    TriggerAfterEnd,
}

impl Place {
    fn after(self, token: &str) -> Self {
        let is = |keyword| token.eq_ignore_ascii_case(keyword);
        match self {
            Self::Trigger | Self::TriggerAfterSemicolon if is(";") => Self::TriggerAfterSemicolon,
            _ if is(";") => Self::BetweenStatements,
            Self::TriggerAfterSemicolon if is("end") => Self::TriggerAfterEnd,
            Self::Trigger | Self::TriggerAfterSemicolon | Self::TriggerAfterEnd => Self::Trigger,
            Self::BetweenStatements if is("explain") => Self::Explain,
            Self::BetweenStatements | Self::Explain if is("create") => Self::Create,
            Self::Explain if is("query") || is("plan") => Self::Explain,
            Self::Create if is("temp") || is("temporary") => Self::Create,
            Self::Create if is("trigger") => Self::Trigger,
            _ => Self::Statement,
        }
    }
}

/// The first token of `sql` after any whitespace, byte order marks and comments, and what follows
/// it. A quoted name or string keeps its quotes, and one that is not closed, like such a comment,
/// is a token up to the end.
fn next_token(mut sql: &str) -> Option<(&str, &str)> {
    loop {
        sql = sql.trim_start_matches(['\t', '\n', '\u{b}', '\u{c}', '\r', ' ', '\u{feff}']);
        if let Some(comment) = sql.strip_prefix("--") {
            sql = comment.split_once('\n').map_or("", |(_, rest)| rest);
        } else if let Some((_, rest)) = sql
            .strip_prefix("/*")
            .and_then(|comment| comment.split_once("*/"))
        {
            sql = rest;
        } else {
            break;
        }
    }
    let first = sql.chars().next()?;
    let up_to = |close| sql[1..].find(close).map_or(sql.len(), |at| at + 2);
    let length = match first {
        '\'' | '"' | '`' => up_to(first),
        '[' => up_to(']'),
        '/' if sql.starts_with("/*") => sql.len(),
        _ if is_in_word(first) => sql.find(|c| !is_in_word(c)).unwrap_or(sql.len()),
        _ => first.len_utf8(),
    };
    Some(sql.split_at(length))
}

fn is_in_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$' || !c.is_ascii()
}

/// Whether `token` is a quoted name, a string or a comment that runs to the end of the SQL.
fn is_open(token: &str) -> bool {
    let closed_by = |close| token.len() > 1 && token.ends_with(close);
    match token.chars().next() {
        Some(quote @ ('\'' | '"' | '`')) => !closed_by(quote),
        Some('[') => !closed_by(']'),
        _ => token.starts_with("/*"),
    }
}

/// What the tokens of some SQL show.
struct Walk {
    statements: usize,
    /// Where in the statements the SQL ends.
    place: Place,
    /// Where the last statement starts, when it has a quote or comment without its end.
    open_from: Option<usize>,
}

fn walk(sql: &str) -> Walk {
    let mut place = Place::BetweenStatements;
    let mut statements = 0;
    let mut start = 0;
    let mut open_from = None;
    let mut unread = sql;
    while let Some((token, rest)) = next_token(unread) {
        if place == Place::BetweenStatements && token != ";" {
            start = sql.len() - rest.len() - token.len();
            statements += usize::from(!token.starts_with("/*"));
        }
        open_from = is_open(token).then_some(start);
        place = place.after(token);
        unread = rest;
    }
    Walk {
        statements,
        place,
        open_from,
    }
}

/// Whether every statement in `sql` has its end. Holds for blank SQL and for comments alone.
pub fn is_finished(sql: &str) -> bool {
    walk(sql).place == Place::BetweenStatements
}

/// The statements of `sql` that can run, and the error for a last one that cannot, because it has a
/// quote or comment without its end.
pub fn split_open_statement(sql: &str) -> (&str, Result<(), NeverClosed>) {
    let Some(start) = walk(sql).open_from else {
        return (sql, Ok(()));
    };
    let (closed, open) = sql.split_at(start);
    let first_line = open.lines().next().unwrap_or_default().to_owned();
    (closed, Err(NeverClosed { first_line }))
}

/// Accepts `sql` when it holds one statement, with or without its final `;`. Errors with
/// [`NeverClosed`] when it has a quote or comment without its end, with [`DbError::BlankSql`] when
/// it holds no statement, and with [`DbError::SeveralStatements`] when it holds more than one.
pub fn single_statement(sql: &str) -> anyhow::Result<()> {
    split_open_statement(sql).1?;
    match walk(sql).statements {
        0 => Err(DbError::BlankSql.into()),
        1 => Ok(()),
        _ => Err(DbError::SeveralStatements.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_is_finished_when_its_last_statement_has_its_end() {
        for (sql, finished) in [
            ("SELECT\n  1\n;", true),
            ("SELECT 1", false),
            ("SELECT 1; SELECT 2", false),
            ("SELECT 1; SELECT 2; -- both", true),
            ("SELECT 'abc;", false),
            ("SELECT 'it''s';", true),
            ("SELECT /* hi; */ 1", false),
            ("SELECT 1; /* hi;", false),
            ("SELECT 1 -- hi;", false),
            ("SELECT 1 -- hi\n;", true),
            (r#"SELECT "a;b"#, false),
            ("SELECT `a;b", false),
            ("SELECT [a;b", false),
            (r#"SELECT "a;b", `a;b`, [a;b];"#, true),
            ("-- nothing", true),
            ("CREATE TABLE trigger_log(x);", true),
            ("CREATE TRIGGER t DELETE ON a BEGIN SELECT 1;", false),
            (
                "\u{feff}CREATE TRIGGER t DELETE ON a BEGIN SELECT 1;",
                false,
            ),
            ("\u{b}CREATE TRIGGER t DELETE ON a BEGIN SELECT 1;", false),
            (
                "create temp trigger t DELETE ON a BEGIN SELECT 1; END",
                false,
            ),
            (
                "/* c */ CREATE TEMP TRIGGER t DELETE ON a BEGIN SELECT CASE 1 WHEN 1 THEN 2 END; END;",
                true,
            ),
            (
                "EXPLAIN QUERY PLAN CREATE TRIGGER t DELETE ON a BEGIN SELECT 1;",
                false,
            ),
        ] {
            assert_eq!(is_finished(sql), finished, "{sql}");
        }
    }
}
