//! Tells whether SQL typed line by line is finished.
//!
//! Where a statement ends is for SQLite to say, when it prepares the SQL. It cannot say whether the
//! user has finished typing one: `rusqlite` offers no safe call of `sqlite3_complete`, and
//! preparing SQL does not answer it, because a table that does not exist is reported before an end
//! that is missing. So this module follows the rules of `sqlite3_complete`: a statement ends with
//! its `;`, and a trigger with the `;` after the `END` that closes its body. It departs from
//! them for a byte order mark before a token, which SQLite skips when it prepares the SQL and
//! `sqlite3_complete` takes for part of a word.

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
        sql = sql.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '\u{feff}');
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

/// Whether every statement in `sql` has its end. Holds for blank SQL and for comments alone.
pub fn is_finished(mut sql: &str) -> bool {
    let mut place = Place::BetweenStatements;
    while let Some((token, rest)) = next_token(sql) {
        place = place.after(token);
        sql = rest;
    }
    place == Place::BetweenStatements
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
