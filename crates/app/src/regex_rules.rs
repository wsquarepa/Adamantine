//! The regex rule store: the one ordered list of rules in the database.

use adamantine_core::regex_rules::{CompiledRule, RegexRule, SkipReason, compile_rules};
use adamantine_storage::db::Database;
use adamantine_storage::error::Result;
use uuid::Uuid;

/// The rules in their order without their UUIDs, as compiling and applying them takes them.
pub fn rules(db: &Database) -> Result<Vec<RegexRule>> {
    Ok(db
        .list_regex_rules()?
        .into_iter()
        .map(|stored| stored.rule)
        .collect())
}

/// Stores `rule` under a new UUID after the last rule and returns the UUID.
pub fn create(db: &Database, rule: &RegexRule) -> Result<Uuid> {
    let id = Uuid::new_v4();
    db.append_regex_rule(id, rule)?;
    Ok(id)
}

/// Stores a disabled copy of the rule, named its name followed by " (copy)", directly below it and
/// returns the copy's UUID. Returns `RegexRuleNotFound`.
pub fn duplicate(db: &mut Database, id: Uuid) -> Result<Uuid> {
    let copy = Uuid::new_v4();
    db.duplicate_regex_rule(id, copy)?;
    Ok(copy)
}

/// Compiles `rules` as [`compile_rules`] does and logs each rule it leaves out by its place in
/// the list counting from 1, the number the Library shows.
///
/// A rule's name, pattern and compile error (which quotes the pattern) are user content from the
/// database, so a skip logs only the rule's place.
pub(crate) fn compile(rules: &[RegexRule]) -> Vec<CompiledRule> {
    let result = compile_rules(rules);
    for skipped in &result.skipped {
        let position = skipped.position + 1;
        match skipped.reason {
            SkipReason::Disabled => tracing::debug!(
                position,
                result = "skipped",
                reason = "disabled",
                "regex.compile",
            ),
            SkipReason::InvalidPattern => tracing::warn!(
                position,
                result = "skipped",
                reason = "invalid_pattern",
                "regex.compile",
            ),
        }
    }
    result.compiled
}
