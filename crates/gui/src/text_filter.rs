//! What a search or filter field keeps.

use adamantine_core::text::contains_ignoring_case;

/// Whether `text` contains `query`, in any capitalisation and without the spaces around the query.
/// An empty query is in every text.
pub(crate) fn matches_query(text: &str, query: &str) -> bool {
    contains_ignoring_case(text, query.trim())
}
