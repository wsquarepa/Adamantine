//! The context preset adapter: SillyTavern's context template JSON.

use adamantine_core::preset::ContextPreset;
use adamantine_core::text::counted;

use super::FileContent;

/// A JSON object with a `story_string`.
pub(super) fn signature_matches(file: &FileContent<'_>) -> bool {
    file.json_object
        .as_ref()
        .is_some_and(|object| object.contains_key("story_string"))
}

/// "N variables", the count of the distinct variables the story string uses.
pub(super) fn preview(preset: &ContextPreset) -> String {
    counted(preset.variable_names().len(), "variable")
}
