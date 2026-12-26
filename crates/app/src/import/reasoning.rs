//! The reasoning preset adapter: SillyTavern's thinking-block JSON.

use adamantine_core::preset::ReasoningPreset;

use super::FileContent;

/// A JSON object with both a `prefix` and a `suffix`.
pub(super) fn signature_matches(file: &FileContent<'_>) -> bool {
    file.json_object
        .as_ref()
        .is_some_and(|object| object.contains_key("prefix") && object.contains_key("suffix"))
}

/// "<prefix>…<suffix>".
pub(super) fn preview(preset: &ReasoningPreset) -> String {
    format!("{}\u{2026}{}", preset.prefix, preset.suffix)
}
