//! The instruct preset adapter: SillyTavern's instruct template JSON.

use adamantine_core::preset::InstructPreset;
use adamantine_core::text::counted;

use super::FileContent;

/// A JSON object with an `input_sequence` or an `output_sequence`.
pub(super) fn signature_matches(file: &FileContent<'_>) -> bool {
    file.json_object.as_ref().is_some_and(|object| {
        object.contains_key("input_sequence") || object.contains_key("output_sequence")
    })
}

/// "N stop sequences", the count of the preset's stop sequences.
pub(super) fn preview(preset: &InstructPreset) -> String {
    counted(preset.stop_sequence.as_vec().len(), "stop sequence")
}
