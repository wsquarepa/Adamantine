//! The sampling preset adapter: one flat JSON object of a name and the sampling parameters.
//! Unlike the global preset kinds, every session links to one sampling preset, so replacing one
//! changes what those sessions send.

use adamantine_core::sampling::{SamplingOverrides, SamplingParams};
use adamantine_storage::ObjectKind;
use serde::Deserialize;

use super::{FileContent, ImportError, ImportObject, preset};
use crate::sampling_parameters::summary;
use crate::sampling_presets::SamplingDocument;

/// The sampling keys besides `temperature`, one of which a sampling file must hold.
const OTHER_KEYS: [&str; 6] = [
    "top_k",
    "top_p",
    "min_p",
    "repeat_last_n",
    "repeat_penalty",
    "max_tokens",
];

/// A JSON object with a `temperature` and at least one other sampling key, but without the first
/// message of a V1 card, which can carry such keys too.
pub(super) fn signature_matches(file: &FileContent<'_>) -> bool {
    file.json_object.as_ref().is_some_and(|object| {
        object.contains_key("temperature")
            && OTHER_KEYS.iter().any(|key| object.contains_key(*key))
            && !object.contains_key("first_mes")
    })
}

/// What the file holds: every parameter may be missing.
#[derive(Deserialize)]
struct SamplingFile {
    name: String,
    #[serde(flatten)]
    parameters: SamplingOverrides,
}

/// Reads the preset, naming it by the file stem when the file has no name. A parameter the file
/// lacks takes its value from [`SamplingParams::default`].
///
/// Errors with [`ImportError::InvalidPreset`] when a key holds the wrong kind of value, for
/// example a fractional `top_k`.
pub(super) fn parse(file: &FileContent<'_>) -> Result<ImportObject, ImportError> {
    let SamplingFile { name, parameters } =
        preset::from_object(ObjectKind::SamplingPreset, file, file.object()?)?;
    Ok(ImportObject::Sampling(SamplingDocument {
        name,
        params: SamplingParams::default().with_overrides(&parameters),
    }))
}

pub(super) fn preview(preset: &SamplingDocument) -> String {
    summary(&preset.params)
}
