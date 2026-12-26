//! The SillyTavern master export adapter: one JSON file holding a user's instruct, context,
//! system prompt and reasoning settings, which becomes one item per contained object. It is
//! detected by its keys only, since no single kind covers its items.

use adamantine_core::preset::PresetKind;
use adamantine_core::system_prompt::SystemPromptFile;
use adamantine_storage::ObjectKind;
use serde::Deserialize;
use serde_json::{Map, Value};

use super::{FileContent, ImportError, ImportObject, preset};

type Read = fn(&FileContent<'_>, Map<String, Value>) -> Result<ImportObject, ImportError>;

/// The key of every object an export can hold, with what reads it, in the order an export's items
/// are listed.
const MEMBERS: [(&str, Read); 4] = [
    ("instruct", |file, member| {
        preset::parse(PresetKind::Instruct, file, member)
    }),
    ("context", |file, member| {
        preset::parse(PresetKind::Context, file, member)
    }),
    ("sysprompt", system_prompt),
    ("reasoning", |file, member| {
        preset::parse(PresetKind::Reasoning, file, member)
    }),
];

fn member<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a Map<String, Value>> {
    object.get(key).and_then(Value::as_object)
}

/// A JSON object with at least one of `instruct`, `context`, `sysprompt` and `reasoning` whose
/// value is an object.
pub(super) fn signature_matches(file: &FileContent<'_>) -> bool {
    file.json_object
        .as_ref()
        .is_some_and(|object| MEMBERS.iter().any(|(key, _)| member(object, key).is_some()))
}

/// The `sysprompt` object of an export.
#[derive(Deserialize)]
struct SystemPromptMember {
    name: String,
    #[serde(default)]
    content: String,
}

fn system_prompt(
    file: &FileContent<'_>,
    member: Map<String, Value>,
) -> Result<ImportObject, ImportError> {
    let SystemPromptMember { name, content } =
        preset::from_object(ObjectKind::SystemPrompt, file, member)?;
    Ok(ImportObject::ExportedSystemPrompt(SystemPromptFile {
        name,
        content,
    }))
}

/// One item per object of the export that is one of its four keys, in the order `instruct`,
/// `context`, `sysprompt`, `reasoning`. Other keys, and those four holding anything but an
/// object, are ignored.
///
/// Errors when the file is not UTF-8 or not a JSON object, or with
/// [`ImportError::InvalidPreset`] when one of the objects holds the wrong kind of value.
pub(super) fn parse(file: &FileContent<'_>) -> Result<Vec<ImportObject>, ImportError> {
    let object = file.object()?;
    MEMBERS
        .iter()
        .filter_map(|(key, read)| member(&object, key).map(|member| read(file, member.clone())))
        .collect()
}
