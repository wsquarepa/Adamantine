//! What the preset adapters share: reading an instruct, context, reasoning or sampling preset, or
//! an object of a master export, from a JSON object. A story string with diagnostics is read as
//! given, and stored so, as [`crate::preset_store::create`] does.

use adamantine_core::preset::PresetKind;
use adamantine_storage::ObjectKind;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use super::{FileContent, ImportError, ImportKind, ImportObject};

pub(super) const EXTENSIONS: &[&str] = &["json"];

pub(super) const SIZE_CAP: u64 = 1024 * 1024;

const NAME_KEY: &str = "name";

/// Reads the preset of kind `kind` that `object` holds: a file's top-level object, or that of a
/// master export's member. Keys it has that `object` lacks are empty. Errors as [`from_object`]
/// does.
pub(super) fn parse(
    kind: PresetKind,
    file: &FileContent<'_>,
    object: Map<String, Value>,
) -> Result<ImportObject, ImportError> {
    let stored = ObjectKind::Preset(kind);
    match kind {
        PresetKind::Instruct => {
            from_object(stored, file, object).map(|preset| ImportObject::Instruct(Box::new(preset)))
        }
        PresetKind::Context => from_object(stored, file, object).map(ImportObject::Context),
        PresetKind::Reasoning => from_object(stored, file, object).map(ImportObject::Reasoning),
    }
}

/// What `object` holds of a `kind`, its name trimmed, and named by the file stem when `object`
/// has no `name` or a null one. Keys a `T` does not have are ignored.
///
/// Errors with [`ImportError::FileNameNotUtf8`] when a nameless preset's file stem is not UTF-8,
/// and with [`ImportError::InvalidPreset`] when a key holds the wrong kind of value.
pub(super) fn from_object<T: DeserializeOwned>(
    kind: ObjectKind,
    file: &FileContent<'_>,
    mut object: Map<String, Value>,
) -> Result<T, ImportError> {
    let name = match object.remove(NAME_KEY) {
        None | Some(Value::Null) => Value::String(file.name_from_stem()?),
        Some(Value::String(name)) => Value::String(name.trim().to_owned()),
        Some(other) => other,
    };
    object.insert(NAME_KEY.to_owned(), name);
    serde_json::from_value(Value::Object(object)).map_err(|source| ImportError::InvalidPreset {
        path: file.path.to_owned(),
        kind: ImportKind::Object(kind),
        source: source.into(),
    })
}
