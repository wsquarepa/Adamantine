//! The instruct, context and reasoning presets in use: reading the library, and turning the
//! choices and names that arrive from outside it into rows.

use std::path::Path;

use adamantine_core::config::Config;
use adamantine_core::crypto::DerivedKey;
use adamantine_core::preset::{
    ContextPreset, InstructPreset, NamedPreset, PresetKind, ReasoningPreset, Stored,
    builtin_context_presets, builtin_instruct_presets, builtin_reasoning_presets, find_by_name,
};
use adamantine_core::regex_rules::RegexRule;
use adamantine_core::sampling::{DEFAULT_SAMPLING_PRESET_ID, SamplingParams};
use adamantine_storage::DbError;
use adamantine_storage::db::Database;
use adamantine_storage::error::Result;
use thiserror::Error;
use uuid::Uuid;

use crate::data_dir::is_not_a_database;
use crate::regex_rules;

/// A preset a choice can name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresetOption {
    pub id: Uuid,
    pub name: String,
}

/// The presets of one kind, with the default that stands in for every choice naming none.
#[derive(Debug, Clone, PartialEq)]
struct Shelf<T> {
    rows: Vec<Stored<T>>,
    default: Stored<T>,
}

impl<T: NamedPreset + Clone> Shelf<T> {
    /// The shelf of `rows`. Errors with [`DbError::DefaultPresetMissing`] when the kind's default
    /// is not among them.
    fn new(rows: Vec<Stored<T>>) -> Result<Self> {
        let default = rows
            .iter()
            .find(|row| row.id == T::DEFAULT_ID)
            .cloned()
            .ok_or(DbError::DefaultPresetMissing {
                kind: T::KIND,
                id: T::DEFAULT_ID,
            })?;
        Ok(Self { rows, default })
    }

    /// A shelf of built-ins, which list their default first.
    fn built_in(rows: Vec<Stored<T>>) -> Self {
        let default = rows[0].clone();
        Self { rows, default }
    }

    fn by_id(&self, id: Uuid) -> Option<&Stored<T>> {
        self.rows.iter().find(|row| row.id == id)
    }

    /// The row whose UUID a stored choice holds.
    fn with_id(&self, choice: &str) -> Option<&Stored<T>> {
        self.by_id(Uuid::parse_str(choice).ok()?)
    }

    fn chosen(&self, choice: Option<&str>) -> &Stored<T> {
        choice
            .and_then(|choice| self.with_id(choice))
            .unwrap_or(&self.default)
    }

    fn unresolved(&self, setting: &'static str, choice: Option<&str>) -> Option<UnresolvedChoice> {
        let value = choice?;
        match self.with_id(value) {
            Some(_) => None,
            None => Some(UnresolvedChoice {
                setting,
                value: value.to_owned(),
                used: self.default.preset.name().to_owned(),
            }),
        }
    }

    fn options(&self) -> Vec<PresetOption> {
        let mut options: Vec<PresetOption> = self
            .rows
            .iter()
            .map(|row| PresetOption {
                id: row.id,
                name: row.preset.name().to_owned(),
            })
            .collect();
        options.sort_by_key(|option| option.name.to_lowercase());
        options
    }
}

/// A config setting that names no preset in the library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedChoice {
    /// The `config.toml` key.
    pub setting: &'static str,
    pub value: String,
    /// The name of the default that is used instead.
    pub used: String,
}

#[derive(Debug, Error)]
#[error("unknown instruct preset {name:?}; valid names: {}", .valid.join(", "))]
pub struct UnknownInstructPreset {
    pub name: String,
    pub valid: Vec<String>,
}

/// The instruct, context and reasoning presets, read once and then asked for choices.
#[derive(Debug, Clone, PartialEq)]
pub struct PresetLibrary {
    instruct: Shelf<InstructPreset>,
    context: Shelf<ContextPreset>,
    reasoning: Shelf<ReasoningPreset>,
}

impl PresetLibrary {
    /// Reads the library of `db`. Errors if a table cannot be read, or has lost its default
    /// ([`DbError::DefaultPresetMissing`]).
    pub fn load(db: &Database) -> Result<Self> {
        Ok(Self {
            instruct: Shelf::new(db.list_presets()?)?,
            context: Shelf::new(db.list_presets()?)?,
            reasoning: Shelf::new(db.list_presets()?)?,
        })
    }

    /// The presets as they are bundled, for a run that can read no database.
    pub fn builtin() -> Self {
        Self {
            instruct: Shelf::built_in(builtin_instruct_presets()),
            context: Shelf::built_in(builtin_context_presets()),
            reasoning: Shelf::built_in(builtin_reasoning_presets()),
        }
    }

    /// The instruct preset whose UUID `config` holds, or the default when it holds none that
    /// exists.
    pub fn instruct(&self, config: &Config) -> &Stored<InstructPreset> {
        self.instruct.chosen(config.instruct_preset.as_deref())
    }

    /// Every stored instruct preset.
    pub(crate) fn instruct_rows(&self) -> &[Stored<InstructPreset>] {
        &self.instruct.rows
    }

    /// The context preset whose UUID `config` holds, or the default when it holds none that
    /// exists.
    pub fn context(&self, config: &Config) -> &Stored<ContextPreset> {
        self.context.chosen(config.template_preset.as_deref())
    }

    /// The reasoning preset whose UUID `config` holds, or Off when it holds none that exists.
    pub fn reasoning(&self, config: &Config) -> &Stored<ReasoningPreset> {
        self.reasoning.chosen(config.reasoning_preset.as_deref())
    }

    /// Every preset of `kind`, ordered by name without regard to case.
    pub fn options(&self, kind: PresetKind) -> Vec<PresetOption> {
        match kind {
            PresetKind::Instruct => self.instruct.options(),
            PresetKind::Context => self.context.options(),
            PresetKind::Reasoning => self.reasoning.options(),
        }
    }

    /// The identity of the `kind` preset in use under `config`, which is the kind's default when
    /// the config names none that exists.
    pub fn chosen_id(&self, kind: PresetKind, config: &Config) -> Uuid {
        match kind {
            PresetKind::Instruct => self.instruct(config).id,
            PresetKind::Context => self.context(config).id,
            PresetKind::Reasoning => self.reasoning(config).id,
        }
    }

    /// The instruct preset a user typed the exact name of.
    pub fn instruct_named(
        &self,
        name: &str,
    ) -> std::result::Result<&Stored<InstructPreset>, UnknownInstructPreset> {
        find_by_name(&self.instruct.rows, name).ok_or_else(|| {
            let mut valid: Vec<String> = self
                .instruct
                .rows
                .iter()
                .map(|row| row.preset.name.clone())
                .collect();
            valid.sort_by_key(|name| name.to_lowercase());
            UnknownInstructPreset {
                name: name.to_owned(),
                valid,
            }
        })
    }

    /// The settings of `config` that hold no UUID of a preset here, in the order instruct,
    /// context, reasoning.
    pub fn unresolved_choices(&self, config: &Config) -> Vec<UnresolvedChoice> {
        [
            self.instruct.unresolved(
                PresetKind::Instruct.setting(),
                config.instruct_preset.as_deref(),
            ),
            self.context.unresolved(
                PresetKind::Context.setting(),
                config.template_preset.as_deref(),
            ),
            self.reasoning.unresolved(
                PresetKind::Reasoning.setting(),
                config.reasoning_preset.as_deref(),
            ),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

/// What a process without the writer lock reads from a database.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredPresets {
    /// The parameters of the Default sampling preset.
    pub sampling: SamplingParams,
    pub library: PresetLibrary,
    /// The regex rules in their order.
    pub regex_rules: Vec<RegexRule>,
}

/// The outcome of reading presets without the writer lock.
#[derive(Debug, Clone, PartialEq)]
pub enum StoredRead {
    Presets(Box<StoredPresets>),
    /// No writer has migrated the database far enough to hold the presets.
    NotMigrated,
    /// The supplied key does not open the database.
    WrongKey,
}

/// Reads the presets and regex rules of the database at `database_path` without migrating or
/// writing it. Returns a database error if an existing database cannot be read, including an
/// encrypted one read with no key; a supplied key that does not open it is
/// [`StoredRead::WrongKey`].
pub fn read_stored(database_path: &Path, key: Option<&DerivedKey>) -> Result<StoredRead> {
    match Database::open_for_reading(database_path, key) {
        Ok(db) => Ok(StoredRead::Presets(Box::new(StoredPresets {
            sampling: db.get_sampling_preset(DEFAULT_SAMPLING_PRESET_ID)?.params,
            library: PresetLibrary::load(&db)?,
            regex_rules: regex_rules::rules(&db)?,
        }))),
        Err(DbError::SchemaOutdated { .. }) => Ok(StoredRead::NotMigrated),
        Err(error) if key.is_some() && is_not_a_database(&error) => Ok(StoredRead::WrongKey),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use adamantine_core::config::Config;
    use adamantine_core::preset::{
        DEEPSEEK_REASONING_PRESET_ID, DEFAULT_CONTEXT_PRESET_ID, DEFAULT_INSTRUCT_PRESET_ID,
        OFF_REASONING_PRESET_ID, RAW_INSTRUCT_PRESET_ID,
    };
    use uuid::Uuid;

    use super::*;

    fn chosen(instruct: &str, context: &str, reasoning: &str) -> Config {
        Config {
            instruct_preset: Some(instruct.to_owned()),
            template_preset: Some(context.to_owned()),
            reasoning_preset: Some(reasoning.to_owned()),
            ..Config::default()
        }
    }

    fn ids(library: &PresetLibrary, config: &Config) -> [Uuid; 3] {
        [
            library.instruct(config).id,
            library.context(config).id,
            library.reasoning(config).id,
        ]
    }

    const DEFAULTS: [Uuid; 3] = [
        DEFAULT_INSTRUCT_PRESET_ID,
        DEFAULT_CONTEXT_PRESET_ID,
        OFF_REASONING_PRESET_ID,
    ];

    #[test]
    fn unset_choices_are_the_defaults_and_nothing_is_unresolved() {
        let library = PresetLibrary::builtin();

        assert_eq!(ids(&library, &Config::default()), DEFAULTS);
        assert_eq!(library.unresolved_choices(&Config::default()), []);
    }

    #[test]
    fn a_choice_that_names_no_preset_falls_back_to_the_default_and_is_reported() {
        let library = PresetLibrary::builtin();
        let gone = Uuid::new_v4().to_string();
        let config = chosen("ChatML", &gone, "");

        assert_eq!(ids(&library, &config), DEFAULTS);
        let reported: Vec<_> = library
            .unresolved_choices(&config)
            .into_iter()
            .map(|choice| (choice.setting, choice.value, choice.used))
            .collect();
        assert_eq!(
            reported,
            [
                (
                    "instruct_preset",
                    "ChatML".to_owned(),
                    "Mistral V3-Tekken".to_owned()
                ),
                ("template_preset", gone, "Default".to_owned()),
                ("reasoning_preset", String::new(), "Off".to_owned()),
            ]
        );
    }

    #[test]
    fn a_typed_instruct_name_is_matched_exactly_without_aliases() {
        let library = PresetLibrary::builtin();

        assert_eq!(
            library
                .instruct_named("Llama 3 Instruct")
                .unwrap()
                .preset
                .name,
            "Llama 3 Instruct"
        );
        assert!(library.instruct_named("llama 3 instruct").is_err());
        let error = library.instruct_named("mistral").unwrap_err();
        assert_eq!(
            error.to_string(),
            "unknown instruct preset \"mistral\"; valid names: Alpaca, ChatML, Llama 3 Instruct, \
             Mistral V3-Tekken, Phi, Raw"
        );
    }

    #[test]
    fn each_kind_lists_its_presets_by_name_and_names_the_one_in_use() {
        let library = PresetLibrary::builtin();
        let config = chosen(
            &RAW_INSTRUCT_PRESET_ID.to_string(),
            "gone",
            &DEEPSEEK_REASONING_PRESET_ID.to_string(),
        );

        for (kind, in_use) in [
            (PresetKind::Instruct, RAW_INSTRUCT_PRESET_ID),
            (PresetKind::Context, DEFAULT_CONTEXT_PRESET_ID),
            (PresetKind::Reasoning, DEEPSEEK_REASONING_PRESET_ID),
        ] {
            let options = library.options(kind);

            assert_eq!(library.chosen_id(kind, &config), in_use, "{kind:?}");
            assert!(options.iter().any(|option| option.id == in_use), "{kind:?}");
        }
        let names: Vec<String> = library
            .options(PresetKind::Reasoning)
            .into_iter()
            .map(|option| option.name)
            .collect();
        assert_eq!(names, ["DeepSeek", "Off"]);
        let unresolved: Vec<_> = library
            .unresolved_choices(&config)
            .into_iter()
            .map(|choice| choice.setting)
            .collect();
        assert_eq!(unresolved, ["template_preset"]);
    }

    #[test]
    fn a_library_without_a_default_does_not_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.db");
        let db = Database::open(&path, None).unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("DROP TRIGGER keep_default_context_preset; DELETE FROM context_presets;")
            .unwrap();

        let error = PresetLibrary::load(&db).unwrap_err();

        assert!(
            matches!(
                error,
                DbError::DefaultPresetMissing {
                    kind: PresetKind::Context,
                    id: DEFAULT_CONTEXT_PRESET_ID
                }
            ),
            "{error:?}"
        );
    }
}
