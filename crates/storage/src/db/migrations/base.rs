//! The schema of 4.0.0 with its built-in rows, which every new database starts from.
//!
//! Released databases hold what this creates: a later version changes it with a migration of its
//! own, never here.

use adamantine_core::preset::{
    DEFAULT_CONTEXT_PRESET_ID, DEFAULT_INSTRUCT_PRESET_ID, OFF_REASONING_PRESET_ID,
    RAW_INSTRUCT_PRESET_ID, builtin_context_presets, builtin_instruct_presets,
    builtin_reasoning_presets,
};
use adamantine_core::sampling::{
    DEFAULT_SAMPLING_PRESET_ID, DEFAULT_SAMPLING_PRESET_NAME, SamplingParams,
};
use adamantine_core::session::now_iso8601;
use adamantine_core::system_prompt::{
    ASSISTANT_SYSTEM_PROMPT_ID, ASSISTANT_SYSTEM_PROMPT_NAME, ROLEPLAY_SYSTEM_PROMPT_ID,
    ROLEPLAY_SYSTEM_PROMPT_NAME,
};
use adamantine_core::text::folded_name;
use rusqlite::{Connection, params};

use crate::error::{DbError, Result, query_error};

/// Creates every table, index and trigger, and stores the built-in rows.
pub(super) fn create(conn: &Connection) -> Result<()> {
    conn.execute_batch(&schema())
        .map_err(query_error("failed to create the database schema"))?;
    store_sampling_preset(conn)?;
    store_instruct_presets(conn)?;
    store_context_presets(conn)?;
    store_reasoning_presets(conn)?;
    store_system_prompts(conn)
}

/// The tables with their indexes and triggers.
///
/// The key of a picture comes before its bytes, so that reading a row up to the key reads none of
/// the picture's overflow pages.
fn schema() -> String {
    format!(
        "CREATE TABLE system_prompts (
             id TEXT PRIMARY KEY NOT NULL,
             name TEXT NOT NULL,
             name_folded TEXT NOT NULL,
             content TEXT NOT NULL,
             builtin INTEGER NOT NULL,
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL
         );
         CREATE UNIQUE INDEX idx_system_prompts_name_folded ON system_prompts(name_folded);
         CREATE TRIGGER keep_built_in_system_prompts BEFORE DELETE ON system_prompts
         WHEN OLD.builtin
         BEGIN
             SELECT RAISE(ABORT, 'a built-in system prompt cannot be deleted');
         END;

         CREATE TABLE sampling_presets (
             id TEXT PRIMARY KEY NOT NULL,
             name TEXT NOT NULL,
             name_key TEXT NOT NULL,
             temperature REAL NOT NULL,
             top_k INTEGER NOT NULL,
             top_p REAL NOT NULL,
             min_p REAL NOT NULL,
             repeat_last_n INTEGER NOT NULL,
             repeat_penalty REAL NOT NULL,
             max_tokens INTEGER NOT NULL
         );
         CREATE UNIQUE INDEX idx_sampling_presets_name_key ON sampling_presets(name_key);
         CREATE TRIGGER keep_default_sampling_preset BEFORE DELETE ON sampling_presets
         WHEN OLD.id = '{DEFAULT_SAMPLING_PRESET_ID}'
         BEGIN
             SELECT RAISE(ABORT, 'the default sampling preset cannot be deleted');
         END;

         CREATE TABLE instruct_presets (
             id TEXT PRIMARY KEY NOT NULL,
             name TEXT NOT NULL,
             name_key TEXT NOT NULL,
             input_sequence TEXT NOT NULL,
             output_sequence TEXT NOT NULL,
             system_sequence TEXT NOT NULL,
             input_suffix TEXT NOT NULL,
             output_suffix TEXT NOT NULL,
             system_suffix TEXT NOT NULL,
             first_input_sequence TEXT NOT NULL,
             last_input_sequence TEXT NOT NULL,
             first_output_sequence TEXT NOT NULL,
             last_output_sequence TEXT NOT NULL,
             separator_sequence TEXT NOT NULL,
             stop_sequence TEXT NOT NULL,
             system_same_as_user INTEGER NOT NULL,
             sequences_as_stop_strings INTEGER NOT NULL
         );
         CREATE UNIQUE INDEX idx_instruct_presets_name_key ON instruct_presets(name_key);
         CREATE TRIGGER keep_default_instruct_preset BEFORE DELETE ON instruct_presets
         WHEN OLD.id = '{DEFAULT_INSTRUCT_PRESET_ID}'
         BEGIN
             SELECT RAISE(ABORT, 'the default instruct preset cannot be deleted');
         END;
         CREATE TRIGGER keep_raw_instruct_preset BEFORE DELETE ON instruct_presets
         WHEN OLD.id = '{RAW_INSTRUCT_PRESET_ID}'
         BEGIN
             SELECT RAISE(ABORT, 'the Raw instruct preset cannot be deleted');
         END;

         CREATE TABLE context_presets (
             id TEXT PRIMARY KEY NOT NULL,
             name TEXT NOT NULL,
             name_key TEXT NOT NULL,
             story_string TEXT NOT NULL
         );
         CREATE UNIQUE INDEX idx_context_presets_name_key ON context_presets(name_key);
         CREATE TRIGGER keep_default_context_preset BEFORE DELETE ON context_presets
         WHEN OLD.id = '{DEFAULT_CONTEXT_PRESET_ID}'
         BEGIN
             SELECT RAISE(ABORT, 'the default context preset cannot be deleted');
         END;

         CREATE TABLE reasoning_presets (
             id TEXT PRIMARY KEY NOT NULL,
             name TEXT NOT NULL,
             name_key TEXT NOT NULL,
             prefix TEXT NOT NULL,
             suffix TEXT NOT NULL
         );
         CREATE UNIQUE INDEX idx_reasoning_presets_name_key ON reasoning_presets(name_key);
         CREATE TRIGGER keep_default_reasoning_preset BEFORE DELETE ON reasoning_presets
         WHEN OLD.id = '{OFF_REASONING_PRESET_ID}'
         BEGIN
             SELECT RAISE(ABORT, 'the default reasoning preset cannot be deleted');
         END;

         CREATE TABLE characters (
             id TEXT PRIMARY KEY NOT NULL,
             name TEXT NOT NULL,
             name_key TEXT NOT NULL,
             description TEXT,
             personality TEXT,
             scenario TEXT,
             first_mes TEXT,
             mes_example TEXT,
             system_prompt TEXT,
             post_history_instructions TEXT,
             alternate_greetings TEXT,
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL,
             author_note TEXT,
             author_note_depth INTEGER NOT NULL DEFAULT 4,
             creator_notes TEXT,
             picture_key TEXT,
             picture_png BLOB,
             deleted_at TEXT
         );
         CREATE UNIQUE INDEX idx_characters_name_key ON characters(name_key)
             WHERE deleted_at IS NULL;

         CREATE TABLE personas (
             id TEXT PRIMARY KEY NOT NULL,
             name TEXT NOT NULL,
             name_key TEXT NOT NULL,
             persona TEXT NOT NULL,
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL,
             picture_key TEXT,
             picture_png BLOB,
             deleted_at TEXT
         );
         CREATE UNIQUE INDEX idx_personas_name_key ON personas(name_key)
             WHERE deleted_at IS NULL;

         CREATE TABLE worldbooks (
             id TEXT PRIMARY KEY NOT NULL,
             name TEXT NOT NULL,
             name_key TEXT NOT NULL,
             entries TEXT NOT NULL,
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL
         );
         CREATE UNIQUE INDEX idx_worldbooks_name_key ON worldbooks(name_key);

         CREATE TABLE regex_rules (
             id TEXT PRIMARY KEY NOT NULL,
             position INTEGER NOT NULL UNIQUE,
             name TEXT NOT NULL,
             pattern TEXT NOT NULL,
             replacement TEXT NOT NULL,
             scopes TEXT NOT NULL,
             targets TEXT NOT NULL,
             enabled INTEGER NOT NULL
         );

         CREATE TABLE macros (
             name TEXT NOT NULL,
             name_key TEXT NOT NULL,
             template TEXT NOT NULL
         );
         CREATE UNIQUE INDEX idx_macros_name_key ON macros(name_key);

         CREATE TABLE sessions (
             id TEXT PRIMARY KEY NOT NULL,
             display_name TEXT,
             head_id INTEGER,
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL,
             chat_mode TEXT NOT NULL DEFAULT 'round_robin',
             author_note TEXT,
             author_note_depth INTEGER NOT NULL DEFAULT 4,
             scenario TEXT,
             custom_name TEXT,
             sampling_preset_id TEXT NOT NULL DEFAULT '{DEFAULT_SAMPLING_PRESET_ID}'
                 REFERENCES sampling_presets(id),
             system_prompt_id TEXT NOT NULL DEFAULT '{ASSISTANT_SYSTEM_PROMPT_ID}'
                 REFERENCES system_prompts(id),
             persona_id TEXT REFERENCES personas(id) ON DELETE SET NULL
         );
         CREATE INDEX idx_sessions_sampling_preset ON sessions(sampling_preset_id);
         CREATE INDEX idx_sessions_system_prompt ON sessions(system_prompt_id);

         CREATE TABLE session_characters (
             session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
             character_id TEXT NOT NULL REFERENCES characters(id),
             attach_index INTEGER NOT NULL,
             talkativeness REAL NOT NULL DEFAULT 0.5,
             action_points REAL NOT NULL DEFAULT 0.0,
             PRIMARY KEY (session_id, character_id)
         );
         CREATE INDEX idx_session_characters_session
             ON session_characters(session_id, attach_index);
         CREATE INDEX idx_session_characters_character ON session_characters(character_id);

         CREATE TABLE session_worldbooks (
             session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
             worldbook_id TEXT NOT NULL REFERENCES worldbooks(id) ON DELETE CASCADE,
             PRIMARY KEY (session_id, worldbook_id)
         );
         CREATE INDEX idx_session_worldbooks_worldbook ON session_worldbooks(worldbook_id);

         CREATE TABLE messages (
             id INTEGER NOT NULL,
             session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
             parent_id INTEGER,
             preferred_child_id INTEGER,
             role TEXT NOT NULL,
             content TEXT NOT NULL,
             timestamp TEXT NOT NULL,
             thought_seconds INTEGER,
             pre_turn_action_points TEXT,
             speaker_id TEXT REFERENCES characters(id),
             PRIMARY KEY (session_id, id)
         );
         CREATE INDEX idx_messages_session ON messages(session_id);

         CREATE VIRTUAL TABLE messages_fts USING fts5(
             content,
             content='messages',
             content_rowid='rowid',
             tokenize='unicode61 remove_diacritics 2'
         );
         CREATE TRIGGER messages_fts_ai AFTER INSERT ON messages BEGIN
             INSERT INTO messages_fts(rowid, content) VALUES (new.rowid, new.content);
         END;
         CREATE TRIGGER messages_fts_ad AFTER DELETE ON messages BEGIN
             INSERT INTO messages_fts(messages_fts, rowid, content)
             VALUES('delete', old.rowid, old.content);
         END;
         CREATE TRIGGER messages_fts_au AFTER UPDATE OF content ON messages BEGIN
             INSERT INTO messages_fts(messages_fts, rowid, content)
             VALUES('delete', old.rowid, old.content);
             INSERT INTO messages_fts(rowid, content)
             VALUES (new.rowid, new.content);
         END;

         CREATE TABLE file_summaries (
             session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
             content_hash TEXT NOT NULL,
             basename TEXT NOT NULL,
             summary TEXT NOT NULL DEFAULT '',
             status TEXT NOT NULL,
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL,
             PRIMARY KEY (session_id, content_hash)
         );
         CREATE INDEX idx_file_summaries_status ON file_summaries(status);

         CREATE TABLE dismissed_template_prompts (
             template_hash TEXT PRIMARY KEY NOT NULL,
             dismissed_at INTEGER NOT NULL
         );"
    )
}

fn store_sampling_preset(conn: &Connection) -> Result<()> {
    let sampling = SamplingParams::default();
    conn.execute(
        "INSERT INTO sampling_presets
             (id, name, name_key, temperature, top_k, top_p, min_p, repeat_last_n, repeat_penalty,
              max_tokens)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            DEFAULT_SAMPLING_PRESET_ID.to_string(),
            DEFAULT_SAMPLING_PRESET_NAME,
            folded_name(DEFAULT_SAMPLING_PRESET_NAME),
            sampling.temperature,
            sampling.top_k,
            sampling.top_p,
            sampling.min_p,
            sampling.repeat_last_n,
            sampling.repeat_penalty,
            sampling.max_tokens,
        ],
    )
    .map(drop)
    .map_err(query_error("failed to store the Default sampling preset"))
}

fn store_instruct_presets(conn: &Connection) -> Result<()> {
    for stored in builtin_instruct_presets() {
        let (id, preset) = (stored.id, stored.preset);
        let stop_sequence =
            serde_json::to_string(&preset.stop_sequence).map_err(|source| DbError::Json {
                context: format!("failed to encode the stop sequence of instruct preset {id}"),
                source: source.into(),
            })?;
        conn.execute(
            "INSERT INTO instruct_presets
                 (id, name, name_key, input_sequence, output_sequence, system_sequence,
                  input_suffix, output_suffix, system_suffix, first_input_sequence,
                  last_input_sequence, first_output_sequence, last_output_sequence,
                  separator_sequence, stop_sequence, system_same_as_user,
                  sequences_as_stop_strings)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                id.to_string(),
                preset.name,
                folded_name(&preset.name),
                preset.input_sequence,
                preset.output_sequence,
                preset.system_sequence,
                preset.input_suffix,
                preset.output_suffix,
                preset.system_suffix,
                preset.first_input_sequence,
                preset.last_input_sequence,
                preset.first_output_sequence,
                preset.last_output_sequence,
                preset.separator_sequence,
                stop_sequence,
                preset.system_same_as_user,
                preset.sequences_as_stop_strings,
            ],
        )
        .map_err(query_error(format_args!(
            "failed to store the instruct preset {:?}",
            preset.name
        )))?;
    }
    Ok(())
}

fn store_context_presets(conn: &Connection) -> Result<()> {
    for stored in builtin_context_presets() {
        let (id, preset) = (stored.id, stored.preset);
        conn.execute(
            "INSERT INTO context_presets (id, name, name_key, story_string)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                id.to_string(),
                preset.name,
                folded_name(&preset.name),
                preset.story_string
            ],
        )
        .map_err(query_error(format_args!(
            "failed to store the context preset {:?}",
            preset.name
        )))?;
    }
    Ok(())
}

fn store_reasoning_presets(conn: &Connection) -> Result<()> {
    for stored in builtin_reasoning_presets() {
        let (id, preset) = (stored.id, stored.preset);
        conn.execute(
            "INSERT INTO reasoning_presets (id, name, name_key, prefix, suffix)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                id.to_string(),
                preset.name,
                folded_name(&preset.name),
                preset.prefix,
                preset.suffix
            ],
        )
        .map_err(query_error(format_args!(
            "failed to store the reasoning preset {:?}",
            preset.name
        )))?;
    }
    Ok(())
}

/// Stores the built-in system prompts, which hold no text until the user writes one.
fn store_system_prompts(conn: &Connection) -> Result<()> {
    let now = now_iso8601();
    for (id, name) in [
        (ASSISTANT_SYSTEM_PROMPT_ID, ASSISTANT_SYSTEM_PROMPT_NAME),
        (ROLEPLAY_SYSTEM_PROMPT_ID, ROLEPLAY_SYSTEM_PROMPT_NAME),
    ] {
        conn.execute(
            "INSERT INTO system_prompts
                 (id, name, name_folded, content, builtin, created_at, updated_at)
             VALUES (?1, ?2, ?3, '', 1, ?4, ?4)",
            params![id.to_string(), name, folded_name(name), now],
        )
        .map_err(query_error(format_args!(
            "failed to store the system prompt {name:?}"
        )))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use adamantine_core::preset::{
        ContextPreset, InstructPreset, NamedPreset, ReasoningPreset, Stored,
    };
    use rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER;

    use super::*;
    use crate::db::{Database, is_constraint, test_rows};

    fn sorted_by_name<T: NamedPreset>(mut rows: Vec<Stored<T>>) -> Vec<Stored<T>> {
        rows.sort_by(|a, b| a.preset.name().cmp(b.preset.name()));
        rows
    }

    #[test]
    fn a_new_database_holds_exactly_the_built_in_presets_as_they_are_bundled() {
        let db = Database::in_memory();

        assert_eq!(
            db.list_presets::<InstructPreset>().unwrap(),
            sorted_by_name(builtin_instruct_presets())
        );
        assert_eq!(
            db.list_presets::<ContextPreset>().unwrap(),
            sorted_by_name(builtin_context_presets())
        );
        assert_eq!(
            db.list_presets::<ReasoningPreset>().unwrap(),
            sorted_by_name(builtin_reasoning_presets())
        );
    }

    #[test]
    fn the_database_refuses_to_delete_the_rows_the_app_relies_on() {
        let db = Database::in_memory();

        for (table, id, name) in [
            (
                "sampling_presets",
                DEFAULT_SAMPLING_PRESET_ID,
                "default sampling preset",
            ),
            (
                "instruct_presets",
                DEFAULT_INSTRUCT_PRESET_ID,
                "default instruct preset",
            ),
            (
                "instruct_presets",
                RAW_INSTRUCT_PRESET_ID,
                "Raw instruct preset",
            ),
            (
                "context_presets",
                DEFAULT_CONTEXT_PRESET_ID,
                "default context preset",
            ),
            (
                "reasoning_presets",
                OFF_REASONING_PRESET_ID,
                "default reasoning preset",
            ),
            (
                "system_prompts",
                ASSISTANT_SYSTEM_PROMPT_ID,
                "built-in system prompt",
            ),
            (
                "system_prompts",
                ROLEPLAY_SYSTEM_PROMPT_ID,
                "built-in system prompt",
            ),
        ] {
            let error = db
                .conn()
                .execute(&format!("DELETE FROM {table} WHERE id = '{id}'"), [])
                .unwrap_err();

            assert!(
                is_constraint(&error, SQLITE_CONSTRAINT_TRIGGER),
                "{name}: {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains(&format!("{name} cannot be deleted")),
                "{name}: {error}"
            );
        }
    }

    #[test]
    fn every_preset_table_refuses_a_row_without_a_folded_name_or_with_a_taken_one() {
        let db = Database::in_memory();
        let conn = db.conn();

        for table in [
            "sampling_presets",
            "instruct_presets",
            "context_presets",
            "reasoning_presets",
        ] {
            let missing = conn
                .execute(
                    &format!("INSERT INTO {table} (id, name) VALUES ('twin', 'Twin')"),
                    [],
                )
                .unwrap_err()
                .to_string();
            let taken = conn
                .execute_batch(&format!(
                    "CREATE TEMP TABLE copy AS SELECT * FROM {table} LIMIT 1;
                     UPDATE temp.copy SET id = 'twin';
                     INSERT INTO {table} SELECT * FROM temp.copy;"
                ))
                .unwrap_err()
                .to_string();
            conn.execute_batch("DROP TABLE temp.copy").unwrap();

            assert!(
                missing.contains(&format!("NOT NULL constraint failed: {table}.name_key")),
                "{table}: {missing}"
            );
            assert!(
                taken.contains(&format!("UNIQUE constraint failed: {table}.name_key")),
                "{table}: {taken}"
            );
        }
    }

    #[test]
    fn deleting_a_session_deletes_its_cast_and_its_file_summaries() {
        let db = Database::in_memory();
        let conn = db.conn();
        test_rows::store_characters(conn, &["alice"]);
        conn.execute_batch(&format!(
            "INSERT INTO sessions (id, created_at, updated_at) VALUES ('s1', 'now', 'now');
             INSERT INTO session_characters (session_id, character_id, attach_index)
             VALUES ('s1', '{}', 0);
             INSERT INTO file_summaries
                 (session_id, content_hash, basename, summary, status, created_at, updated_at)
             VALUES ('s1', 'hash1', 'a.md', 'summary', 'done', 'now', 'now');
             DELETE FROM sessions;",
            test_rows::character("alice")
        ))
        .unwrap();

        let left: i64 = conn
            .query_row(
                "SELECT (SELECT COUNT(*) FROM session_characters)
                      + (SELECT COUNT(*) FROM file_summaries)",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(left, 0);
    }

    #[test]
    fn the_search_index_follows_the_messages() {
        let db = Database::in_memory();
        let conn = db.conn();
        conn.execute(
            "INSERT INTO sessions (id, created_at, updated_at) VALUES ('s1', 'now', 'now')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages (id, session_id, parent_id, preferred_child_id, role, content, timestamp)
             VALUES (0, 's1', NULL, NULL, 'user', 'hello redact world', 'now')",
            [],
        )
        .unwrap();

        let hits: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM messages_fts WHERE messages_fts MATCH 'redact'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(hits, 1, "INSERT trigger did not populate FTS");

        conn.execute(
            "UPDATE messages SET content = 'hello world' WHERE session_id = 's1' AND id = 0",
            [],
        )
        .unwrap();
        let hits_after_update: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM messages_fts WHERE messages_fts MATCH 'redact'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(hits_after_update, 0, "UPDATE trigger did not retokenize");

        conn.execute(
            "DELETE FROM messages WHERE session_id = 's1' AND id = 0",
            [],
        )
        .unwrap();
        let hits_after_delete: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM messages_fts WHERE messages_fts MATCH 'world'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(hits_after_delete, 0, "DELETE trigger did not purge FTS row");
    }

    #[test]
    fn a_dismissed_template_needs_a_hash() {
        let db = Database::in_memory();

        let error = db
            .conn()
            .execute(
                "INSERT INTO dismissed_template_prompts (template_hash, dismissed_at)
                 VALUES (NULL, 1)",
                [],
            )
            .unwrap_err();

        assert!(error.to_string().contains("NOT NULL"), "{error}");
    }
}
