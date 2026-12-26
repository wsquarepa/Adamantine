//! Match a server-supplied Jinja `chat_template` against the user's instruct presets
//! by rendering both sides over a fixed canonical conversation, normalizing the result,
//! and scoring with normalized Levenshtein distance.

use crate::text::error_chain;
use minijinja::value::Serde;
use minijinja::{Environment, ErrorKind, State, UndefinedBehavior, Value};
use minijinja_contrib::pycompat::unknown_method_callback;
use serde::Serialize;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

use crate::preset::{InstructPreset, Stored};
use crate::session::{Message, Role};

const BOS_PREFIXES: &[&str] = &[
    "<|begin_of_text|>",
    "<｜begin▁of▁sentence｜>",
    "[BOS]",
    "<s>",
];

/// Strip leading BOS-like prefix, NFC normalize, trim, collapse whitespace runs.
pub fn normalize(s: &str) -> String {
    let stripped_nul = s.trim_end_matches('\0');
    let mut after_bos = stripped_nul;
    for prefix in BOS_PREFIXES {
        if let Some(rest) = after_bos.strip_prefix(prefix) {
            after_bos = rest;
            break;
        }
    }
    let nfc: String = after_bos.nfc().collect();
    let trimmed = nfc.trim();
    collapse_whitespace(trimmed)
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut newline_run = 0_usize;
    let mut space_run = 0_usize;
    for ch in s.chars() {
        match ch {
            '\n' => {
                space_run = 0;
                newline_run += 1;
                if newline_run <= 2 {
                    out.push('\n');
                }
            }
            ' ' | '\t' => {
                newline_run = 0;
                space_run += 1;
                if space_run <= 1 {
                    out.push(' ');
                }
            }
            other => {
                newline_run = 0;
                space_run = 0;
                out.push(other);
            }
        }
    }
    out
}

/// The one user turn we feed both sides during matching.
const CANONICAL_USER: &str = "U";

#[derive(Debug, Clone, Serialize)]
struct CanonicalMessage {
    role: &'static str,
    content: &'static str,
}

#[derive(Debug, Clone, Serialize)]
struct CanonicalContext {
    messages: Vec<CanonicalMessage>,
    bos_token: &'static str,
    eos_token: &'static str,
    add_generation_prompt: bool,
}

impl CanonicalContext {
    /// A single user turn and no system message. Omitting system avoids false mismatches on
    /// templates that silently drop system messages (e.g., Mistral V3). Both the Jinja side (via
    /// add_generation_prompt) and the preset side (last message is a user turn) append the
    /// assistant prompt, keeping both sides structurally aligned.
    fn single_user_turn() -> Self {
        Self {
            messages: vec![CanonicalMessage {
                role: "user",
                content: CANONICAL_USER,
            }],
            bos_token: "",
            eos_token: "",
            add_generation_prompt: true,
        }
    }
}

/// Error returned when rendering a Jinja chat template fails.
#[derive(Debug, thiserror::Error)]
pub enum RenderTemplateError {
    #[error("failed to parse server chat_template: {0}")]
    Parse(minijinja::Error),

    #[error("failed to render server chat_template: {0}")]
    Render(minijinja::Error),

    #[error("server chat_template source exceeds {max_bytes} bytes (got {got})")]
    SourceTooLarge { max_bytes: usize, got: usize },
}

// minijinja takes one fuel for an instruction and one for about 64 bytes of data, and refuses a
// repeated string (`{{ 'A' * N }}`) before it builds what the fuel cannot pay for. This allows
// about 1 MiB of text; the template fixtures of the tests take under 50 fuel.
//
// Two things are not paid for ahead of time. Python's `str.format` never checks the fuel, however
// wide the field it is asked for, so `call_python_method` leaves it out. The text of a list is
// charged for only once it is built, so a small template that nests lists or fills one with a long
// string can still use up the memory. Fuel bounds no nesting depth either: thousands of chained
// operators overflow the stack. minijinja 3.1 offers no bound for either; closing them needs one, or
// rendering in a process that can be stopped.
const RENDER_FUEL: u64 = 1024 * 1024 / 64;

// Reject oversized untrusted template source before parse/render. Real chat templates
// are a few KB; 256 KiB leaves headroom for verbose multi-modal templates.
const MAX_TEMPLATE_SOURCE_BYTES: usize = 256 * 1024;

/// Render a server-supplied Jinja `chat_template` string against the canonical context.
/// Uses `UndefinedBehavior::Lenient` so missing variables (`tools`, `documents`, etc.)
/// render as empty rather than raising. The Python methods in [`call_python_method`] can be called
/// on values.
///
/// A template whose work and data need more than `RENDER_FUEL` is refused.
/// Source size is rejected before parse when it exceeds `MAX_TEMPLATE_SOURCE_BYTES`.
fn render_jinja(template: &str, ctx: &CanonicalContext) -> Result<String, RenderTemplateError> {
    if template.len() > MAX_TEMPLATE_SOURCE_BYTES {
        return Err(RenderTemplateError::SourceTooLarge {
            max_bytes: MAX_TEMPLATE_SOURCE_BYTES,
            got: template.len(),
        });
    }
    let mut env = Environment::new();
    env.set_undefined_behavior(UndefinedBehavior::Lenient);
    env.set_fuel(Some(RENDER_FUEL));
    env.set_unknown_method_callback(call_python_method);
    let tmpl = env
        .template_from_str(template)
        .map_err(RenderTemplateError::Parse)?;
    tmpl.render(Serde(ctx)).map_err(RenderTemplateError::Render)
}

/// The Python methods of strings, lists and dicts, without `str.format`: see `RENDER_FUEL`.
fn call_python_method(
    state: &mut State,
    value: &Value,
    method: &str,
    args: &[Value],
) -> Result<Value, minijinja::Error> {
    if method == "format" {
        return Err(ErrorKind::UnknownMethod.into());
    }
    unknown_method_callback(state, value, method, args)
}

/// Render a preset over the scoring conversation (single user turn, no system).
///
/// Because the last message is a user turn, `render_continuation` appends the output
/// sequence, mirroring what the Jinja side produces via `add_generation_prompt: true`.
///
/// The last output sequence is left out: a preset may hold reply instructions there, which no
/// server template has.
pub(crate) fn render_preset(preset: &InstructPreset) -> String {
    let preset = InstructPreset {
        last_output_sequence: String::new(),
        ..preset.clone()
    };
    let messages = [Message::new(Role::User, CANONICAL_USER.to_owned())];
    let refs: Vec<&Message> = messages.iter().collect();
    preset.render_continuation(&refs, None)
}

/// 0.0 (totally different) to 1.0 (identical) similarity score using normalized Levenshtein.
pub fn score(server_normalized: &str, preset_normalized: &str) -> f64 {
    strsim::normalized_levenshtein(server_normalized, preset_normalized)
}

pub const CONFIDENT_THRESHOLD: f64 = 0.98;
pub const BEST_GUESS_THRESHOLD: f64 = 0.85;

#[derive(Debug, Clone, PartialEq)]
pub enum MatchOutcome {
    Confident {
        preset: Uuid,
        score: f64,
    },
    BestGuess {
        preset: Uuid,
        score: f64,
    },
    NoMatch {
        best_score: f64,
    },
    /// The server template cannot be parsed or rendered, so no preset was compared with it.
    Unreadable,
}

/// Render `server_template` and each preset against the canonical context, normalize,
/// score, and return the best outcome. Returns `NoMatch { best_score: 0.0 }` if `presets` is
/// empty, and `Unreadable`, with a warning in the log, if the template cannot be rendered.
///
/// `current` is the preset currently active in the caller. When it
/// appears in the tie set, spec edge case 3 applies: the current preset wins so the caller's
/// "already-current" check suppresses the popup without any user-visible disruption.
///
/// Tiebreak (when multiple presets share the top score and the current preset is not among them):
/// 1. preset with the smallest sum of byte lengths across distinctive sequence fields
/// 2. alphabetical by `name` (deterministic fallback)
pub fn pick_best_match(
    server_template: &str,
    presets: &[Stored<InstructPreset>],
    current: Uuid,
) -> MatchOutcome {
    let ctx = CanonicalContext::single_user_turn();
    let server_rendered = match render_jinja(server_template, &ctx) {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(error = %error_chain(&err), "preset.matching.jinja_render_failed");
            return MatchOutcome::Unreadable;
        }
    };
    let server_norm = normalize(&server_rendered);

    let scored: Vec<(f64, &Stored<InstructPreset>)> = presets
        .iter()
        .map(|p| {
            let rendered = render_preset(&p.preset);
            let norm = normalize(&rendered);
            (score(&server_norm, &norm), p)
        })
        .collect();

    if scored.is_empty() {
        return MatchOutcome::NoMatch { best_score: 0.0 };
    }

    let top_score = scored
        .iter()
        .map(|(s, _)| *s)
        .fold(f64::NEG_INFINITY, f64::max);

    let mut top: Vec<&Stored<InstructPreset>> = scored
        .iter()
        .filter(|(s, _)| (*s - top_score).abs() < f64::EPSILON)
        .map(|(_, p)| *p)
        .collect();

    let winner = if let Some(current) = top.iter().find(|p| p.id == current) {
        *current
    } else {
        top.sort_by(|a, b| {
            sequence_length_sum(&a.preset)
                .cmp(&sequence_length_sum(&b.preset))
                .then_with(|| a.preset.name.cmp(&b.preset.name))
        });
        top[0]
    };

    if top_score >= CONFIDENT_THRESHOLD {
        MatchOutcome::Confident {
            preset: winner.id,
            score: top_score,
        }
    } else if top_score >= BEST_GUESS_THRESHOLD {
        MatchOutcome::BestGuess {
            preset: winner.id,
            score: top_score,
        }
    } else {
        MatchOutcome::NoMatch {
            best_score: top_score,
        }
    }
}

/// Sum of byte lengths of the distinctive sequence fields that differentiate presets.
///
/// Extracted because the `StopSequence` match adds enough branching to make the sort
/// closure unreadable if inlined.
fn sequence_length_sum(p: &InstructPreset) -> usize {
    p.input_sequence.len()
        + p.output_sequence.len()
        + p.system_sequence.len()
        + p.input_suffix.len()
        + p.output_suffix.len()
        + p.system_suffix.len()
        + match &p.stop_sequence {
            crate::preset::StopSequence::Single(s) => s.len(),
            crate::preset::StopSequence::Multiple(v) => v.iter().map(|s| s.len()).sum(),
        }
}

/// SHA-256 hex of the *normalized* server template. Stable across cosmetic
/// whitespace differences between two model files that ship the same logical template.
pub fn template_hash(server_template: &str) -> String {
    let normalized = normalize(server_template);
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preset::{builtin_instruct_presets, find_by_name};

    #[test]
    fn strips_trailing_nul() {
        assert_eq!(normalize("hello\0\0\0"), "hello");
    }

    #[test]
    fn strips_known_bos_prefixes() {
        assert_eq!(normalize("<|begin_of_text|>hello"), "hello");
        assert_eq!(normalize("<s>hello"), "hello");
        assert_eq!(normalize("[BOS]hello"), "hello");
        // DeepSeek's token has fullwidth bars.
        assert_eq!(
            normalize("<\u{FF5C}begin\u{2581}of\u{2581}sentence\u{FF5C}>hello"),
            "hello"
        );
    }

    #[test]
    fn trims_leading_and_trailing_whitespace() {
        assert_eq!(normalize("   hello   "), "hello");
    }

    #[test]
    fn collapses_repeated_spaces() {
        assert_eq!(normalize("a    b"), "a b");
    }

    #[test]
    fn collapses_three_or_more_newlines_to_two() {
        assert_eq!(normalize("a\n\n\n\nb"), "a\n\nb");
    }

    #[test]
    fn preserves_two_newlines_unchanged() {
        assert_eq!(normalize("a\n\nb"), "a\n\nb");
    }

    #[test]
    fn does_not_lowercase() {
        assert_eq!(normalize("System User"), "System User");
    }

    #[test]
    fn empty_input_returns_empty() {
        assert_eq!(normalize(""), "");
    }

    #[test]
    fn nfc_normalizes_decomposed_chars() {
        // "é" composed vs decomposed
        let composed = "\u{00E9}"; // é
        let decomposed = "e\u{0301}"; // e + combining acute
        assert_eq!(normalize(decomposed), composed);
    }

    #[test]
    fn render_jinja_basic_chatml_template() {
        let template = "{% for m in messages %}<|im_start|>{{ m.role }}\n{{ m.content }}<|im_end|>\n{% endfor %}{% if add_generation_prompt %}<|im_start|>assistant\n{% endif %}";
        let out = render_jinja(template, &CanonicalContext::single_user_turn()).unwrap();
        assert_eq!(
            out,
            "<|im_start|>user\nU<|im_end|>\n<|im_start|>assistant\n"
        );
    }

    #[test]
    fn render_jinja_lenient_on_unknown_variable() {
        // References `tools` which we don't supply.
        let template = "{% if tools %}HAS_TOOLS{% else %}NO_TOOLS{% endif %}";
        let out = render_jinja(template, &CanonicalContext::single_user_turn()).unwrap();
        assert_eq!(out, "NO_TOOLS");
    }

    #[test]
    fn render_jinja_parse_error_returns_err() {
        let bad = "{% for m in messages %}{{ m.role }}";
        assert!(render_jinja(bad, &CanonicalContext::single_user_turn()).is_err());
    }

    const LLAMA3_JINJA: &str = include_str!("matching_fixtures/llama3.jinja");
    const CHATML_JINJA: &str = include_str!("matching_fixtures/chatml.jinja");
    const MISTRAL_V3_JINJA: &str = include_str!("matching_fixtures/mistral_v3.jinja");
    const NONSENSE_JINJA: &str = include_str!("matching_fixtures/nonsense.jinja");

    fn id_of(name: &str) -> Uuid {
        find_by_name(&builtin_instruct_presets(), name).unwrap().id
    }

    /// `ChatML` and a copy that renders the same but has longer sequences, longer first.
    fn chatml_and_a_padded_copy() -> [Stored<InstructPreset>; 2] {
        let short = find_by_name(&builtin_instruct_presets(), "ChatML")
            .unwrap()
            .clone();
        let mut long = Stored {
            id: Uuid::new_v4(),
            preset: short.preset.clone(),
        };
        long.preset.name = "ChatML-padded".to_owned();
        long.preset.stop_sequence = crate::preset::StopSequence::Multiple(vec![
            "<|im_end|>".to_owned(),
            "[unused-padding-string-that-does-not-render]".to_owned(),
        ]);
        [long, short]
    }

    #[test]
    fn pick_best_match_llama3_template_picks_llama3_preset() {
        let presets = builtin_instruct_presets();
        let outcome = pick_best_match(LLAMA3_JINJA, &presets, Uuid::nil());
        match outcome {
            MatchOutcome::Confident { preset, .. } | MatchOutcome::BestGuess { preset, .. } => {
                assert_eq!(preset, id_of("Llama 3 Instruct"));
            }
            other => panic!("expected match for Llama-3 template, got {other:?}"),
        }
    }

    #[test]
    fn pick_best_match_chatml_template_picks_chatml_preset() {
        let presets = builtin_instruct_presets();
        let outcome = pick_best_match(CHATML_JINJA, &presets, Uuid::nil());
        match outcome {
            MatchOutcome::Confident { preset, .. } | MatchOutcome::BestGuess { preset, .. } => {
                assert_eq!(preset, id_of("ChatML"));
            }
            other => panic!("expected match for ChatML template, got {other:?}"),
        }
    }

    #[test]
    fn pick_best_match_mistral_template_picks_mistral_preset() {
        let presets = builtin_instruct_presets();
        let outcome = pick_best_match(MISTRAL_V3_JINJA, &presets, Uuid::nil());
        match outcome {
            MatchOutcome::Confident { preset, .. } | MatchOutcome::BestGuess { preset, .. } => {
                assert_eq!(preset, id_of("Mistral V3-Tekken"));
            }
            other => panic!("expected match for Mistral V3 template, got {other:?}"),
        }
    }

    #[test]
    fn pick_best_match_nonsense_template_returns_no_match() {
        let presets = builtin_instruct_presets();
        let outcome = pick_best_match(NONSENSE_JINJA, &presets, Uuid::nil());
        match outcome {
            MatchOutcome::NoMatch { best_score } => {
                assert!(best_score < BEST_GUESS_THRESHOLD, "score={best_score}");
            }
            other => panic!("expected NoMatch, got {other:?}"),
        }
    }

    #[test]
    fn a_template_with_string_methods_or_a_macro_is_matched() {
        let presets = builtin_instruct_presets();
        let chatml = MatchOutcome::Confident {
            preset: id_of("ChatML"),
            score: 1.0,
        };
        for template in [
            "{% for m in messages %}{% if not m.content.startswith('<tool_response>') %}\
             <|im_start|>{{ m.role }}\n{{ m.content.strip() }}<|im_end|>\n{% endif %}{% endfor %}\
             <|im_start|>assistant\n",
            "{% macro turn(m) %}<|im_start|>{{ m.role }}\n{{ m.content }}<|im_end|>\n{% endmacro %}\
             {% for m in messages %}{{ turn(m) }}{% endfor %}<|im_start|>assistant\n",
        ] {
            assert_eq!(
                pick_best_match(template, &presets, Uuid::nil()),
                chatml,
                "{template}"
            );
        }
    }

    #[test]
    fn pick_best_match_empty_preset_list_returns_no_match() {
        let outcome = pick_best_match(LLAMA3_JINJA, &[], Uuid::nil());
        assert_eq!(outcome, MatchOutcome::NoMatch { best_score: 0.0 });
    }

    #[test]
    fn pick_best_match_reports_invalid_jinja_as_unreadable() {
        let presets = builtin_instruct_presets();
        let outcome = pick_best_match("{% for m in messages %}{{ m.role }}", &presets, Uuid::nil());
        assert_eq!(outcome, MatchOutcome::Unreadable);
    }

    #[test]
    fn pick_best_match_tiebreak_prefers_shorter_sequence_sum() {
        // Two synthetic presets with identical rendering but different total sequence lengths.
        // stop_sequence is included in sequence_length_sum but never appears in the rendered
        // prompt, so padding it creates a length difference without changing rendered output.
        let presets = chatml_and_a_padded_copy();
        let outcome = pick_best_match(CHATML_JINJA, &presets, Uuid::nil());
        match outcome {
            MatchOutcome::Confident { preset, .. } | MatchOutcome::BestGuess { preset, .. } => {
                assert_eq!(
                    preset, presets[1].id,
                    "expected shorter preset to win tiebreak"
                );
            }
            other => panic!("expected match, got {other:?}"),
        }
    }

    #[test]
    fn pick_best_match_skips_tiebreak_when_current_is_in_tie_set() {
        // Two presets that render identically (ChatML and ChatML-padded from the tiebreak test).
        // Normally ChatML wins (shorter sequence sum). Here we set current to ChatML-padded,
        // which would lose the tiebreak, but the current-in-tie-set rule must return it instead
        // so the caller's "already-current" check suppresses any popup.
        let presets = chatml_and_a_padded_copy();
        let outcome = pick_best_match(CHATML_JINJA, &presets, presets[0].id);
        match outcome {
            MatchOutcome::Confident { preset, .. } | MatchOutcome::BestGuess { preset, .. } => {
                assert_eq!(
                    preset, presets[0].id,
                    "current-in-tie-set should win over tiebreak winner"
                );
            }
            other => panic!("expected match, got {other:?}"),
        }
    }

    #[test]
    fn reply_instructions_in_the_last_output_sequence_do_not_cost_a_preset_its_match() {
        let mut instructed = Stored {
            id: Uuid::new_v4(),
            ..find_by_name(&builtin_instruct_presets(), "ChatML")
                .unwrap()
                .clone()
        };
        instructed.preset.last_output_sequence =
            "<|im_start|>assistant\n[Two short paragraphs.]\n".to_owned();
        assert_eq!(
            pick_best_match(CHATML_JINJA, &[instructed.clone()], instructed.id),
            MatchOutcome::Confident {
                preset: instructed.id,
                score: 1.0
            }
        );
    }

    #[test]
    fn template_hash_pins_known_digest() {
        assert_eq!(
            template_hash("hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn template_hash_is_stable_across_whitespace_drift() {
        let a = "hello   world\n\n\n";
        let b = "  hello world\n\n";
        assert_eq!(template_hash(a), template_hash(b));
    }

    #[test]
    fn a_template_that_asks_for_huge_text_is_refused_before_it_is_built() {
        for (template, reason) in [
            ("{{ 'A' * 50000000 }}", ErrorKind::OutOfFuel),
            ("{{ 'AB' * 18446744073709551615 }}", ErrorKind::OutOfFuel),
            (
                "{{ '{:>100000000000000}'.format('x') }}",
                ErrorKind::UnknownMethod,
            ),
        ] {
            let refused = render_jinja(template, &CanonicalContext::single_user_turn());
            assert!(
                matches!(
                    &refused,
                    Err(RenderTemplateError::Render(error)) if error.kind() == reason
                ),
                "{template}: {:?}",
                refused.map(|rendered| rendered.len())
            );
        }
    }

    #[test]
    fn rejects_template_source_over_max_bytes() {
        let huge = "x".repeat(MAX_TEMPLATE_SOURCE_BYTES + 1);
        let result = render_jinja(&huge, &CanonicalContext::single_user_turn());
        match result {
            Err(RenderTemplateError::SourceTooLarge { max_bytes, got }) => {
                assert_eq!(max_bytes, MAX_TEMPLATE_SOURCE_BYTES);
                assert_eq!(got, MAX_TEMPLATE_SOURCE_BYTES + 1);
            }
            other => panic!("expected SourceTooLarge, got {other:?}"),
        }
    }

    #[test]
    fn render_jinja_accepts_source_at_max_bytes_boundary() {
        // A non-template string of exactly MAX bytes is still valid source: minijinja
        // treats plain text as a constant template. Confirms the check is exclusive (`>`).
        let at_limit = "x".repeat(MAX_TEMPLATE_SOURCE_BYTES);
        let out = render_jinja(&at_limit, &CanonicalContext::single_user_turn()).unwrap();
        assert_eq!(out, at_limit);
    }
}
