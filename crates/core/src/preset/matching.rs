//! Match a server-supplied Jinja `chat_template` against the user's instruct presets
//! by rendering both sides over a fixed canonical conversation, normalizing the result,
//! and scoring with normalized Levenshtein distance.

use std::fmt::Write as _;

use crate::text::error_chain;
use chrono::{DateTime, Utc};
use minijinja::syntax::SyntaxConfig;
use minijinja::{Environment, ErrorKind, State, UndefinedBehavior, Value, context};
use minijinja_contrib::pycompat::unknown_method_callback;
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

use crate::files::content_hash_hex;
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
    let mut after_bos = s;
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

#[derive(Debug, thiserror::Error)]
pub enum RenderTemplateError {
    #[error("failed to parse server chat_template: {0}")]
    Parse(minijinja::Error),

    #[error("failed to render server chat_template: {0}")]
    Render(minijinja::Error),

    #[error("server chat_template source exceeds {max_bytes} bytes (got {got})")]
    SourceTooLarge { max_bytes: usize, got: usize },

    #[error("server chat_template has more than {max} operators (got {got})")]
    TooManyOperators { max: usize, got: usize },

    #[error("failed to start the thread that renders the server chat_template")]
    Thread(#[source] std::io::Error),
}

// minijinja takes one fuel for an instruction and one for about 64 bytes of data, and refuses a
// repeated string (`{{ 'A' * N }}`) before it builds what the fuel cannot pay for. This allows
// about 1 MiB of text; the template fixtures of the tests take under 50 fuel.
//
// Three things are not paid for ahead of time. Python's `str.format` never checks the fuel, however
// wide the field it is asked for, so `call_python_method` leaves it out. The text of a list is
// charged for only once it is built, so a small template that nests lists or fills one with a long
// string can still use up the memory. Joining lists with `+` costs no more than any instruction,
// however long they get, so asking for the length of one can take minutes. minijinja 3.1 offers no
// bound for the last two; closing them needs one, or rendering in a process that can be stopped.
const RENDER_FUEL: u64 = 1024 * 1024 / 64;

// Reject oversized untrusted template source before parse/render. Real chat templates
// are a few KB; 256 KiB leaves headroom for verbose multi-modal templates.
const MAX_TEMPLATE_SOURCE_BYTES: usize = 256 * 1024;

// Fuel is spent only on rendering. Before that, minijinja parses and compiles a chain of operators
// with a level of recursion for each, in a time that grows with the square of their number: up to
// two seconds at this limit, many minutes for a source full of them. The largest chat template in
// llama.cpp's collection has about 7,000 as `count_operators` counts.
const MAX_TEMPLATE_OPERATORS: usize = 16 * 1024;

// Measured without optimization, a link of a chain takes up to 1.8 KiB of stack, 28 MiB for the
// longest chain, and a level of nested lists 1.1 KiB, 18 MiB for as many as the fuel pays for. The
// system only reserves the stack, on Windows too, and gives it memory where it is used.
const RENDER_STACK_BYTES: usize = 64 * 1024 * 1024;

/// Render a server-supplied Jinja `chat_template` string over the canonical conversation.
/// Uses `UndefinedBehavior::Lenient` so missing variables (`tools`, `documents`, etc.)
/// render as empty rather than raising. The Python methods in [`call_python_method`] can be called
/// on values, and [`raise_exception`] and [`strftime_now`] are there, as servers give both to
/// templates. The line break after a block and the indentation before it are dropped, as servers
/// drop them.
///
/// A template whose work and data need more than `RENDER_FUEL` is refused.
/// Source is rejected before parse when its size exceeds `MAX_TEMPLATE_SOURCE_BYTES` or its
/// operators exceed `MAX_TEMPLATE_OPERATORS`. The rest runs on a thread of its own, whose stack is
/// large enough for the longest chain of operators and the deepest list that are let through, but
/// not for printing a `namespace` that holds itself: that still ends the process.
fn render_jinja(template: &str) -> Result<String, RenderTemplateError> {
    if template.len() > MAX_TEMPLATE_SOURCE_BYTES {
        return Err(RenderTemplateError::SourceTooLarge {
            max_bytes: MAX_TEMPLATE_SOURCE_BYTES,
            got: template.len(),
        });
    }
    let operators = count_operators(template);
    if operators > MAX_TEMPLATE_OPERATORS {
        return Err(RenderTemplateError::TooManyOperators {
            max: MAX_TEMPLATE_OPERATORS,
            got: operators,
        });
    }
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(RENDER_STACK_BYTES)
            .spawn_scoped(scope, || render_on_this_stack(template))
            .map_err(RenderTemplateError::Thread)?
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// At least as many as the levels of recursion that expressions and `elif` branches of `template`
/// can take: every one needs one of these characters or words. Those in plain text count too, as
/// only minijinja's own lexer could tell them apart.
fn count_operators(template: &str) -> usize {
    const WORDS: [&str; 5] = ["and", "if", "is", "not", "or"];
    let words: usize = WORDS
        .iter()
        .map(|word| template.matches(word).count())
        .sum();
    words
        + template
            .matches(['+', '-', '*', '/', '%', '~', '|', '.', '[', '('])
            .count()
}

fn render_on_this_stack(template: &str) -> Result<String, RenderTemplateError> {
    let mut env = Environment::new();
    env.set_undefined_behavior(UndefinedBehavior::Lenient);
    env.set_fuel(Some(RENDER_FUEL));
    env.set_unknown_method_callback(call_python_method);
    env.add_function("raise_exception", raise_exception);
    env.add_function("strftime_now", strftime_now);
    env.set_syntax(
        SyntaxConfig::builder()
            .trim_blocks(true)
            .lstrip_blocks(true)
            .build()
            .map_err(RenderTemplateError::Parse)?,
    );
    let tmpl = env
        .template_from_str(template)
        .map_err(RenderTemplateError::Parse)?;
    // No system message, which avoids false mismatches on templates that silently drop system
    // messages (e.g., Mistral V3). Both the Jinja side (via add_generation_prompt) and the preset
    // side (last message is a user turn) append the assistant prompt, keeping both sides
    // structurally aligned.
    tmpl.render(context! {
        messages => vec![context! { role => "user", content => CANONICAL_USER }],
        bos_token => "",
        eos_token => "",
        add_generation_prompt => true,
    })
    .map_err(RenderTemplateError::Render)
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

/// Fails with `message`: how a template refuses a conversation.
fn raise_exception(message: &str) -> Result<Value, minijinja::Error> {
    Err(minijinja::Error::new(
        ErrorKind::InvalidOperation,
        message.to_owned(),
    ))
}

/// A date in `format`, a `strftime` format. It is always the same date, so that a template scores
/// the same on every day. Fails on a format that `chrono` does not know.
fn strftime_now(format: &str) -> Result<String, minijinja::Error> {
    let mut date = String::new();
    write!(date, "{}", DateTime::<Utc>::UNIX_EPOCH.format(format)).map_err(|_| {
        minijinja::Error::new(
            ErrorKind::InvalidOperation,
            format!("strftime_now cannot format a date as {format:?}"),
        )
    })?;
    Ok(date)
}

/// Render a preset over the scoring conversation (single user turn, no system).
///
/// Because the last message is a user turn, `render_segments` appends the output
/// sequence, mirroring what the Jinja side produces via `add_generation_prompt: true`.
///
/// The last output sequence is left out: a preset may hold reply instructions there, which no
/// server template has.
pub(crate) fn render_preset(preset: &InstructPreset) -> String {
    let preset = InstructPreset {
        last_output_sequence: String::new(),
        ..preset.clone()
    };
    let message = Message::new(Role::User, CANONICAL_USER.to_owned());
    preset.render_segments(&[&message], None).to_string()
}

pub const CONFIDENT_THRESHOLD: f64 = 0.98;
pub const BEST_GUESS_THRESHOLD: f64 = 0.85;

#[derive(Debug, Clone, PartialEq)]
pub enum MatchOutcome {
    Confident {
        preset: Uuid,
        name: String,
    },
    BestGuess {
        preset: Uuid,
        name: String,
        score: f64,
    },
    NoMatch,
    /// The server template cannot be parsed or rendered, so no preset was compared with it.
    Unreadable,
}

/// Render `server_template` and each preset over the canonical conversation, normalize,
/// score, and return the best outcome. Returns `NoMatch` if `presets` is empty, and
/// `Unreadable`, with a warning in the log, if the template cannot be rendered.
///
/// `current` wins a tie, so a preset in use is not replaced by an equal match.
///
/// Tiebreak (when multiple presets share the top score and the current preset is not among them):
/// 1. preset with the smallest sum of byte lengths across distinctive sequence fields
/// 2. alphabetical by `name` (deterministic fallback)
pub fn pick_best_match(
    server_template: &str,
    presets: &[Stored<InstructPreset>],
    current: Uuid,
) -> MatchOutcome {
    let server_rendered = match render_jinja(server_template) {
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
            (strsim::normalized_levenshtein(&server_norm, &norm), p)
        })
        .collect();

    if scored.is_empty() {
        return MatchOutcome::NoMatch;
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
            name: winner.preset.name.clone(),
        }
    } else if top_score >= BEST_GUESS_THRESHOLD {
        MatchOutcome::BestGuess {
            preset: winner.id,
            name: winner.preset.name.clone(),
            score: top_score,
        }
    } else {
        MatchOutcome::NoMatch
    }
}

/// Sum of byte lengths of the distinctive sequence fields that differentiate presets.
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

/// The content hash of the *normalized* server template. Stable across cosmetic
/// whitespace differences between two model files that ship the same logical template.
pub fn template_hash(server_template: &str) -> String {
    content_hash_hex(normalize(server_template).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preset::{builtin_instruct_presets, find_by_name};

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
    fn collapses_three_or_more_newlines_to_two() {
        assert_eq!(normalize("a\n\n\n\nb"), "a\n\nb");
    }

    #[test]
    fn does_not_lowercase() {
        assert_eq!(normalize("System User"), "System User");
    }

    #[test]
    fn nfc_normalizes_decomposed_chars() {
        let composed = "\u{00E9}"; // é
        let decomposed = "e\u{0301}"; // e + combining acute
        assert_eq!(normalize(decomposed), composed);
    }

    #[test]
    fn render_jinja_basic_chatml_template() {
        let template = "{% for m in messages %}<|im_start|>{{ m.role }}\n{{ m.content }}<|im_end|>\n{% endfor %}{% if add_generation_prompt %}<|im_start|>assistant\n{% endif %}";
        let out = render_jinja(template).unwrap();
        assert_eq!(
            out,
            "<|im_start|>user\nU<|im_end|>\n<|im_start|>assistant\n"
        );
    }

    #[test]
    fn render_jinja_lenient_on_unknown_variable() {
        // References `tools` which we don't supply.
        let template = "{% if tools %}HAS_TOOLS{% else %}NO_TOOLS{% endif %}";
        let out = render_jinja(template).unwrap();
        assert_eq!(out, "NO_TOOLS");
    }

    const LLAMA3_JINJA: &str = include_str!("matching_fixtures/llama3.jinja");
    const CHATML_JINJA: &str = include_str!("matching_fixtures/chatml.jinja");
    const MISTRAL_V3_JINJA: &str = include_str!("matching_fixtures/mistral_v3.jinja");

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
    fn pick_best_match_picks_the_preset_of_the_template_family() {
        let presets = builtin_instruct_presets();
        for (template, name) in [
            (LLAMA3_JINJA, "Llama 3 Instruct"),
            (CHATML_JINJA, "ChatML"),
            (MISTRAL_V3_JINJA, "Mistral V3-Tekken"),
        ] {
            match pick_best_match(template, &presets, Uuid::nil()) {
                MatchOutcome::Confident { preset, .. } | MatchOutcome::BestGuess { preset, .. } => {
                    assert_eq!(preset, id_of(name), "{name}");
                }
                other => panic!("expected match for the {name} template, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_template_that_uses_what_servers_offer_to_templates_is_matched() {
        let presets = builtin_instruct_presets();
        let chatml = MatchOutcome::Confident {
            preset: id_of("ChatML"),
            name: "ChatML".to_owned(),
        };
        for template in [
            "{% for m in messages %}{% if not m.content.startswith('<tool_response>') %}\
             <|im_start|>{{ m.role }}\n{{ m.content.strip() }}<|im_end|>\n{% endif %}{% endfor %}\
             <|im_start|>assistant\n",
            "{% macro turn(m) %}<|im_start|>{{ m.role }}\n{{ m.content }}<|im_end|>\n{% endmacro %}\
             {% for m in messages %}{{ turn(m) }}{% endfor %}<|im_start|>assistant\n",
            "{% set year = strftime_now('%Y') | int %}\
             {% for m in messages %}{% if m.role == 'tool' %}{% continue %}{% endif %}\
             {% if m.role == 'system' %}{{ raise_exception('No system role') }}{% endif %}\
             <|im_start|>{{ m.role }}\n{{ m.content }}<|im_end|>\n\
             {% if loop.last %}{% break %}{% endif %}{% endfor %}<|im_start|>assistant\n",
        ] {
            assert_eq!(
                pick_best_match(template, &presets, Uuid::nil()),
                chatml,
                "{template}"
            );
        }
    }

    #[test]
    fn a_template_laid_out_over_indented_lines_is_matched() {
        let template = "\
{% for m in messages %}
    {% if m.content %}
        {{- '<|im_start|>' + m.role + '\\n' + m.content + '<|im_end|>\\n' }}
    {% endif %}
{% endfor %}
{% if add_generation_prompt %}
    {{- '<|im_start|>assistant\\n' }}
{% endif %}
";
        assert_eq!(
            pick_best_match(template, &builtin_instruct_presets(), Uuid::nil()),
            MatchOutcome::Confident {
                preset: id_of("ChatML"),
                name: "ChatML".to_owned(),
            }
        );
    }

    #[test]
    fn pick_best_match_empty_preset_list_returns_no_match() {
        let outcome = pick_best_match(LLAMA3_JINJA, &[], Uuid::nil());
        assert_eq!(outcome, MatchOutcome::NoMatch);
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
        // ChatML-padded loses the tiebreak unless it is the current preset.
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
                name: "ChatML".to_owned(),
            }
        );
    }

    #[test]
    fn template_hash_pins_known_digest() {
        assert_eq!(
            template_hash("hello"),
            "ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f"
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
            let refused = render_jinja(template);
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
    fn a_template_that_refuses_the_conversation_or_a_date_format_says_why() {
        for (template, reason) in [
            ("{{ raise_exception('No user role') }}", "No user role"),
            ("{{ strftime_now('%Q') }}", "%Q"),
        ] {
            let refused = render_jinja(template).unwrap_err().to_string();
            assert!(refused.contains(reason), "{template}: {refused}");
        }
    }

    #[test]
    fn neither_a_chain_of_operators_nor_nested_lists_overflow_the_stack() {
        let chain = |first: &str, link: &str, last: &str, links: usize| {
            format!("{first}{}{last}", link.repeat(links))
        };
        let longest_sum = chain("{{ 1", "+1", " }}", MAX_TEMPLATE_OPERATORS);
        assert_eq!(
            render_jinja(&longest_sum).unwrap(),
            (MAX_TEMPLATE_OPERATORS + 1).to_string()
        );

        // A call takes the most stack of all links.
        let longest_calls = chain("{{ a", "()", " }}", MAX_TEMPLATE_OPERATORS);
        assert!(matches!(
            render_jinja(&longest_calls),
            Err(RenderTemplateError::Render(_))
        ));

        let nest = format!("{{% set x = {}x{} %}}", "[".repeat(70), "]".repeat(70));
        let nested_lists = chain("{% set x = 1 %}", &nest, "{{ x }}", 100);
        assert_eq!(render_jinja(&nested_lists).unwrap().len(), 2 * 7000 + 1);

        for too_long in [
            chain("{{ ", "-", "1 }}", MAX_TEMPLATE_SOURCE_BYTES - 7),
            chain("{{ 0", "or 0", " }}", MAX_TEMPLATE_OPERATORS + 1),
            chain(
                "{%if 0%}",
                "{%elif 0%}",
                "{%endif%}",
                MAX_TEMPLATE_OPERATORS,
            ),
        ] {
            assert!(matches!(
                render_jinja(&too_long),
                Err(RenderTemplateError::TooManyOperators { .. })
            ));
        }
    }

    #[test]
    fn rejects_template_source_over_max_bytes() {
        let huge = "x".repeat(MAX_TEMPLATE_SOURCE_BYTES + 1);
        let result = render_jinja(&huge);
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
        let out = render_jinja(&at_limit).unwrap();
        assert_eq!(out, at_limit);
    }
}
