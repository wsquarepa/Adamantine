use serde::{Deserialize, Serialize};

use crate::segmented_text::SegmentedText;
use crate::session::{Message, Role};

#[derive(Clone, Copy, PartialEq, Eq)]
enum RenderMode {
    Complete,
    Continuation,
}

/// One or more stop sequences that terminate generation, accepting both single and array JSON forms.
/// Two are equal when they stand for the same sequences, whichever form each was written in.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StopSequence {
    Single(String),
    Multiple(Vec<String>),
}

impl Default for StopSequence {
    fn default() -> Self {
        Self::Multiple(Vec::new())
    }
}

impl PartialEq for StopSequence {
    fn eq(&self, other: &Self) -> bool {
        self.as_vec() == other.as_vec()
    }
}

impl StopSequence {
    /// The sequences that are not empty.
    pub fn as_vec(&self) -> Vec<String> {
        let sequences = match self {
            Self::Single(sequence) => std::slice::from_ref(sequence),
            Self::Multiple(sequences) => sequences,
        };
        sequences
            .iter()
            .filter(|sequence| !sequence.is_empty())
            .cloned()
            .collect()
    }
}

/// An instruct-mode prompt template defining input/output/system sequences and stop tokens.
///
/// Controls how multi-turn messages are formatted into a single prompt string for the
/// completions API. Supports first/last sequence overrides and `system_same_as_user` mode, in which
/// the system prompt opens the first user turn, or is a user turn of its own when there is none.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct InstructPreset {
    pub name: String,
    #[serde(default)]
    pub input_sequence: String,
    #[serde(default)]
    pub output_sequence: String,
    #[serde(default)]
    pub system_sequence: String,
    #[serde(default)]
    pub input_suffix: String,
    #[serde(default)]
    pub output_suffix: String,
    #[serde(default)]
    pub system_suffix: String,
    #[serde(default)]
    pub first_input_sequence: String,
    #[serde(default)]
    pub last_input_sequence: String,
    #[serde(default)]
    pub first_output_sequence: String,
    /// Opens the reply that is asked for, also when it is the first of the chat, so it may hold
    /// instructions for that reply alone.
    #[serde(default)]
    pub last_output_sequence: String,
    #[serde(default)]
    pub separator_sequence: String,
    #[serde(default)]
    pub stop_sequence: StopSequence,
    #[serde(default)]
    pub system_same_as_user: bool,
    #[serde(default)]
    pub sequences_as_stop_strings: bool,
}

impl InstructPreset {
    pub fn raw() -> Self {
        Self {
            name: "Raw".to_owned(),
            input_suffix: "\n".to_owned(),
            output_suffix: "\n".to_owned(),
            system_suffix: "\n".to_owned(),
            ..Default::default()
        }
    }

    pub fn render(&self, messages: &[&Message], system_prompt: Option<&str>) -> String {
        let system = system_prompt.map(SegmentedText::content);
        self.render_segments(messages, system.as_ref()).to_string()
    }

    pub fn render_continuation(
        &self,
        messages: &[&Message],
        system_prompt: Option<&str>,
    ) -> String {
        let system = system_prompt.map(SegmentedText::content);
        self.render_continuation_segments(messages, system.as_ref())
            .to_string()
    }

    /// The prompt that asks for a new reply to `messages`, with what this preset adds marked as
    /// the preset's. `system` keeps its own marking.
    pub fn render_segments(
        &self,
        messages: &[&Message],
        system: Option<&SegmentedText>,
    ) -> SegmentedText {
        self.render_with_mode(messages, system, RenderMode::Complete)
    }

    /// As [`Self::render_segments`], for a prompt that continues the last reply in `messages`.
    pub fn render_continuation_segments(
        &self,
        messages: &[&Message],
        system: Option<&SegmentedText>,
    ) -> SegmentedText {
        self.render_with_mode(messages, system, RenderMode::Continuation)
    }

    fn render_with_mode(
        &self,
        messages: &[&Message],
        system_prompt: Option<&SegmentedText>,
        mode: RenderMode,
    ) -> SegmentedText {
        let mut prompt = SegmentedText::default();
        let msg_count = messages.len();
        let opens_first_user_turn =
            self.system_same_as_user && messages.iter().any(|msg| msg.role == Role::User);
        if let Some(sys) = system_prompt
            && !opens_first_user_turn
        {
            prompt.push_preset(self.effective_system_sequence());
            prompt.extend(sys);
            prompt.push_preset(self.effective_system_suffix());
        }

        let mut is_first_user = true;
        let mut is_first_assistant = true;

        for (i, msg) in messages.iter().enumerate() {
            let is_last = i == msg_count - 1;

            if i > 0 {
                prompt.push_preset(&self.separator_sequence);
            }

            match msg.role {
                Role::User => {
                    let seq = self.select_input_sequence(is_first_user, is_last);
                    prompt.push_preset(seq);

                    if let Some(sys) = system_prompt
                        && is_first_user
                        && opens_first_user_turn
                    {
                        prompt.extend(sys);
                        prompt.push_preset("\n\n");
                    }

                    prompt.push_content(&msg.content);
                    prompt.push_preset(&self.input_suffix);
                    is_first_user = false;
                }
                Role::Assistant => {
                    let is_continued = is_last && mode == RenderMode::Continuation;
                    let seq = self.select_output_sequence(is_first_assistant, is_continued);
                    prompt.push_preset(seq);
                    prompt.push_content(&msg.content);
                    if !is_continued {
                        prompt.push_preset(&self.output_suffix);
                    }
                    is_first_assistant = false;
                }
                Role::System | Role::Summary => {
                    let seq = self.effective_system_sequence();
                    let suffix = self.effective_system_suffix();
                    prompt.push_preset(seq);
                    prompt.push_content(&msg.content);
                    prompt.push_preset(suffix);
                }
            }
        }

        let opens_a_reply = match mode {
            RenderMode::Complete => true,
            RenderMode::Continuation => messages
                .last()
                .is_some_and(|msg| msg.role != Role::Assistant),
        };
        if opens_a_reply {
            prompt.push_preset(self.select_output_sequence(is_first_assistant, true));
        }

        prompt
    }

    pub fn stop_tokens(&self) -> Vec<String> {
        let mut tokens = self.stop_sequence.as_vec();
        if self.sequences_as_stop_strings {
            let trimmed = self.input_sequence.trim();
            if !trimmed.is_empty() && !tokens.iter().any(|t| t == trimmed) {
                tokens.push(trimmed.to_owned());
            }
        }
        tokens
    }

    fn effective_system_sequence(&self) -> &str {
        if self.system_same_as_user || self.system_sequence.is_empty() {
            &self.input_sequence
        } else {
            &self.system_sequence
        }
    }

    fn effective_system_suffix(&self) -> &str {
        if self.system_same_as_user || self.system_suffix.is_empty() {
            &self.input_suffix
        } else {
            &self.system_suffix
        }
    }

    fn select_input_sequence(&self, is_first: bool, is_last: bool) -> &str {
        if is_first && !self.first_input_sequence.is_empty() {
            &self.first_input_sequence
        } else if is_last && !self.last_input_sequence.is_empty() {
            &self.last_input_sequence
        } else {
            &self.input_sequence
        }
    }

    fn select_output_sequence(&self, is_first: bool, is_last: bool) -> &str {
        if is_last && !self.last_output_sequence.is_empty() {
            &self.last_output_sequence
        } else if is_first && !self.first_output_sequence.is_empty() {
            &self.first_output_sequence
        } else {
            &self.output_sequence
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::session::{Message, Role};

    use super::*;
    use crate::preset::{Stored, builtin_instruct_presets, find_by_name};

    fn built_in(name: &str) -> InstructPreset {
        find_by_name(&builtin_instruct_presets(), name)
            .unwrap()
            .preset
            .clone()
    }

    fn user_msg(content: &str) -> Message {
        Message::new(Role::User, content.to_string())
    }

    fn assistant_msg(content: &str) -> Message {
        Message::new(Role::Assistant, content.to_string())
    }

    fn system_msg(content: &str) -> Message {
        Message::new(Role::System, content.to_string())
    }

    #[test]
    fn raw_preset_render() {
        let preset = InstructPreset::raw();
        let msgs = [user_msg("Hello"), assistant_msg("Hi there")];
        let refs: Vec<&_> = msgs.iter().collect();
        let output = preset.render(&refs, None);

        assert!(output.contains("Hello"), "user content missing");
        assert!(output.contains("Hi there"), "assistant content missing");
        assert!(
            !output.contains("<|"),
            "raw preset should not contain special tokens"
        );
    }

    #[test]
    fn chatml_render() {
        let preset = built_in("ChatML");
        let msgs = [
            system_msg("You are helpful."),
            user_msg("Hi"),
            assistant_msg("Hello!"),
        ];
        let refs: Vec<&_> = msgs.iter().collect();
        let output = preset.render(&refs, None);

        assert!(output.contains("<|im_start|>system"), "missing system tag");
        assert!(output.contains("<|im_start|>user"), "missing user tag");
        assert!(
            output.contains("<|im_start|>assistant"),
            "missing assistant tag"
        );
        assert!(
            output.contains("You are helpful."),
            "system content missing"
        );
        assert!(output.contains("Hi"), "user content missing");
        assert!(output.contains("Hello!"), "assistant content missing");
        assert!(output.contains("<|im_end|>"), "missing im_end tag");
    }

    #[test]
    fn llama3_render() {
        let preset = built_in("Llama 3 Instruct");
        let msgs = [user_msg("Hi"), assistant_msg("Hello!")];
        let refs: Vec<&_> = msgs.iter().collect();
        let output = preset.render(&refs, Some("System text"));

        assert!(
            output.contains("<|start_header_id|>system<|end_header_id|>"),
            "missing system header"
        );
        assert!(
            output.contains("<|start_header_id|>user<|end_header_id|>"),
            "missing user header"
        );
        assert!(
            output.contains("<|start_header_id|>assistant<|end_header_id|>"),
            "missing assistant header"
        );
        assert!(output.contains("System text"), "system prompt missing");
        assert!(output.contains("<|eot_id|>"), "missing eot_id");
    }

    #[test]
    fn system_prompt_injection() {
        let preset = built_in("ChatML");
        let msgs = [user_msg("Hi")];
        let refs: Vec<&_> = msgs.iter().collect();

        let without = preset.render(&refs, None);
        let with_sys = preset.render(&refs, Some("Be helpful."));

        assert!(
            !without.contains("Be helpful."),
            "system prompt should be absent"
        );
        assert!(
            with_sys.contains("Be helpful."),
            "system prompt should be present"
        );
    }

    #[test]
    fn stop_tokens_chatml() {
        let preset = built_in("ChatML");
        let tokens = preset.stop_tokens();

        assert!(
            tokens.iter().any(|t| t == "<|im_end|>"),
            "ChatML should have <|im_end|> stop token, got: {tokens:?}"
        );
        assert!(
            tokens.iter().any(|t| t.contains("<|im_start|>user")),
            "ChatML with sequences_as_stop_strings should include input_sequence, got: {tokens:?}"
        );
    }

    #[test]
    fn stop_tokens_llama3() {
        let preset = built_in("Llama 3 Instruct");
        let tokens = preset.stop_tokens();

        assert!(
            tokens.iter().any(|t| t == "<|eot_id|>"),
            "Llama 3 should have <|eot_id|> stop token, got: {tokens:?}"
        );
    }

    #[test]
    fn an_empty_stop_sequence_counts_for_nothing() {
        let stops = |texts: &[&str]| {
            StopSequence::Multiple(texts.iter().map(|text| (*text).to_owned()).collect())
        };
        let preset = InstructPreset {
            stop_sequence: stops(&["", "</s>"]),
            ..Default::default()
        };

        assert_eq!(preset.stop_sequence, stops(&["</s>"]));
        assert_eq!(preset.stop_tokens(), ["</s>"]);
    }

    #[test]
    fn instruct_preset_ignores_removed_keys() {
        let json = r#"{
            "name": "Legacy",
            "last_system_sequence": "x",
            "story_string_prefix": "x",
            "story_string_suffix": "x",
            "user_alignment_message": "x",
            "names_behavior": "x",
            "activation_regex": "x",
            "macro": true,
            "skip_examples": true
        }"#;
        let preset: InstructPreset = serde_json::from_str(json).expect("unknown keys are ignored");
        assert_eq!(preset.name, "Legacy");
    }

    #[test]
    fn with_no_messages_the_reply_is_opened_after_the_system_text() {
        for (name, prompt) in [
            (
                "ChatML",
                "<|im_start|>system\nSYSTEM-TEXT<|im_end|>\n<|im_start|>assistant\n",
            ),
            ("Mistral V3-Tekken", "[INST]SYSTEM-TEXT[/INST]"),
        ] {
            assert_eq!(built_in(name).render(&[], Some("SYSTEM-TEXT")), prompt);
        }
    }

    #[test]
    fn the_system_text_is_sent_once_with_and_without_a_user_message() {
        let (greeting, nudge) = (assistant_msg("Welcome."), system_msg("Reply as Eve."));
        let hi = user_msg("Hi");
        for Stored { preset, .. } in builtin_instruct_presets() {
            for (case, prompt) in [
                (
                    "a continued greeting",
                    preset.render_continuation(&[&greeting], Some("SYSTEM-TEXT")),
                ),
                (
                    "a group that speaks first",
                    preset.render(&[&greeting, &nudge], Some("SYSTEM-TEXT")),
                ),
                (
                    "a reply to the user",
                    preset.render(&[&greeting, &hi], Some("SYSTEM-TEXT")),
                ),
            ] {
                assert_eq!(
                    prompt.matches("SYSTEM-TEXT").count(),
                    1,
                    "{}, {case}: {prompt:?}",
                    preset.name
                );
            }
        }
    }

    #[test]
    fn multi_turn_conversation() {
        let preset = built_in("ChatML");
        let msgs = [
            user_msg("Turn 1"),
            assistant_msg("Reply 1"),
            user_msg("Turn 2"),
            assistant_msg("Reply 2"),
            user_msg("Turn 3"),
        ];
        let refs: Vec<&_> = msgs.iter().collect();
        let output = preset.render(&refs, None);

        for content in &["Turn 1", "Reply 1", "Turn 2", "Reply 2", "Turn 3"] {
            assert!(output.contains(content), "missing content: {content}");
        }

        let user_count = output.matches("<|im_start|>user").count();
        let assistant_count = output.matches("<|im_start|>assistant").count();
        assert_eq!(user_count, 3, "expected 3 user tags, got {user_count}");
        assert_eq!(
            assistant_count, 3,
            "expected 3 assistant tags, got {assistant_count}"
        );
    }

    #[test]
    fn special_characters_in_messages() {
        let preset = built_in("ChatML");
        let msgs = [
            user_msg("line1\nline2\nline3"),
            assistant_msg("<tag>content</tag> | pipe | test"),
        ];
        let refs: Vec<&_> = msgs.iter().collect();
        let output = preset.render(&refs, None);

        assert!(
            output.contains("line1\nline2\nline3"),
            "newlines should be preserved"
        );
        assert!(
            output.contains("<tag>content</tag> | pipe | test"),
            "angle brackets and pipes should be preserved"
        );
    }

    #[test]
    fn the_last_output_sequence_opens_only_the_reply_asked_for() {
        let preset = InstructPreset {
            input_sequence: "U:".to_owned(),
            output_sequence: "A:".to_owned(),
            first_output_sequence: "F:".to_owned(),
            last_output_sequence: "L:".to_owned(),
            ..Default::default()
        };
        let (ask, reply) = (user_msg("ask "), assistant_msg("reply "));

        assert_eq!(preset.render(&[&ask], None), "U:ask L:");
        assert_eq!(
            preset.render(&[&ask, &reply, &reply], None),
            "U:ask F:reply A:reply L:"
        );
        assert_eq!(
            preset.render_continuation(&[&ask, &reply], None),
            "U:ask L:reply "
        );
        assert_eq!(
            preset.render_continuation(&[&ask, &reply, &reply], None),
            "U:ask F:reply L:reply "
        );
    }

    #[test]
    fn after_a_reply_a_new_one_gets_its_header_and_a_continued_one_stays_open() {
        let preset = InstructPreset {
            name: "test".to_owned(),
            output_sequence: "A:".to_owned(),
            output_suffix: "\n".to_owned(),
            input_suffix: "\n".to_owned(),
            ..Default::default()
        };
        let msgs = [user_msg("Hello"), assistant_msg("Hi")];
        let refs: Vec<&_> = msgs.iter().collect();

        let complete = preset.render(&refs, None);
        let continuation = preset.render_continuation(&refs, None);

        assert!(
            complete.ends_with("A:Hi\nA:"),
            "the reply is closed and a new header follows, got: {complete:?}"
        );
        assert!(
            continuation.ends_with("A:Hi"),
            "continuation render should not append output_suffix on last assistant msg, got: {continuation:?}"
        );
    }
}
