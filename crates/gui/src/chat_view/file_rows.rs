//! File snapshots in the message list. A file snapshot has no row of its own: each user message
//! is shown with the file snapshots right above it as chips among its header badges, and a run
//! of file snapshots with no user message after it, which only an import can produce, is shown
//! as a "File" row of chips.

use std::sync::Arc;

use adamantine_app::attachments::Attachment;
use adamantine_core::files::{RowKind, fold_file_snapshots as fold_runs, snapshot_file};
use adamantine_core::session::{NodeId, Role};
use adamantine_core::text::format_size;
use gpui::{
    Context, Div, ElementId, FocusHandle, InteractiveElement as _, ParentElement as _, Pixels,
    SharedString, StatefulInteractiveElement as _, Styled as _, Window, div, px,
};
use gpui_component::{ActiveTheme as _, Icon, Sizable as _, h_flex};
use gpui_kit_assets::IconName;

use super::composer::thousands_separated;
use super::viewer_summary::Holding;
use super::{ChatMessage, ChatView};
use crate::dialog_controls::revealed_on_focus;
use crate::theme;
use crate::theme::type_scale::SECONDARY_SIZE;

/// What a "File" row is called, in its label line and to a screen reader.
pub(super) const FILE_ROW_LABEL: &str = "Attachments";
const CHIP_HEIGHT: Pixels = px(22.);
const CHIP_PADDING_X: Pixels = px(6.);
const CHIP_GAP: Pixels = px(4.);
const CHIP_ICON_SIZE: Pixels = px(12.);
const CHIP_MAX_WIDTH: Pixels = px(240.);

/// A file's count of `tokens`, as its thumbnail and the viewer read it.
pub(crate) fn token_count(tokens: usize) -> String {
    format!("{} tokens", thousands_separated(tokens))
}

/// Names chip `chip` of message row `index`.
pub fn attachment_chip_selector(index: usize, chip: usize) -> String {
    format!("chat-message-{index}-file-{chip}")
}

/// Names the size on chip `chip` of message row `index`.
pub fn attachment_chip_size_selector(index: usize, chip: usize) -> String {
    format!("chat-message-{index}-file-{chip}-size")
}

/// A file attached to a message, as its chip shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachedFile {
    pub name: String,
    /// The text its file snapshot stores, which the attachment viewer shows.
    pub text: Arc<str>,
    /// The tokens of [`Self::text`] when they were counted as the file was attached. A file
    /// read from a stored snapshot has none until the viewer counts it.
    pub tokens: Option<usize>,
    /// The stored file snapshot, or `None` for one that is not stored yet.
    pub node_id: Option<NodeId>,
}

impl AttachedFile {
    pub(super) fn of(attachment: &Attachment) -> Self {
        Self {
            name: attachment.basename().to_owned(),
            text: attachment.text().into(),
            tokens: attachment.tokens(),
            node_id: None,
        }
    }

    /// The file `message` is the snapshot of, or `None` when it is no file snapshot.
    fn of_snapshot(message: &ChatMessage) -> Option<Self> {
        let file = snapshot_file(message.role, &message.stored_text)?;
        Some(Self {
            name: file.name.to_owned(),
            text: file.text.into(),
            tokens: None,
            node_id: message.node_id,
        })
    }

    /// What a screen reader calls its chip, which shows the two apart: "name, size".
    pub fn label(&self) -> String {
        format!("{}, {}", self.name, format_size(self.text.len() as u64))
    }
}

/// `messages`, a branch with a row per message, with each run of file snapshots taken out of it:
/// a run is the attachments of the user message right after it, or else a "File" row that stands
/// where its last snapshot was.
pub(super) fn fold_file_snapshots(messages: Vec<ChatMessage>) -> Vec<ChatMessage> {
    fold_runs(messages, AttachedFile::of_snapshot, |message| {
        message.role == Role::User
    })
    .into_iter()
    .map(|row| match row.kind {
        RowKind::Files => ChatMessage {
            text: String::new(),
            reasoning: None,
            attachments: row.files,
            ..row.item
        },
        RowKind::Message => ChatMessage {
            attachments: row.files,
            ..row.item
        },
    })
    .collect()
}

impl ChatMessage {
    /// Whether this is the "File" row of a run of file snapshots with no user message after it.
    pub fn is_file_row(&self) -> bool {
        self.role == Role::System && !self.attachments.is_empty()
    }
}

impl ChatView {
    /// The chips of `files` on row `index`, each its name and size, and each a tab stop that
    /// opens the attachment viewer on Enter, Space or a click.
    pub(super) fn file_chips(
        &self,
        index: usize,
        files: &[AttachedFile],
        cx: &Context<Self>,
    ) -> Div {
        let theme = cx.theme();
        h_flex()
            .flex_wrap()
            .gap(CHIP_GAP)
            .children(files.iter().enumerate().map(|(chip, file)| {
                let label = SharedString::from(file.label());
                let mut element = h_flex()
                    .id(ElementId::from(SharedString::from(
                        attachment_chip_selector(index, chip),
                    )))
                    .debug_selector(|| attachment_chip_selector(index, chip))
                    .role(gpui::Role::Button)
                    .aria_label(label.clone())
                    .cursor_pointer();
                if let Some(focus) = self.chip_focus(index, chip) {
                    element = element.track_focus(focus);
                }
                let element = theme::focus_ring(element, false, cx)
                    .focus_visible(|style| theme::focus_ring(style, true, cx))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        let return_to = view.chip_focus(index, chip).cloned();
                        view.open_chip(index, chip, return_to, window, cx);
                    }))
                    .h(CHIP_HEIGHT)
                    .max_w(CHIP_MAX_WIDTH)
                    // Narrower than its name where the row's column is.
                    .min_w_0()
                    .px(CHIP_PADDING_X)
                    .gap(CHIP_GAP)
                    .items_center()
                    .rounded(theme.radius)
                    .bg(theme.muted)
                    .text_size(SECONDARY_SIZE)
                    .text_color(theme.muted_foreground)
                    .child(Icon::new(IconName::FileText).with_size(CHIP_ICON_SIZE))
                    .child(
                        div()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis_middle()
                            .child(SharedString::from(file.name.clone())),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .debug_selector(|| attachment_chip_size_selector(index, chip))
                            .child(format_size(file.text.len() as u64)),
                    );
                revealed_on_focus(element)
            }))
    }

    fn chip_focus(&self, index: usize, chip: usize) -> Option<&FocusHandle> {
        self.open.rows.get(index)?.files.get(chip)
    }

    /// Whether chip `chip` of row `index` has the keyboard focus.
    pub fn chip_focused(&self, index: usize, chip: usize, window: &Window) -> bool {
        self.chip_focus(index, chip)
            .is_some_and(|focus| focus.is_focused(window))
    }

    /// Opens the viewer on chip `chip` of row `index`, and gives the focus back to `return_to`.
    /// Does nothing without one, as the row is gone then.
    pub(super) fn open_chip(
        &mut self,
        index: usize,
        chip: usize,
        return_to: Option<FocusHandle>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(file) = self
            .messages()
            .get(index)
            .and_then(|message| message.attachments.get(chip))
            .cloned()
        else {
            return;
        };
        let Some(return_to) = return_to else {
            return;
        };
        self.open_attachment_viewer(file, Holding::Stored, &return_to, window, cx);
    }
}
