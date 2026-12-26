//! The change-passkey dialog's form: the current passkey, the new one and its confirmation.
//!
//! The form owns its masked inputs and reports a [`PasskeyDialogEvent`];
//! [`AppView`](crate::app_view::AppView) shows it in Settings, does the work and tells the form how
//! it went.

use std::path::PathBuf;

use gpui::{
    Context, Entity, EventEmitter, FocusHandle, Focusable as _, InteractiveElement as _,
    IntoElement, ParentElement, Pixels, Render, ScrollHandle, SharedString, Styled, Window, div,
    px,
};
use gpui_component::button::ButtonVariants as _;
use gpui_component::input::InputState;
use gpui_component::{Disableable as _, v_flex};
use zeroize::Zeroizing;

use crate::dialog_controls::{footer_bar, labelled_button, page};
use crate::feedback_line::{Tone, cut_line};
use crate::screens::{check_new_passkey, credential_field, submitting_passkey_input, take_text};

pub const PASSKEY_DIALOG_SELECTOR: &str = "passkey-dialog";
pub const PASSKEY_DIALOG_ERROR_SELECTOR: &str = "passkey-dialog-error";
pub const KEPT_COPIES_SELECTOR: &str = "passkey-dialog-kept-copies";
pub const CHANGE_PASSKEY_SELECTOR: &str = "passkey-dialog-change";
pub const CANCEL_PASSKEY_SELECTOR: &str = "passkey-dialog-cancel";

const TITLE: &str = "Change passkey";
const WARNING: &str = "Changing the passkey re-encrypts your sessions and backups. It cannot be \
    recovered if you forget it.";
/// What a passkey change leaves as it is: the `safety_files` that restores left. `None` when there are
/// none.
pub(crate) fn unchanged_safety_copies(safety_files: &[PathBuf]) -> Option<String> {
    to_delete(
        "The data that a restore replaced is not changed and opens with the passkey it had then, or \
         with none.",
        safety_files,
    )
}

/// What to know about the `copies` of earlier backup indexes that a passkey change could not move.
/// `None` when there are none.
pub(crate) fn unmoved_index_copies(copies: &[PathBuf]) -> Option<String> {
    to_delete(
        "A copy of an earlier backup index could not be moved to the new passkey, so the old one may \
         still open backups with it.",
        copies,
    )
}

/// `said` of `files`, with the advice to delete them, or `None` for no files.
fn to_delete(said: &str, files: &[PathBuf]) -> Option<String> {
    let paths: Vec<_> = files
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    (!paths.is_empty()).then(|| {
        format!(
            "{said} Delete it when you no longer need it: {}",
            paths.join(", ")
        )
    })
}

const PADDING_X: Pixels = px(20.);
const PADDING_Y: Pixels = px(8.);
const CURRENT_PROMPT: &str = "Enter your current passkey";
const CHANGING: &str = "Changing the passkey…";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasskeyDialogEvent {
    /// The entries are valid, and the form is busy until it hears how the change went.
    Submit,
    Cancel,
}

pub struct PasskeyDialog {
    current: Entity<InputState>,
    new: Entity<InputState>,
    confirmation: Entity<InputState>,
    /// What the change leaves as it is.
    kept: Option<SharedString>,
    error: Option<SharedString>,
    busy: bool,
    scroll: ScrollHandle,
}

impl EventEmitter<PasskeyDialogEvent> for PasskeyDialog {}

impl PasskeyDialog {
    /// `safety_files` are those of the directory's safety copies, which the form names.
    pub fn new(safety_files: &[PathBuf], window: &mut Window, cx: &mut Context<Self>) -> Self {
        let [current, new, confirmation] =
            ["Current passkey", "New passkey", "Confirm new passkey"].map(|placeholder| {
                submitting_passkey_input(
                    placeholder,
                    Self::submit,
                    |form| &mut form.error,
                    window,
                    cx,
                )
            });
        Self {
            current,
            new,
            confirmation,
            kept: unchanged_safety_copies(safety_files).map(Into::into),
            error: None,
            busy: false,
            scroll: ScrollHandle::new(),
        }
    }

    pub fn is_busy(&self) -> bool {
        self.busy
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn current_focus(&self, cx: &gpui::App) -> FocusHandle {
        self.current.read(cx).focus_handle(cx)
    }

    /// Asks for the change and enters the busy state, which lasts until [`Self::fail`] or the end
    /// of the form. A problem with what was typed is shown instead, and nothing is asked for.
    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let text = |input: &Entity<InputState>| Zeroizing::new(input.read(cx).text().to_string());
        let problem = if text(&self.current).is_empty() {
            Some((CURRENT_PROMPT, &self.current))
        } else {
            check_new_passkey(&text(&self.new), &text(&self.confirmation))
                .err()
                .map(|problem| {
                    (
                        problem.message(),
                        problem.field(&self.new, &self.confirmation),
                    )
                })
        };
        if let Some((message, field)) = problem {
            self.error = Some(message.into());
            field.update(cx, |state, cx| state.focus(window, cx));
        } else {
            self.busy = true;
            self.error = None;
            cx.emit(PasskeyDialogEvent::Submit);
        }
        cx.notify();
    }

    /// Hands over the current and the new passkey submitted. The current passkey's field is
    /// cleared; the new one and its confirmation stay for another try, until
    /// [`Self::clear_new_entries`] or [`Self::clear_entries`].
    pub fn take_entries(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> (Zeroizing<String>, Zeroizing<String>) {
        let new = Zeroizing::new(self.new.read(cx).text().to_string());
        (take_text(&self.current, window, cx), new)
    }

    /// Clears all three fields, for the end of the form. The window holds on to the input last
    /// focused, so dropping the form does not drop what is typed in it.
    pub fn clear_entries(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        take_text(&self.current, window, cx);
        self.clear_new_entries(window, cx);
    }

    /// Clears the new passkey and its confirmation.
    pub fn clear_new_entries(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        take_text(&self.new, window, cx);
        take_text(&self.confirmation, window, cx);
    }

    /// Leaves the busy state and shows why the change did not happen.
    pub fn fail(
        &mut self,
        message: impl Into<SharedString>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.busy = false;
        self.error = Some(message.into());
        self.current.update(cx, |state, cx| state.focus(window, cx));
        cx.notify();
    }
}

impl Render for PasskeyDialog {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let changing = self.busy.then(|| CHANGING.into());
        let said = changing.or_else(|| self.error.clone()).map(|reason| {
            cut_line(
                PASSKEY_DIALOG_ERROR_SELECTOR,
                TITLE,
                reason,
                if self.busy { Tone::Quiet } else { Tone::Failed },
            )
        });
        let cancel = labelled_button(CANCEL_PASSKEY_SELECTOR, None, "Cancel", None)
            .disabled(self.busy)
            .on_click(cx.listener(|_, _, _, cx| cx.emit(PasskeyDialogEvent::Cancel)));
        let change = labelled_button(CHANGE_PASSKEY_SELECTOR, None, TITLE, None)
            .primary()
            .disabled(self.busy)
            .on_click(cx.listener(|dialog, _, window, cx| dialog.submit(window, cx)));
        let fields = v_flex()
            .px(PADDING_X)
            .py(PADDING_Y)
            .gap_3()
            .child(WARNING)
            .children(self.kept.clone().map(|kept| {
                div()
                    .debug_selector(|| KEPT_COPIES_SELECTOR.to_owned())
                    .child(kept)
            }))
            .child(credential_field(&self.current).disabled(self.busy))
            .child(credential_field(&self.new).disabled(self.busy))
            .child(credential_field(&self.confirmation).disabled(self.busy));
        v_flex()
            .debug_selector(|| PASSKEY_DIALOG_SELECTOR.to_owned())
            .size_full()
            .child(page("passkey-dialog-fields", &self.scroll, fields))
            .child(footer_bar(None, said, [cancel, change], cx))
    }
}
