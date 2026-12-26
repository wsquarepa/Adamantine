//! The expansion of the composer's Macros.

use adamantine_app::macros;
use gpui::Context;

use super::work::{Read, WritesHold};
use super::{AppView, Screen};
use crate::chat_view::PendingWrite;
use crate::library::editing::Arrival;

impl AppView {
    /// Expands a named invocation and gives its outcome back to the composer that submitted it.
    pub(super) fn run_macro(&mut self, invocation: &str, cx: &mut Context<Self>) {
        let invocation = invocation.to_owned();
        let typed = invocation.clone();
        let held = self.macro_lookup_gate.clone();
        let session = self.open_session_id().map(str::to_owned);
        self.read(
            Read::MacroExpansion,
            move |db| {
                if let Some(held) = held {
                    held.wait();
                }
                macros::expand_invocation(db, &typed)
            },
            move |view, expansion, window, cx| {
                if matches!(view.screen, Screen::Main)
                    && view.open_session_id() == session.as_deref()
                {
                    view.chat.update(cx, |chat, cx| {
                        chat.complete_macro(&invocation, expansion, window, cx);
                    });
                }
            },
            cx,
        );
    }

    /// Opens Library › Macros at a new draft, which Save and Cancel leave for the composer.
    pub(super) fn open_new_macro(&mut self, cx: &mut Context<Self>) {
        self.open_library(
            |library, window, cx| library.new_macro(Arrival::Outside, window, cx),
            cx,
        );
    }

    /// Holds the lookups of Macro submissions made from now until the returned hold is dropped, so
    /// a test can change the Session or screen while one is under way.
    #[doc(hidden)]
    pub fn hold_macro_lookups(&mut self) -> WritesHold {
        let (release, held) = PendingWrite::new();
        self.macro_lookup_gate = Some(held);
        WritesHold { _release: release }
    }
}
