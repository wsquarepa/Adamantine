//! Handing the open database and key set to a worker: a restore or a database replace, which are
//! lent it to replace the file, and a passkey change, which re-keys it in place.
//!
//! A passkey change goes through the session's own connection, which stays open unless no key opens
//! the database afterwards, and its form covers the window in place of the dialog that names the
//! work. After a loan the database is
//! reopened as the unlock opens it (ADR-0002). The file summary the attachment viewer reads or
//! asks for has a connection of its own and is not waited for.

use std::path::Path;

use adamantine_app::data_dir;
use adamantine_app::data_operation::{DataOperation, DataOperationBusy, DataOperationGuard};
use adamantine_core::crypto::KeySet;
use adamantine_core::text::error_chain;
use gpui::{Context, Role, Window, div, prelude::*, px};
use gpui_component::dialog::DialogEntrance;

use super::row_operation::RowReport;
use super::unlock::{OpenedDatabase, fatal_failure};
use super::work::in_window;
use super::{AppView, OpenDirectory};
use crate::chat_view::EDIT_IS_OPEN;
use crate::launch::Failure;
use crate::library::request::StoredList;
use crate::open_dialogs::{close_dialog, open_dialog};
use crate::tokio_bridge;

pub const LOAN_PROGRESS_SELECTOR: &str = "database-loan-progress";

const BLOCKING_DIALOG_WIDTH: gpui::Pixels = px(380.);

impl AppView {
    /// Whether the window takes no input because the database is lent to a worker.
    pub fn input_blocked(&self) -> bool {
        self.loan_progress.is_some()
    }

    /// Why the database cannot be lent now: a reply streams, which `streaming` asks to wait for, an
    /// edit that changed is open, whose message may not be in the database that comes back, or
    /// another data operation runs. A write under way is no reason, as the loan waits for it, and
    /// neither is a reply that could not be stored, so that a broken database can be replaced.
    pub(super) fn loan_refusal(&self, streaming: &str, cx: &Context<Self>) -> Option<String> {
        let chat = self.chat.read(cx);
        if chat.is_generating() {
            return Some(streaming.to_owned());
        }
        if chat.has_unsaved_edit(cx) {
            return Some(EDIT_IS_OPEN.to_owned());
        }
        self.data_operations
            .running()
            .map(|running| DataOperationBusy { running }.to_string())
    }

    /// Begins `operation`, for [`Self::lend_database`], or says why the database cannot be lent
    /// now, as [`Self::loan_refusal`] does.
    pub(super) fn begin_loan(
        &self,
        operation: DataOperation,
        streaming: &str,
        cx: &Context<Self>,
    ) -> Result<DataOperationGuard, String> {
        match self.loan_refusal(streaming, cx) {
            Some(note) => Err(note),
            None => self
                .data_operations
                .begin(operation)
                .map_err(|busy| busy.to_string()),
        }
    }

    /// Lends the open database and keys to `work` on a worker thread, as the data operation
    /// `operation` holds, while the window takes no input and shows `progress`. The loan begins
    /// once every write asked for so far is over, and input is blocked before that, so no write is
    /// lost with the file that is replaced. `work` gets the data directory and the keys (`None` for
    /// a plaintext directory), says how it went, and cannot be cancelled. It runs with the
    /// session's connection closed, and those that [`Self::hand_over_database`] waits for.
    /// Afterwards the database is reopened, migrations and all, whether or not `work` succeeded,
    /// the sidebar and the open session reload, and then `finished` gets what `work` returned with
    /// the window taking input again.
    ///
    /// A database that cannot be reopened, or a worker that never returns it, leaves the app
    /// with no database: the error screen says so, after how the work went when it ended, and
    /// `finished` does not run.
    pub(super) fn lend_database<T: Send + 'static>(
        &mut self,
        operation: DataOperationGuard,
        progress: &'static str,
        work: impl FnOnce(&Path, Option<&KeySet>) -> (RowReport, T) + Send + 'static,
        finished: impl FnOnce(&mut Self, (RowReport, T), &mut Window, &mut Context<Self>) + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.block_input(progress, window, cx);
        self.work.forget_stored_reads();
        self.after_writes(
            move |view, window, cx| {
                view.lend_now(operation, progress, work, finished, window, cx);
            },
            cx,
        );
    }

    fn lend_now<T: Send + 'static>(
        &mut self,
        operation: DataOperationGuard,
        progress: &'static str,
        work: impl FnOnce(&Path, Option<&KeySet>) -> (RowReport, T) + Send + 'static,
        finished: impl FnOnce(&mut Self, (RowReport, T), &mut Window, &mut Context<Self>) + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(open) = self.session.open.take() else {
            // Only another data operation takes the database away, and `operation` keeps those out.
            tracing::error!(reason = "no_database_open", "app_view.database_loan");
            drop(operation);
            self.unblock_input(window, cx);
            self.release_held_close(window, cx);
            return;
        };
        self.hand_over_database(
            open,
            operation,
            progress,
            move |open| {
                let OpenDirectory {
                    directory,
                    database,
                    keys,
                    file_summaries: _,
                } = open;
                drop(database);
                let path = directory.path();
                let outcome = work(path, keys.as_ref());
                match data_dir::open_database(path, keys.as_ref().map(KeySet::db_key)) {
                    Ok(opened) => Ok((OpenedDatabase::read(directory, opened, keys), outcome)),
                    Err(error) => Err((outcome.0, fatal_failure(path, &error))),
                }
            },
            move |view, returned, window, cx| match returned {
                Ok((opened, outcome)) => {
                    view.take_in(opened);
                    view.reload_after_loan(window, cx);
                    finished(view, outcome, window, cx);
                }
                Err((report, error)) => view.lose_database(
                    format!(
                        "{}\n\nThe database could not be opened again: {error}",
                        report.text()
                    ),
                    window,
                    cx,
                ),
            },
            cx,
        );
    }

    /// Hands `open`, which was taken off the session, to `work` on a worker thread, as the data
    /// operation `operation` holds. The chat says `reason` meanwhile, and its condensing is
    /// stopped. `work` starts once the work of the chat and every [`Self::read`] have closed their
    /// connections. `done` gets what it returned once the operation has ended, in the same update,
    /// so that nothing can start before it has put the database and its keys back.
    ///
    /// A worker that panics takes the database with it: the error screen says so and `done` does
    /// not run.
    pub(super) fn hand_over_database<T: Send + 'static>(
        &mut self,
        open: OpenDirectory,
        operation: DataOperationGuard,
        reason: &'static str,
        work: impl FnOnce(OpenDirectory) -> T + Send + 'static,
        done: impl FnOnce(&mut Self, T, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) {
        // The writes waited for may have asked for reads of their own.
        self.work.forget_stored_reads();
        let stored_readers = self.work.take_stored_readers();
        // Disconnected first, so that nothing the chat begins from here on is left out.
        let in_flight = self.chat.update(cx, |chat, cx| {
            chat.disconnect(reason.to_owned(), cx);
            chat.take_in_flight()
        });
        // The writer lock outlives a worker that panics until the error screen says so.
        let lock = open.directory.clone();
        let worker = tokio_bridge::spawn_blocking(cx, move || {
            in_flight.wait();
            stored_readers.wait();
            work(open)
        });
        let window = self.window;
        cx.spawn(async move |this, cx| {
            let returned = worker.await;
            in_window(&this, window, cx, |view, window, cx| {
                let lent_to = operation.operation();
                drop(operation);
                view.unblock_input(window, cx);
                view.redraw_settings(cx);
                match returned {
                    Ok(returned) => done(view, returned, window, cx),
                    Err(error) => {
                        let failure = format!(
                            "The database was not handed back by {lent_to} ({}). Restart the app.",
                            error_chain(&error)
                        );
                        view.lose_database(failure, window, cx);
                    }
                }
                drop(lock);
                view.release_held_close(window, cx);
            });
        })
        .detach();
    }

    /// Runs `work` on a worker that has the database, as a passkey change does, for tests of one that
    /// panics.
    #[doc(hidden)]
    pub fn hand_over_for_test(
        &mut self,
        work: impl FnOnce() + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        let Ok(operation) = self.data_operations.begin(DataOperation::PasskeyChange) else {
            return;
        };
        let Some(open) = self.session.open.take() else {
            return;
        };
        self.hand_over_database(
            open,
            operation,
            "The database is lent to a test.",
            move |open| {
                work();
                open
            },
            |view, open, _, _| view.session.open = Some(open),
            cx,
        );
    }

    /// Covers the window with a dialog that names `progress` and that nothing dismisses.
    fn block_input(&mut self, progress: &'static str, window: &mut Window, cx: &mut Context<Self>) {
        let shown = open_dialog(window, cx, move |dialog, _, _| {
            dialog
                .w(BLOCKING_DIALOG_WIDTH)
                .entrance(DialogEntrance::None)
                .close_button(false)
                .overlay_closable(false)
                .keyboard(false)
                .on_ok(|_, _, _| false)
                .on_cancel(|_, _, _| false)
                .child(
                    div()
                        .id(LOAN_PROGRESS_SELECTOR)
                        .debug_selector(|| LOAN_PROGRESS_SELECTOR.to_owned())
                        .role(Role::Status)
                        .child(progress),
                )
        });
        self.loan_progress = Some(shown);
        cx.notify();
    }

    fn unblock_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(shown) = self.loan_progress.take() {
            close_dialog(shown, window, cx);
        }
    }

    /// Shows the error screen, which says `failure`, once the database did not come back. Nothing
    /// that needs it goes on, and another launch can take the directory.
    pub(super) fn lose_database(
        &mut self,
        failure: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        tracing::error!(error = %failure, "app_view.database_loan");
        self.hourly_backup = None;
        self.focus_availability = None;
        self.focus_requests = None;
        self.close_every_dialog(window, cx);
        self.show_failure(Failure::fatal(failure), window, cx);
    }

    /// Shows the database that is back on the session: its presets and reasoning display, the
    /// chat's connection, the sidebar, and the session that was open if it still exists, otherwise
    /// none, and reads again whatever else is on screen and lost its read to
    /// [`Work::forget_stored_reads`]. The composer's draft is left as it is.
    ///
    /// [`Work::forget_stored_reads`]: super::work::Work::forget_stored_reads
    pub(super) fn reload_after_loan(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.load_display(cx);
        self.connect_chat(cx);
        self.relist_sessions_after_loan(cx);
        self.read_library_lists([StoredList::Macros], cx);
        self.resume_template_decision(cx);
        if let Some(modal) = self.settings_modal().cloned() {
            self.publish_presets(&modal, window, cx);
            self.publish_personas(&modal, cx);
            self.read_dismissed_templates(cx);
        }
    }
}
