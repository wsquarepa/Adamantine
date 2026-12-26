//! Restore… of Settings › Data & security (ADR-0024).
//!
//! The confirmation names the backup point and asks, for an archived chain, for the passkey it
//! was made with, which is checked off the foreground before anything changes. The restore then
//! runs as the restore data operation with the database lent to its worker (see
//! [`AppView::lend_database`]). The archived keys are never stored, remembered or written to
//! config.

use adamantine_app::backup_points::BackupPoint;
use adamantine_app::backup_restore::{RestoreError, restore_backup};
use adamantine_app::data_operation::{DataOperation, DataOperationGuard};
use adamantine_backup::BackupError;
use adamantine_backup::restore::SAFETY_COPY_FAILED;
use adamantine_core::crypto::KeySet;
use adamantine_core::text::error_chain;
use gpui::{App, Context, Window};
use gpui_component::notification::NotificationType as Level;

use super::AppView;
use super::row_operation::RowReport;
use crate::confirm::{self, Reported, Weight};
use crate::settings_modal::Row;

const RESTORE_PROGRESS: &str =
    "Restoring the backup point… The window takes input again when it is done.";
const STREAMING_NOTE: &str = "Wait for the reply to finish before restoring a backup point.";
const RESTORED: &str = "The backup point is restored. The replaced data is kept as a safety copy.";
const RESTORED_WITH_WARNING: &str = "The backup was restored with a warning";
const NOT_RUN: &str = "The restore did not run";
const RESTORE_TITLE: &str = "Restore backup point";
const RESTORE_VERB: &str = "Restore";
const PASSKEY_NOTE: &str = "Enter the passkey this backup was made with. It is used for this \
                            restore only and is not kept.";

/// What the question says about restoring the point `taken` then.
fn consequence(taken: &str) -> String {
    format!(
        "Restore your data from {taken}? Your current data is replaced and kept as a safety copy until \
         the next restore."
    )
}

/// What went wrong, without the path that the error's own text puts before the cause, or `None` for
/// an error whose text says it first.
fn plain_reason(error: &RestoreError) -> Option<String> {
    let RestoreError::Backup(error) = error else {
        return None;
    };
    match error {
        BackupError::DamagedFile { .. } => Some("a backup file is damaged".to_owned()),
        BackupError::Io { action, source, .. } => Some(format!("{action}: {source}")),
        BackupError::CopyLiveDatabase { source, .. } => {
            Some(format!("{SAFETY_COPY_FAILED}: {source}"))
        }
        BackupError::Write { action, source, .. } => {
            // The write's own error names a path again; what the system said is below it.
            let cause = std::error::Error::source(source)
                .map_or_else(|| source.to_string(), ToString::to_string);
            Some(format!("{action}: {cause}"))
        }
        BackupError::IndexRead { .. } | BackupError::IndexParse { .. } => {
            Some("the list of backup points could not be read".to_owned())
        }
        BackupError::SaltMissing { .. } => Some("the salt file is missing".to_owned()),
        _ => None,
    }
}

/// What to say of a restore that ended in `error`: that it did not run, or that it ran and then
/// could not be made safe on disk, which is a warning. A reason whose first line is not the whole
/// error has the whole below it.
fn report_of(error: &RestoreError) -> RowReport {
    let chain = error_chain(error);
    let reason = match plain_reason(error) {
        Some(plain) => format!("{plain}\n{chain}"),
        None => chain,
    };
    if error.is_restored() {
        RowReport::Reported {
            level: Level::Warning,
            title: RESTORED_WITH_WARNING,
            report: format!("{RESTORED_WITH_WARNING}: {reason}"),
        }
    } else {
        RowReport::Failed {
            title: NOT_RUN,
            reason,
        }
    }
}

impl AppView {
    /// Asks whether to restore `point`, over Settings, or says inline why it cannot be restored
    /// now.
    pub(super) fn ask_to_restore(
        &self,
        point: BackupPoint,
        taken: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(reason) = self.loan_refusal(STREAMING_NOTE, cx) {
            let report = RowReport::Failed {
                title: NOT_RUN,
                reason,
            };
            self.finish_row_operation(Row::BackupPoints, report, window, cx);
            return;
        }
        let this = cx.weak_entity();
        let body = consequence(taken);
        let is_archived = point.key_status.is_archived();
        let confirmed = move |question: Reported, window: &mut Window, cx: &mut App| {
            this.update(cx, |view, cx| {
                view.restore_confirmed(question, &point, window, cx)
            })
            .ok();
        };
        if is_archived {
            let body = format!("{body}\n\n{PASSKEY_NOTE}");
            let weight = Weight::Destroys;
            confirm::with_passkey(
                RESTORE_TITLE,
                body,
                RESTORE_VERB,
                weight,
                window,
                cx,
                confirmed,
            );
        } else {
            confirm::destructive_reported(RESTORE_TITLE, body, RESTORE_VERB, window, cx, confirmed);
        }
    }

    /// Restores `point` and closes `question`, which instead says why when the restore cannot
    /// start. The typed passkey of an archived chain is checked before anything changes.
    fn restore_confirmed(
        &mut self,
        question: Reported,
        point: &BackupPoint,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let operation = match self.begin_loan(DataOperation::Restore, STREAMING_NOTE, cx) {
            Ok(operation) => operation,
            Err(note) => {
                question.refuse(note, window, cx);
                return;
            }
        };
        let point_id = point.id.clone();
        if !point.key_status.is_archived() {
            question.finish(window, cx);
            self.start_restore(operation, point_id, None, window, cx);
            return;
        }
        self.check_passkey(
            question.clone(),
            point_id.clone(),
            operation,
            move |view, operation, archived, window, cx| {
                question.finish(window, cx);
                view.start_restore(operation, point_id, Some(archived), window, cx);
            },
            window,
            cx,
        );
    }

    fn start_restore(
        &mut self,
        operation: DataOperationGuard,
        point_id: String,
        archived: Option<KeySet>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.begin_row(Row::BackupPoints, cx);
        self.lend_database(
            operation,
            RESTORE_PROGRESS,
            move |path, keys| {
                let outcome = restore_backup(path, &point_id, keys, archived.as_ref());
                (point_id, outcome)
            },
            Self::finish_restore,
            window,
            cx,
        );
    }

    /// Says how the restore went.
    fn finish_restore(
        &mut self,
        (point_id, outcome): (String, Result<(), RestoreError>),
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let report = match outcome {
            Ok(()) => {
                tracing::info!(point_id = %point_id, result = "restored", "app_view.restore");
                RowReport::Said(RESTORED.to_owned())
            }
            Err(error) => {
                tracing::error!(point_id = %point_id, error = %error_chain(&error), "app_view.restore");
                report_of(&error)
            }
        };
        self.finish_row_operation(Row::BackupPoints, report, window, cx);
    }
}

#[cfg(test)]
mod tests {
    use adamantine_core::crypto::CryptoError;

    use super::*;

    #[test]
    fn a_failed_file_step_reads_as_a_sentence_before_its_cause() {
        let cause = || std::io::Error::other("no space");
        let io = |action| BackupError::Io {
            action,
            path: "/data".into(),
            source: cause(),
        };
        let write = BackupError::Write {
            action: "the list of backup points could not be written",
            path: "/data".into(),
            source: CryptoError::AtomicRename {
                path: "/data".into(),
                source: cause(),
            },
        };

        for (error, said) in [
            (
                io("a change could not be flushed to disk"),
                "a change could not be flushed to disk",
            ),
            (write, "the list of backup points could not be written"),
            (
                BackupError::CopyLiveDatabase {
                    path: "/data".into(),
                    source: cause(),
                },
                "the safety copy of your data could not be made",
            ),
        ] {
            let RowReport::Failed { reason, .. } = report_of(&error.into()) else {
                panic!("the restore did not run: {said}");
            };

            assert_eq!(
                reason.lines().next(),
                Some(format!("{said}: no space").as_str())
            );
        }
    }

    #[test]
    fn a_restore_that_failed_once_the_backup_was_in_place_is_not_said_to_have_failed() {
        let cause = || std::io::Error::other("no space");
        for (error, said) in [
            (
                BackupError::FlushReplacedDatabase(cause()),
                "the new database is in place",
            ),
            (
                BackupError::EarlierSafetyCopyKept {
                    path: "pre-restore-1.db".into(),
                    source: cause(),
                },
                "the backup is restored, but an earlier safety copy could not be removed",
            ),
        ] {
            let RowReport::Reported {
                level: Level::Warning,
                report,
                ..
            } = report_of(&error.into())
            else {
                panic!("the restored backup is reported with a warning: {said}");
            };

            assert!(
                report.starts_with(&format!("The backup was restored with a warning: {said}")),
                "{report}"
            );
        }
    }
}
