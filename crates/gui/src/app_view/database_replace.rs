//! Replace database of Settings › Data & security (ADR-0003, ADR-0024) with a plaintext copy, as
//! Export database or `admc db dump` writes it.

use std::path::{Path, PathBuf};

use adamantine_app::backup_points::IndexUnavailable;
use adamantine_app::data_operation::DataOperation;
use adamantine_app::database_replace::{self, DatabaseReplaceError, NotACopy};
use adamantine_backup::snapshot::Snapshot;
use adamantine_config::ConfigError;
use adamantine_core::text::error_chain;
use gpui::{Context, PathPromptOptions, Window};
use gpui_component::notification::NotificationType as Level;

use super::AppView;
use super::feedback::TAKEN_IN_FULL;
use super::row_operation::RowReport;
use super::work::once_done;
use crate::confirm;
use crate::file_dialog::after_dialog;
use crate::settings_modal::Row;
use crate::tokio_bridge::{self, TokioBridgeError};

const REPLACE_TITLE: &str = "Replace database";
const REPLACE_VERB: &str = "Replace";
const REPLACE_PROGRESS: &str =
    "Replacing the database… The window takes input again when it is done.";
const STREAMING_NOTE: &str = "Wait for the reply to finish before replacing the database.";
const REPLACED: &str =
    "The database is replaced. A backup point of the data it replaced was taken first.";
const REPLACED_WITH_WARNING: &str = "The database was replaced with a warning";
const PROBLEM_TITLE: &str = "The database was not replaced";

/// Why a copy did not replace the database, or, when [`DatabaseReplaceError::is_replaced`], what
/// went wrong after it did.
#[derive(Debug, thiserror::Error)]
enum ReplaceError {
    #[error("The backup settings could not be read, so the database was not replaced")]
    BackupSettings(#[from] ConfigError),
    #[error("The database was not replaced")]
    Replace(#[from] DatabaseReplaceError),
}

/// What the confirmation says about replacing the database with the copy at `copy`.
fn consequence(copy: &Path) -> String {
    format!(
        "Replace your data with the copy in {}? A backup point of your current data is taken \
         first.",
        copy.display()
    )
}

/// What Settings says when the checks before the question refuse the replace.
fn refusal(error: DatabaseReplaceError) -> String {
    match &error {
        DatabaseReplaceError::SchemaMismatch { found, expected } => format!(
            "That copy has schema version {found}, and this version of the app uses {expected}. \
             Only a copy of the same version can replace the database."
        ),
        // The reason leads, and the path the error names goes below it.
        DatabaseReplaceError::ReadCopyVersion { .. }
        | DatabaseReplaceError::AnotherDatabase { .. } => {
            let summary = match error.not_a_copy() {
                Some(NotACopy::EncryptedOrNoDatabase) => {
                    "That file is encrypted, or is not an Adamantine database"
                }
                Some(NotACopy::AnotherDatabase) => {
                    "That file is not a copy of an Adamantine database"
                }
                None => "That file could not be read",
            };
            format!("{summary}\n{}", error_chain(&error))
        }
        DatabaseReplaceError::Backup(_) | DatabaseReplaceError::FindDatabase { .. } => {
            error_chain(&ReplaceError::from(error))
        }
        other => format!(
            "That file cannot replace the database: {}",
            error_chain(other)
        ),
    }
}

/// What to say of a replace that ended in `error`: that it did not happen, or that it did and then
/// could not be made safe on disk, which is a warning.
fn report_of(error: &ReplaceError) -> RowReport {
    match error {
        ReplaceError::Replace(error) if error.is_replaced() => RowReport::Reported {
            level: Level::Warning,
            title: REPLACED_WITH_WARNING,
            report: format!("{REPLACED_WITH_WARNING}: {}", error_chain(error)),
        },
        _ => problem_report(error_chain(error)),
    }
}

/// Logs how the replace went, and gives what to say of it and why the backup index cannot open, when
/// that is what stopped it.
fn how_it_went(
    outcome: Result<Option<Snapshot>, ReplaceError>,
) -> (RowReport, Option<IndexUnavailable>) {
    match outcome {
        Ok(backup) => {
            tracing::info!(backup = ?backup, result = "replaced", "app_view.replace_database");
            let report = if backup.is_some_and(Snapshot::found_base_unreadable) {
                RowReport::Warned(format!("The database is replaced. {TAKEN_IN_FULL}"))
            } else {
                RowReport::Said(REPLACED.to_owned())
            };
            (report, None)
        }
        Err(error) => {
            tracing::error!(error = %error_chain(&error), "app_view.replace_database");
            let report = report_of(&error);
            match error {
                ReplaceError::Replace(DatabaseReplaceError::IndexUnavailable(unavailable)) => {
                    (report, Some(unavailable))
                }
                _ => (report, None),
            }
        }
    }
}

fn problem_report(reason: String) -> RowReport {
    RowReport::Reported {
        level: Level::Error,
        title: PROBLEM_TITLE,
        report: reason,
    }
}

impl AppView {
    /// Says why the database was not replaced, in the "Replace database" row.
    fn report_replace_problem(&self, reason: String, window: &mut Window, cx: &mut Context<Self>) {
        self.finish_row_operation(Row::ReplaceDatabase, problem_report(reason), window, cx);
    }

    /// Asks for the copy to replace the database with in the platform's open dialog, or says
    /// inline why the database cannot be replaced now.
    pub(super) fn choose_replacement_database(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(note) = self.loan_refusal(STREAMING_NOTE, cx) {
            self.report_replace_problem(note, window, cx);
            return;
        }
        let chosen = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(REPLACE_VERB.into()),
        });
        after_dialog(
            chosen,
            window,
            cx,
            |view, error, window, cx| {
                tracing::error!(error = %error_chain(error.as_ref()), "app_view.replace_database_dialog");
                let message = format!("The file dialog did not open: {error:#}");
                view.report_replace_problem(message, window, cx);
            },
            |view, paths, window, cx| {
                if let Some(copy) = paths.into_iter().next() {
                    view.check_replacement(copy, window, cx);
                }
            },
        );
    }

    /// Checks `copy` and the backup index off the foreground, then asks whether to replace the
    /// database with the copy, or says inline why it cannot be replaced.
    fn check_replacement(&mut self, copy: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        let Some(directory) = self.session.directory().cloned() else {
            return;
        };
        let checked = tokio_bridge::spawn_blocking(cx, {
            let copy = copy.clone();
            move || database_replace::check_copy_and_index(directory.path(), &copy)
        });
        once_done(checked, window, cx, |view, checked, window, cx| {
            view.replacement_checked(copy, checked, window, cx);
        });
    }

    fn replacement_checked(
        &mut self,
        copy: PathBuf,
        checked: Result<Result<(), DatabaseReplaceError>, TokioBridgeError>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_backing_up_to_close() {
            return;
        }
        let problem = match checked {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(refusal(error)),
            Err(error) => Some(format!(
                "The file could not be checked: {}",
                error_chain(&error)
            )),
        };
        if let Some(problem) = problem {
            tracing::info!(copy = %copy.display(), problem = %problem, result = "refused", "app_view.replace_database");
            self.report_replace_problem(problem, window, cx);
            return;
        }
        let this = cx.weak_entity();
        confirm::destructive(
            REPLACE_TITLE,
            consequence(&copy),
            REPLACE_VERB,
            window,
            cx,
            move |window, cx| {
                let copy = copy.clone();
                this.update(cx, |view, cx| view.replace_database(copy, window, cx))
                    .ok();
            },
        );
    }

    /// Begins the database replace data operation and replaces the database with `copy`, the
    /// mandatory backup first, with the `[backup]` settings `config.toml` holds once every write
    /// asked for so far is over. A refusal is reported inline and nothing is replaced.
    fn replace_database(&mut self, copy: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        let operation = match self.begin_loan(DataOperation::DatabaseReplace, STREAMING_NOTE, cx) {
            Ok(operation) => operation,
            Err(note) => {
                self.report_replace_problem(note, window, cx);
                return;
            }
        };
        tracing::info!(copy = %copy.display(), "app_view.replace_database");
        let config_path = self.config_path(cx);
        self.begin_row(Row::ReplaceDatabase, cx);
        self.lend_database(
            operation,
            REPLACE_PROGRESS,
            move |path, keys| {
                let replace = || {
                    let backup = adamantine_config::load_at(&config_path)?.backup;
                    Ok(database_replace::replace_database(
                        path, keys, &copy, &backup,
                    )?)
                };
                how_it_went(replace())
            },
            |view, (report, unavailable), window, cx| {
                if unavailable.is_some() {
                    view.set_backup_index_unavailable(unavailable, cx);
                }
                view.finish_row_operation(Row::ReplaceDatabase, report, window, cx);
                // The point taken first is new in the list, also when the replacement failed after it.
                view.load_backup_points(cx);
            },
            window,
            cx,
        );
    }
}

#[cfg(test)]
mod tests {
    use adamantine_backup::BackupError;

    use super::*;

    #[test]
    fn a_replace_that_is_not_yet_on_disk_is_not_said_to_have_failed() {
        let unflushed = BackupError::FlushReplacedDatabase(std::io::Error::other("no space"));

        let RowReport::Reported {
            level: Level::Warning,
            report,
            ..
        } = report_of(&DatabaseReplaceError::PutInPlace(unflushed).into())
        else {
            panic!("the replaced database is reported with a warning");
        };

        assert!(!report.contains("was not replaced"), "{report}");
    }
}
