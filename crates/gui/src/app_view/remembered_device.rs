use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

use adamantine_app::remembered_device::{self, CredentialStore, RememberedDeviceError};
use adamantine_core::crypto::KeySet;
use adamantine_core::text::error_chain;
use anyhow::Context as _;
use gpui::{App, Context, Window};

use super::unlock::RememberedProblem;
use super::work::{DATABASE_CLOSED, EveryTime, once_done, run_blocking};
use super::{AppView, feedback};
use crate::tokio_bridge::{self, TokioBridgeError};

pub(super) const NO_STORE: &str =
    "This app has no credential store, so no device can be remembered.";

const COULD_NOT_FORGET: &str = "Could not forget this device";
const COULD_NOT_REMEMBER: &str = "Could not remember this device";
const KEYS_OUT_OF_USE: &str =
    "The passkey changed, or the database was in use, when the credential store took the keys.";
const KEY_NOT_REMOVED: &str = "Could not remove the stored key";

/// The failure toast about forgetting this device: its title and the report behind "Details".
#[derive(Debug)]
struct ForgetProblem {
    title: &'static str,
    report: String,
}

impl ForgetProblem {
    fn could_not_forget(report: String) -> Self {
        Self {
            title: COULD_NOT_FORGET,
            report,
        }
    }

    fn show(self, window: &mut Window, cx: &mut App) {
        feedback::failure_to_go_by(self.title, self.report, window, cx);
    }
}

fn still_stored_report(reason: &dyn Error) -> String {
    format!(
        "Could not forget this device, its entry is still in the credential store. {}",
        error_chain(reason)
    )
}

/// How forgetting went when the credential store could not be reached to delete the entry.
/// `recorded` is whether the device was still switched off in `config.toml`.
fn unreachable_store_problem(message: String, recorded: anyhow::Result<()>) -> ForgetProblem {
    match recorded {
        Ok(()) => ForgetProblem {
            title: KEY_NOT_REMOVED,
            report: format!(
                "This device is no longer remembered, so the passkey is needed to unlock next \
                 time. The stored key could not be removed and may remain in the system \
                 credential store, under the service {}. You can remove it there. The system \
                 credential store is unavailable: {message}",
                remembered_device::SERVICE
            ),
        },
        Err(error) => {
            let unavailable = RememberedDeviceError::Unavailable { message };
            ForgetProblem::could_not_forget(format!(
                "{} The setting was not updated either. {}",
                still_stored_report(&unavailable),
                error_chain(error.as_ref())
            ))
        }
    }
}

fn still_switched_on_report(reason: &dyn Error) -> String {
    format!(
        "The remembered device could not be switched off in config.toml: {}",
        error_chain(reason)
    )
}

/// The keys that a credential store is asked to take, and what to go back to when it does not.
struct Remembering {
    store: Arc<dyn CredentialStore>,
    path: PathBuf,
    keys: KeySet,
    /// Gone once the wish to remember the device is withdrawn.
    wanted: Weak<()>,
    was_remembered: bool,
    problem: Option<RememberedProblem>,
}

impl AppView {
    /// Records in `config.toml` whether this device is remembered, then gives `done` the outcome.
    /// On an error neither the file nor the app changes.
    pub(super) fn record_remembered(
        &mut self,
        remembered: bool,
        done: impl FnOnce(&mut Self, anyhow::Result<()>, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) {
        let file = self.settings.read(cx).file();
        self.write_files(
            EveryTime,
            move || {
                let file = file.context(DATABASE_CLOSED)?;
                remembered_device::set_enabled(file.path(), remembered).map_err(anyhow::Error::new)
            },
            move |view, recorded, window, cx| {
                if recorded.is_ok() {
                    view.settings.update(cx, |settings, cx| {
                        settings.device_remembered(remembered, cx);
                    });
                }
                done(view, recorded, window, cx);
            },
            cx,
        );
    }

    /// Remembers the open directory in `store`, keeping an existing entry's OS re-authentication:
    /// the app never turns it off on its own. Says `problem`, why an earlier entry was not used,
    /// unless this put it right.
    ///
    /// The setting is recorded before the store gets the keys, and is off again only once they are out
    /// of it: a kill in between leaves a setting without an entry, which the next launch reports, and
    /// never keys that nothing mentions.
    pub(super) fn remember_this_device(
        &mut self,
        store: Arc<dyn CredentialStore>,
        problem: Option<RememberedProblem>,
        cx: &mut Context<Self>,
    ) {
        let Some(open) = &self.session.open else {
            return;
        };
        let Some(keys) = open.keys.clone() else {
            return;
        };
        let path = open.directory.path().to_path_buf();
        let wish = Arc::new(());
        let remembering = Remembering {
            store,
            path,
            keys,
            wanted: Arc::downgrade(&wish),
            was_remembered: self.saved(cx).unlock.remember_device,
            problem,
        };
        self.remembering = Some(wish);
        self.record_remembered(
            true,
            move |view, recorded, window, cx| match recorded {
                Ok(()) => view.store_remembered_keys(remembering, window, cx),
                Err(error) => {
                    let report = error_chain(error.as_ref());
                    view.report_not_remembered(report, remembering.problem, window, cx);
                }
            },
            cx,
        );
    }

    /// Has the store take the keys. It can wait for the user without a limit, as a locked keyring
    /// does. So it is asked beside the queue of writes, which would hold up every chat, and without the
    /// writer lock. Keys it takes once they are out of use, since the passkey changed, the device was
    /// forgotten or the window closed meanwhile, are removed from it again.
    fn store_remembered_keys(
        &mut self,
        remembering: Remembering,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Remembering {
            store,
            path,
            keys,
            wanted,
            was_remembered,
            problem,
        } = remembering;
        let work = run_blocking(cx, {
            let (store, path, keys) = (store.clone(), path.clone(), keys.clone());
            let wanted = wanted.clone();
            move || {
                remembered_device::remember_directory_keeping_gate(store.as_ref(), &path, &keys)?;
                let withdrawn = wanted.strong_count() == 0;
                Ok::<_, RememberedDeviceError>(
                    withdrawn.then(|| remembered_device::forget(store.as_ref(), &path)),
                )
            }
        });
        once_done(work, window, cx, move |view, stored, window, cx| {
            if wanted.strong_count() == 0 {
                if let Ok(Some(Err(error))) = stored {
                    ForgetProblem::could_not_forget(still_stored_report(&error)).show(window, cx);
                }
                return;
            }
            if let Err(error) = stored {
                let report = error_chain(error.as_ref());
                if was_remembered {
                    // The store still has what it had before.
                    view.report_not_remembered(report, problem, window, cx);
                } else {
                    view.stop_remembering(report, problem, cx);
                }
                return;
            }
            let in_use = view
                .keys()
                .is_some_and(|open| open.to_bytes() == keys.to_bytes());
            if !in_use {
                view.take_back_remembered_keys(store, path, window, cx);
                return;
            }
            view.remembering = None;
            if let Some(RememberedProblem::OsCheckUnavailable(message)) = problem {
                feedback::remembered_device_problem(message, cx.weak_entity()).show(window, cx);
            }
            view.read_os_sign_in(cx);
        });
    }

    /// Removes the keys of the directory `path` from `store`, which took them once they were out of
    /// use, then turns the setting off and says so.
    fn take_back_remembered_keys(
        &self,
        store: Arc<dyn CredentialStore>,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let work = run_blocking(cx, move || remembered_device::forget(store.as_ref(), &path));
        once_done(work, window, cx, |view, deleted, _, cx| {
            let report = match deleted {
                Ok(()) => {
                    format!("{KEYS_OUT_OF_USE} The keys were removed from it again")
                }
                Err(error) => format!(
                    "{KEYS_OUT_OF_USE} The keys are still in it. {}",
                    error_chain(error.as_ref())
                ),
            };
            view.stop_remembering(report, None, cx);
        });
    }

    /// Turns the setting off after the device could not be remembered, then says why.
    fn stop_remembering(
        &mut self,
        mut report: String,
        problem: Option<RememberedProblem>,
        cx: &mut Context<Self>,
    ) {
        self.record_remembered(
            false,
            move |view, recorded, window, cx| {
                if let Err(error) = recorded {
                    report = format!("{report}. {}", still_switched_on_report(error.as_ref()));
                }
                view.report_not_remembered(report, problem, window, cx);
            },
            cx,
        );
    }

    /// Ends the wish to remember the device with the `report` of why it is not, and says `problem`.
    fn report_not_remembered(
        &mut self,
        report: String,
        problem: Option<RememberedProblem>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.remembering = None;
        feedback::failure(COULD_NOT_REMEMBER, report, window, cx);
        if let Some(problem) = problem {
            feedback::remembered_device_problem(problem.into_message(), cx.weak_entity())
                .show(window, cx);
        }
    }

    /// Whether the device is being remembered, which can wait for the user.
    #[doc(hidden)]
    pub fn is_remembering(&self) -> bool {
        self.remembering.is_some()
    }

    /// Deletes the remembered device's entry for this directory, turns the setting off and says
    /// so. Without a credential store, or with one that is unavailable, the setting is still
    /// turned off so the store is no longer consulted. Withdraws a wish to remember the device that
    /// the store has not answered yet. Does nothing without an open data directory, or while the
    /// entry is being rewritten.
    pub(super) fn forget_this_device(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.os_sign_in.can_forget() {
            return;
        }
        let Some(path) = self.data_dir().map(Path::to_path_buf) else {
            return;
        };
        let Some(store) = self.process.credential_store.clone() else {
            self.record_remembered(
                false,
                |_, recorded, window, cx| {
                    let message = "this app has no credential store".to_owned();
                    unreachable_store_problem(message, recorded).show(window, cx);
                },
                cx,
            );
            return;
        };
        self.remembering = None;
        let work = tokio_bridge::spawn_blocking(cx, move || {
            remembered_device::forget(store.as_ref(), &path)
        });
        once_done(work, window, cx, Self::finish_forgetting);
    }

    /// Deletes the remembered device's entry once a passkey change has made its keys useless, then
    /// turns the setting off, and says only what went wrong. The setting stays on until the store has
    /// answered, which can take as long as a locked keyring waits for the user: closed before that,
    /// the app finds the entry at the next launch, says why it was not used, and can still forget it.
    pub(super) fn forget_replaced_keys(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(path) = self.data_dir().map(Path::to_path_buf) else {
            return;
        };
        if !self.saved(cx).unlock.remember_device {
            return;
        }
        let store = self.process.credential_store.clone();
        let work = run_blocking(cx, move || {
            store.map_or(Ok(()), |store| {
                remembered_device::forget(store.as_ref(), &path)
            })
        });
        once_done(work, window, cx, |view, deleted, _, cx| {
            view.record_remembered(
                false,
                |_, recorded, window, cx| {
                    let mut problems = Vec::new();
                    if let Err(error) = deleted {
                        problems.push(still_stored_report(error.as_ref()));
                    }
                    if let Err(error) = recorded {
                        problems.push(still_switched_on_report(error.as_ref()));
                    }
                    if !problems.is_empty() {
                        ForgetProblem::could_not_forget(problems.join(". ")).show(window, cx);
                    }
                },
                cx,
            );
        });
    }

    /// Turns the remembered device off once its entry is deleted, or cannot be because the
    /// store is unavailable, and says how forgetting went. After any other failure the device
    /// stays remembered.
    fn finish_forgetting(
        &mut self,
        deleted: Result<Result<(), RememberedDeviceError>, TokioBridgeError>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let unavailable = match deleted {
            Ok(Ok(())) => None,
            Ok(Err(RememberedDeviceError::Unavailable { message })) => Some(message),
            Ok(Err(error)) => {
                return ForgetProblem::could_not_forget(still_stored_report(&error))
                    .show(window, cx);
            }
            Err(error) => {
                return ForgetProblem::could_not_forget(still_stored_report(&error))
                    .show(window, cx);
            }
        };
        self.record_remembered(
            false,
            |_, recorded, window, cx| match (unavailable, recorded) {
                (Some(message), recorded) => {
                    unreachable_store_problem(message, recorded).show(window, cx);
                }
                (None, Ok(())) => feedback::success(
                    "This device is forgotten. The passkey is needed to unlock next time.",
                    window,
                    cx,
                ),
                (None, Err(error)) => ForgetProblem::could_not_forget(format!(
                    "The entry was removed from the credential store but the setting was not \
                     updated, so the passkey is still needed to unlock. {}",
                    error_chain(error.as_ref())
                ))
                .show(window, cx),
            },
            cx,
        );
    }
}
