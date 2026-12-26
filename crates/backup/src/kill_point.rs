//! The moments a kill can separate. A passkey change, a restore and a rebuild call [`reached`] after
//! the changes they make on disk, and a test records the directory at every one
//! (`recording::states_during`) to check that each state recovers. A test can also change something at
//! one of them (`recording::doing_after`) to make the step after it fail. Outside tests it does
//! nothing.
//!
//! Two kinds of change have no call: the deletion of pruned backup files and of what a killed write
//! left, which leaves files the index does not list, like a backup point killed before the index;
//! and the deletion of the remembered device, which is not in the directory.

use std::path::Path;

/// `change` has just been made on disk, and the next one has not.
pub fn reached(change: &'static str) {
    #[cfg(any(test, feature = "test-support"))]
    {
        recording::record(change);
        recording::act(change);
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = change;
}

/// Everything changed so far in the folder `dir` has just been flushed to disk, so that it outlives a
/// power cut. A test sees between which two changes that was ([`recording::State`]).
pub(crate) fn flushed(dir: &Path) {
    #[cfg(any(test, feature = "test-support"))]
    recording::record_flush(dir);
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = dir;
}

#[cfg(any(test, feature = "test-support"))]
pub mod recording {
    #![expect(
        clippy::expect_used,
        reason = "test support: a directory that cannot be copied fails the test"
    )]

    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    /// What a kill right after `change` leaves on disk.
    pub struct State {
        pub change: &'static str,
        pub dir: TempDir,
        /// The folders the parent module was told are flushed since the change before this one.
        pub flushed: Vec<PathBuf>,
    }

    struct Recording {
        dir: PathBuf,
        states: Vec<State>,
        flushed: Vec<PathBuf>,
    }

    /// What to do once a change is made, and which.
    type Action = (&'static str, Box<dyn FnOnce()>);

    thread_local! {
        static RECORDING: RefCell<Option<Recording>> = const { RefCell::new(None) };
        static ACTION: RefCell<Option<Action>> = const { RefCell::new(None) };
    }

    /// Runs `work` on this thread, and `action` within it the first time that `change` is made.
    /// Panics when `work` never makes it.
    pub fn doing_after<T>(
        change: &'static str,
        action: impl FnOnce() + 'static,
        work: impl FnOnce() -> T,
    ) -> T {
        ACTION.set(Some((change, Box::new(action))));
        let result = work();
        assert!(ACTION.take().is_none(), "no {change:?} was reached");
        result
    }

    pub(super) fn act(change: &'static str) {
        let due = ACTION.with_borrow_mut(|action| action.take_if(|(at, _)| *at == change));
        if let Some((_, action)) = due {
            action();
        }
    }

    /// Runs `work` on this thread and copies `dir` at every [`super::reached`] it passes.
    pub fn states_during<T>(dir: &Path, work: impl FnOnce() -> T) -> (T, Vec<State>) {
        RECORDING.set(Some(Recording {
            dir: dir.to_owned(),
            states: Vec::new(),
            flushed: Vec::new(),
        }));
        let result = work();
        let recording = RECORDING.take().expect("the recording is still running");
        (result, recording.states)
    }

    pub(super) fn record(change: &'static str) {
        RECORDING.with_borrow_mut(|recording| {
            if let Some(Recording {
                dir,
                states,
                flushed,
            }) = recording
            {
                let copy = tempfile::tempdir().expect("a directory for the state");
                copy_tree(dir, copy.path());
                states.push(State {
                    change,
                    dir: copy,
                    flushed: std::mem::take(flushed),
                });
            }
        });
    }

    pub(super) fn record_flush(dir: &Path) {
        RECORDING.with_borrow_mut(|recording| {
            if let Some(recording) = recording {
                recording.flushed.push(dir.to_owned());
            }
        });
    }

    fn copy_tree(from: &Path, to: &Path) {
        for entry in std::fs::read_dir(from).expect("the directory lists") {
            let entry = entry.expect("the directory entry reads");
            let target = to.join(entry.file_name());
            if entry.file_type().expect("the entry has a type").is_dir() {
                std::fs::create_dir(&target).expect("the copied directory is created");
                copy_tree(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).expect("the file is copied");
            }
        }
    }
}
