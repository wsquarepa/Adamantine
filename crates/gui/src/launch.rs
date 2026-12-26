//! Everything between process start and the first window: the data directory choice, the
//! developer-build gate, the config, and the writer lock.

use std::path::{Path, PathBuf};

use adamantine_app::build_info;
use adamantine_app::data_dir::{
    self, DEV_DEFAULT_DATA_DIR_ENV, DataDirError, OpenedDataDir, dev_build_refuses_default_data_dir,
};
use adamantine_app::data_dir_validation::{validate_before_lock, validate_data_dir};
use adamantine_app::writer_lock::WriterLockError;
use adamantine_config::ConfigError;
use adamantine_core::config::Config;
use adamantine_core::text::error_chain;
use clap::Parser;

use crate::single_instance::{self, FocusRequests};

#[derive(Debug, Parser)]
#[command(
    name = "adamantine",
    about = "Adamantine Chat desktop app",
    disable_version_flag = true
)]
pub struct Args {
    /// Print version and exit
    #[arg(short = 'V', long)]
    pub version: bool,

    /// Data directory path (same meaning as `admc --data`)
    #[arg(short = 'd', long)]
    pub data: Option<PathBuf>,
}

/// The data directory to open and whether the user chose it with `--data`. An explicit directory
/// is checked before and under the lock for being empty or recognisably ours, so the app never
/// leaves anything in a foreign directory; the platform default is exempt, as it is for the CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub dir: PathBuf,
    pub explicit: bool,
}

impl Target {
    pub fn explicit(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            explicit: true,
        }
    }

    pub fn platform_default(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            explicit: false,
        }
    }
}

/// A start-up failure to show on the error screen.
#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    pub message: String,
    /// What to try again, for failures that waiting can fix (a held lock).
    pub retry: Option<Target>,
}

impl Failure {
    /// A failure that retrying cannot fix.
    pub fn fatal(message: String) -> Self {
        Self {
            message,
            retry: None,
        }
    }
}

/// A data directory this process holds, and the channel that reports second launches asking it to
/// focus its window. The socket is bound as soon as the lock is taken, before the toolkit starts,
/// so a second launch during start-up finds it instead of reporting a held lock.
#[derive(Debug)]
pub struct Opened {
    pub directory: OpenedDataDir,
    pub focus_requests: Option<FocusRequests>,
}

/// The outcome of taking the data directory, which decides the first screen.
#[derive(Debug)]
pub enum Startup {
    Ready(Opened),
    Failed(Failure),
    /// The app may not use the directory it was given or defaults to, for the reason the error
    /// screen shows. A window that opens with it lists and watches no themes: neither those of the
    /// refused directory nor those of the platform default, which [`adamantine_config::data_dir`]
    /// names when none is set.
    Refused(String),
    /// Another instance of the app holds the directory and was asked to focus its window, so
    /// this process has nothing to show and exits.
    FocusedRunningInstance,
}

/// What the first window opens with.
pub struct Launch {
    pub config: Config,
    pub startup: Startup,
}

/// Takes the lock on `target`. When another process holds it, first asks a running instance of
/// the app to focus its window; only if none answers (the holder is a CLI writer, or a stale
/// socket) is the held lock reported as a failure.
pub fn acquire(target: &Target) -> Startup {
    if target.explicit
        && let Err(error) = validate_before_lock(&target.dir, true)
    {
        return Startup::Refused(error_chain(&error));
    }
    match data_dir::open_data_dir(&target.dir) {
        Ok(directory) => {
            // A competing writer may have been initialising the directory when the first check
            // ran, so the full rules apply again now that the lock is ours.
            if target.explicit
                && let Err(error) = validate_data_dir(&target.dir, true)
            {
                directory.discard();
                return Startup::Refused(error_chain(&error));
            }
            Startup::Ready(Opened {
                focus_requests: listen_for_focus_requests(directory.path()),
                directory,
            })
        }
        Err(error) => {
            let message = match &error {
                DataDirError::Lock(WriterLockError::Held { data_dir, pid }) => {
                    match single_instance::request_focus(&target.dir) {
                        Ok(()) => return Startup::FocusedRunningInstance,
                        Err(refusal) => {
                            tracing::info!(error = %error_chain(&refusal), "launch.focus_unavailable");
                        }
                    }
                    held_message(data_dir, *pid)
                }
                error => error_chain(error),
            };
            let retry = matches!(error, DataDirError::Lock(_)).then(|| target.clone());
            Startup::Failed(Failure { message, retry })
        }
    }
}

/// What the error screen says while a program other than the app, `pid` when known, holds
/// `data_dir`.
fn held_message(data_dir: &Path, pid: Option<u32>) -> String {
    let process = pid.map_or_else(String::new, |pid| format!(" (process {pid})"));
    format!(
        "Another program{process} is using your sessions. Close it, then press Retry.\n\n{}",
        data_dir.display()
    )
}

/// Not being able to listen costs only the focus convenience, so it is logged and the app carries on.
fn listen_for_focus_requests(data_dir: &Path) -> Option<FocusRequests> {
    single_instance::listen(data_dir)
        .inspect_err(|error| tracing::warn!(error = %error_chain(&error), "launch.single_instance"))
        .ok()
}

fn dev_gate_refusal() -> String {
    format!(
        "This is a developer build, which refuses the default data directory ({}). \
         Start it with --data <directory>, or set {DEV_DEFAULT_DATA_DIR_ENV}=1 to use the default.",
        adamantine_config::default_data_dir().display()
    )
}

/// The error screen for a `config.toml` that `adamantine_config::load` refused: what is wrong in
/// which file, and the fix.
fn config_failure(error: &ConfigError) -> Failure {
    let fix = match error {
        ConfigError::Parse { .. } => {
            "Correct the file, or move it aside to start from the defaults, then start the app again."
        }
        ConfigError::Read { .. } => "Make the file readable, then start the app again.",
        ConfigError::DataDirAlreadySet
        | ConfigError::CreateDataDir { .. }
        | ConfigError::RewriteParse { .. }
        | ConfigError::Serialize(_)
        | ConfigError::Write { .. } => "Fix the problem, then start the app again.",
    };
    tracing::error!(error = %error_chain(error), "launch.config");
    let problem = match error {
        ConfigError::Parse {
            path,
            line,
            column,
            message,
        } => format!(
            "The settings file has an error at line {line}, column {column}: {message}\n\n{}",
            path.display()
        ),
        error => error_chain(error),
    };
    Failure::fatal(format!(
        "{problem}\n\n{fix} The app has not changed the file."
    ))
}

fn launch_without_config(startup: Startup) -> Launch {
    Launch {
        config: Config::default(),
        startup,
    }
}

/// Runs the launch order: gate, data directory choice, config, lock.
///
/// A `config.toml` that does not load is shown on the error screen with how to fix it, and the
/// app goes no further: starting on defaults would let it overwrite the user's file. Errors only
/// when the data directory cannot be set or created.
pub fn prepare(
    args: &Args,
    channel: &str,
    dev_opt_in: Option<&str>,
) -> Result<Launch, ConfigError> {
    if dev_build_refuses_default_data_dir(channel, args.data.is_some(), dev_opt_in) {
        return Ok(launch_without_config(Startup::Refused(dev_gate_refusal())));
    }
    let target = match &args.data {
        Some(dir) => {
            // Checked before the config is read so a foreign directory's own `config.toml`
            // is never parsed; `acquire` checks again under the lock.
            if let Err(error) = validate_before_lock(dir, true) {
                return Ok(launch_without_config(Startup::Refused(error_chain(&error))));
            }
            adamantine_config::set_data_dir(dir.clone())?;
            Target::explicit(dir.clone())
        }
        None => Target::platform_default(adamantine_config::data_dir()),
    };
    adamantine_config::ensure_dirs()?;
    let config = match adamantine_config::load() {
        Ok(config) => config,
        Err(error) => {
            let failure = config_failure(&error);
            return Ok(launch_without_config(Startup::Failed(failure)));
        }
    };
    let startup = acquire(&target);
    Ok(Launch { config, startup })
}

/// [`prepare`] for this build and environment.
pub fn prepare_from_environment(args: &Args) -> Result<Launch, ConfigError> {
    let opt_in = std::env::var(DEV_DEFAULT_DATA_DIR_ENV).ok();
    prepare(args, build_info::CHANNEL, opt_in.as_deref())
}

#[cfg(test)]
mod tests {
    use adamantine_app::data_dir::{DataDirState, set_up_plaintext};

    use super::{Args, Failure, Startup, Target, acquire, prepare};

    #[test]
    fn a_developer_build_without_a_data_directory_is_refused_with_the_rule() {
        let args = Args {
            version: false,
            data: None,
        };
        let launch = prepare(&args, "unknown", None).unwrap();
        let Startup::Refused(message) = launch.startup else {
            panic!("the gate did not refuse");
        };
        assert!(message.contains("--data"), "{message}");
        assert!(
            message.contains("ADAMANTINE_DEV_DEFAULT_DATA_DIR=1"),
            "{message}"
        );
    }

    #[test]
    fn an_explicit_data_directory_passes_the_gate_and_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        let launch = prepare(&explicit(&dir), "unknown", None).unwrap();
        let Startup::Ready(opened) = launch.startup else {
            panic!("the directory was not opened");
        };
        assert_eq!(opened.directory.path(), dir.path());
        assert_eq!(opened.directory.state(), DataDirState::FirstRun);
    }

    /// A directory a first launch has created a database in and released again.
    fn set_up_directory() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let launch = prepare(&explicit(&dir), "unknown", None).unwrap();
        drop(set_up_plaintext(dir.path()).unwrap());
        drop(launch);
        dir
    }

    fn explicit(dir: &tempfile::TempDir) -> Args {
        Args {
            version: false,
            data: Some(dir.path().to_path_buf()),
        }
    }

    #[test]
    fn a_config_that_does_not_parse_opens_the_error_screen_with_its_position_and_the_fix() {
        let dir = set_up_directory();
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, "[api\n").unwrap();

        let launch = prepare(&explicit(&dir), "unknown", None)
            .expect("a config that does not load opens the error screen");

        let Startup::Failed(failure) = launch.startup else {
            panic!("the app started on a config that does not load");
        };
        assert_eq!(
            std::fs::read_to_string(&config_path).unwrap(),
            "[api\n",
            "the file is left as the user wrote it"
        );
        let mut parts = failure.message.split("\n\n");
        let problem = parts.next().unwrap();
        assert!(
            problem.starts_with("The settings file has an error at line 1, column ")
                && problem.contains(": "),
            "{problem}"
        );
        assert_eq!(parts.next(), Some(&*config_path.display().to_string()));
        let advice = parts.next().unwrap();
        assert!(advice.starts_with("Correct the file"), "{advice}");
        assert_eq!(failure.retry, None);
    }

    #[test]
    fn a_foreign_directory_with_a_lock_file_is_refused_without_writing_into_it() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".lock"), "theirs").unwrap();
        std::fs::write(dir.path().join("config.toml"), "theirs").unwrap();

        let launch = prepare(&explicit(&dir), "unknown", None).unwrap();

        assert!(matches!(launch.startup, Startup::Refused(_)));
        assert!(!dir.path().join(".lock.pid").exists());
        for name in [".lock", "config.toml"] {
            assert_eq!(
                std::fs::read_to_string(dir.path().join(name)).unwrap(),
                "theirs"
            );
        }
    }

    #[test]
    fn a_directory_that_lost_its_database_names_the_restore_and_keeps_the_salt() {
        for (encrypted, emptied) in [(true, false), (true, true), (false, false), (false, true)] {
            let dir = tempfile::tempdir().unwrap();
            if encrypted {
                std::fs::write(dir.path().join(".salt"), [0; 16]).unwrap();
            }
            std::fs::create_dir(dir.path().join("backups")).unwrap();
            let backup = "backups/20260414T153000.000Z-base.bak";
            std::fs::write(dir.path().join(backup), "").unwrap();
            if emptied {
                std::fs::write(dir.path().join("data.db"), "").unwrap();
            }
            for target in [
                Target::explicit(dir.path()),
                Target::platform_default(dir.path()),
            ] {
                let (Startup::Failed(Failure { message, .. }) | Startup::Refused(message)) =
                    acquire(&target)
                else {
                    panic!("a directory without a database was opened");
                };

                let restore = format!(
                    "{} recover restore",
                    super::data_dir::cli_command(dir.path())
                );
                assert!(message.contains(&restore), "{message}");
                assert!(!message.contains("remove"), "{message}");
                for name in [".lock", ".lock.pid"] {
                    assert!(!dir.path().join(name).exists(), "{name} was left behind");
                }
            }
        }
    }

    /// A first set-up that was killed leaves this.
    #[test]
    fn a_salt_without_a_database_is_named_wherever_the_directory_comes_from() {
        for emptied in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(".salt"), [0; 16]).unwrap();
            if emptied {
                std::fs::write(dir.path().join("data.db"), "").unwrap();
            }
            for target in [
                Target::explicit(dir.path()),
                Target::platform_default(dir.path()),
            ] {
                let (Startup::Failed(Failure { message, .. }) | Startup::Refused(message)) =
                    acquire(&target)
                else {
                    panic!("a directory without a database was opened");
                };

                assert!(message.contains("Put data.db back"), "{message}");
                assert!(
                    message.contains(".salt and data.db included, out of this"),
                    "{message}"
                );
            }
        }
    }
}
