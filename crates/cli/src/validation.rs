//! Passkey and key resolution. Data-directory validation is shared with the desktop app, see
//! [`adamantine_app::data_dir_validation`].

use std::io::{self, IsTerminal};
use std::path::Path;

use adamantine_app::askpass::{self, ARCHIVED_PASSKEY_PROMPT, PASSKEY_PROMPT};
use adamantine_app::data_dir::{
    DataDirState, classify, data_flag, made_before_4_0_0, made_by_newer_version,
};
use adamantine_app::data_dir_validation::require_salt;
use adamantine_app::os_reauth::OsAuthenticator;
use adamantine_app::passkey_check::{can_check_passkey, require_key_opens};
use adamantine_app::remembered_device::{self, CredentialStore, RememberedDeviceError};
use adamantine_core::crypto;
use adamantine_core::crypto::{DerivedKey, KeySet, SALT_LEN, derive_key, derive_key_set};
use adamantine_core::text::error_chain;
use adamantine_storage::DbError;
use adamantine_storage::db::Database;
use anyhow::{Context, Result};
use clap::{CommandFactory, error::ErrorKind, parser::ValueSource};
use zeroize::Zeroizing;

use crate::cli::Args;
use crate::exit::ExitError;
use crate::os_reauth::NoTerminalAuthenticator;

/// Takes the passkey out of `args`, where `source` says it came from. One from the environment is
/// dropped where it cannot apply: without `--data`, and with `--no-encrypt`. A typed one is refused
/// there. An empty one is refused here as well as in [`derive_keys`], while the flag or the variable
/// it came from can still be named and nothing has been created.
pub(crate) fn validate_passkey_argument(
    args: &mut Args,
    source: Option<ValueSource>,
) -> Result<Option<Zeroizing<String>>, clap::Error> {
    let passkey = args.passkey.take().map(Zeroizing::new);
    let (kind, message) = if args.data.is_none() {
        (
            ErrorKind::MissingRequiredArgument,
            "the following required arguments were not provided:\n  --data <DATA>",
        )
    } else if args.no_encrypt {
        (
            ErrorKind::ArgumentConflict,
            "--passkey cannot be used with --no-encrypt",
        )
    } else {
        if passkey.as_ref().is_none_or(|passkey| !passkey.is_empty()) {
            return Ok(passkey);
        }
        let given_by = match source {
            Some(ValueSource::CommandLine) => "--passkey",
            _ => "ADAMANTINE_PASSKEY",
        };
        return Err(Args::command().error(
            ErrorKind::InvalidValue,
            format!("the passkey given by {given_by} is empty"),
        ));
    };
    if source == Some(ValueSource::CommandLine) {
        return Err(Args::command().error(kind, message));
    }
    Ok(None)
}

/// Which passkey is wanted, which decides the prompt text.
#[derive(Clone, Copy)]
pub(crate) enum PasskeyKind<'a> {
    /// The passkey that `data_dir` is encrypted with now.
    Current {
        data_dir: &'a Path,
    },
    Archived,
}

impl PasskeyKind<'_> {
    fn name(self) -> &'static str {
        match self {
            Self::Current { .. } => "passkey",
            Self::Archived => "earlier passkey",
        }
    }

    /// What to do when nobody gave the passkey. For the current one it names `--data`, without which
    /// `--passkey` is refused and `ADAMANTINE_PASSKEY` ignored (see [`validate_passkey_argument`]).
    fn missing_message(self) -> String {
        match self {
            Self::Current { data_dir } => format!(
                "data directory is encrypted but no passkey was provided; pass {} with --passkey \
                 or ADAMANTINE_PASSKEY, or set ADAMANTINE_ASKPASS",
                data_flag(data_dir)
            ),
            Self::Archived => "no earlier passkey was provided; pass --archived-passkey or set \
                 ADAMANTINE_ARCHIVED_PASSKEY or ADAMANTINE_ASKPASS"
                .to_owned(),
        }
    }

    fn askpass_prompt(self) -> &'static str {
        match self {
            Self::Current { .. } => PASSKEY_PROMPT,
            Self::Archived => ARCHIVED_PASSKEY_PROMPT,
        }
    }
}

/// What `admc` can unlock with when no passkey is supplied, read once at start-up.
#[derive(Clone, Copy)]
pub(crate) struct UnlockSources<'a> {
    pub(crate) store: &'a dyn CredentialStore,
    /// The OS check a gated remembered device runs while stdin is a terminal.
    pub(crate) authenticator: &'a dyn OsAuthenticator,
    pub(crate) askpass_program: Option<&'a Path>,
    pub(crate) stdin_is_terminal: bool,
    pub(crate) stderr_is_terminal: bool,
}

impl<'a> UnlockSources<'a> {
    /// The sources of this process, with `authenticator` as the OS check.
    pub(crate) fn of_this_process(
        store: &'a dyn CredentialStore,
        authenticator: &'a dyn OsAuthenticator,
        askpass_program: Option<&'a Path>,
    ) -> Self {
        Self {
            store,
            authenticator,
            askpass_program,
            stdin_is_terminal: io::stdin().is_terminal(),
            stderr_is_terminal: io::stderr().is_terminal(),
        }
    }

    /// The OS check a gated remembered device runs. Without a terminal on stdin it never calls
    /// the platform's check, which could raise a desktop prompt a script would block on, and
    /// reports it unavailable instead.
    pub(crate) fn os_check(&self) -> &'a dyn OsAuthenticator {
        if self.stdin_is_terminal {
            self.authenticator
        } else {
            &NoTerminalAuthenticator
        }
    }

    /// Whether the terminal prompt may ask for the passkey: it writes to stderr and reads the
    /// controlling terminal, so both have to be a terminal somebody is watching.
    pub(crate) fn interactive(&self) -> bool {
        self.stdin_is_terminal && self.stderr_is_terminal
    }

    /// Asks for the current passkey of `data_dir` through these sources' askpass program, else the
    /// terminal prompt when [`Self::interactive`]. Errors as [`read_passkey`] does.
    pub(crate) fn read_current_passkey(&self, data_dir: &Path) -> Result<Zeroizing<String>> {
        read_passkey(
            PasskeyKind::Current { data_dir },
            self.askpass_program,
            self.interactive(),
        )
    }

    /// [`Self::read_current_passkey`] for a command that may create the database of `data_dir`: the
    /// terminal prompt asks for a new passkey when nothing there can check it (see
    /// [`can_check_passkey`]).
    pub(crate) fn read_database_passkey(&self, data_dir: &Path) -> Result<Zeroizing<String>> {
        let asks_at_terminal = self.askpass_program.is_none() && self.interactive();
        if asks_at_terminal && !can_check_passkey(data_dir)? {
            read_new_passkey()
        } else {
            self.read_current_passkey(data_dir)
        }
    }
}

/// Asks for a passkey nobody supplied: the askpass program when one is set, else the terminal.
/// An askpass failure is an error; it never falls back to the terminal prompt. Without an askpass
/// program, errors when `interactive` is false: the prompt reads the controlling terminal
/// whatever stdin is, so a script would wait on a terminal nobody is watching.
pub(crate) fn read_passkey(
    kind: PasskeyKind<'_>,
    askpass_program: Option<&Path>,
    interactive: bool,
) -> Result<Zeroizing<String>> {
    if let Some(program) = askpass_program {
        return askpass::run_askpass(program, kind.askpass_prompt()).with_context(|| {
            format!(
                "failed to get the {} from the program named by {}",
                kind.name(),
                askpass::ASKPASS_ENV
            )
        });
    }
    if !interactive {
        anyhow::bail!(kind.missing_message());
    }
    let label = match kind {
        PasskeyKind::Current { .. } => "Passkey: ",
        PasskeyKind::Archived => "Earlier passkey: ",
    };
    prompt_at_terminal(label, kind.name())
}

/// Shows `label` and reads a line from the terminal without showing it. `name` says in the error what
/// could not be read. Ctrl+C ends the process as an interrupted one and leaves the terminal as it was.
/// Panics on Windows outside a tokio runtime.
fn prompt_at_terminal(label: &str, name: &str) -> Result<Zeroizing<String>> {
    eprint!("{label}");
    read_hidden_line().with_context(|| format!("failed to read interactive {name}"))
}

#[cfg(not(windows))]
fn read_hidden_line() -> io::Result<Zeroizing<String>> {
    rpassword::read_password().map(Zeroizing::new)
}

/// At Ctrl+C the console ends a process that does not listen for it, before `rpassword` can put back
/// the mode it gave the console. For one that listens, the read goes on. So the task that listens puts
/// the mode back and ends the process itself.
///
/// Ctrl+Break is left to the console. It also ends the read, which then returns what was typed so far
/// like a whole line, and only the end of the process keeps that from being used.
#[cfg(windows)]
fn read_hidden_line() -> io::Result<Zeroizing<String>> {
    use winapi_util::console;

    /// What the console itself ends a process with at Ctrl+C.
    const STATUS_CONTROL_C_EXIT: u32 = 0xC000_013A;

    let input = std::fs::File::options()
        .read(true)
        .write(true)
        .open("CONIN$")?;
    let mode = console::mode(&input)?;
    let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
    let interrupted = tokio::spawn(async move {
        ctrl_c.recv().await;
        let restored = console::set_mode(&input, mode);
        eprintln!();
        if let Err(error) = restored {
            eprintln!("Warning: failed to restore the console mode: {error}");
        }
        std::process::exit(STATUS_CONTROL_C_EXIT.cast_signed());
    });
    let line = rpassword::read_password().map(Zeroizing::new);
    interrupted.abort();
    line
}

/// Asks twice at the terminal for the passkey that a new database is to have: a typo in it would lock
/// the database, and nothing in the directory could say so. Errors with
/// [`ExitError::InvalidRequest`] when it is empty or the two differ.
fn read_new_passkey() -> Result<Zeroizing<String>> {
    let passkey = prompt_at_terminal("New passkey: ", "passkey")?;
    if passkey.is_empty() {
        return Err(empty_passkey());
    }
    if passkey != prompt_at_terminal("Repeat passkey: ", "passkey")? {
        return Err(ExitError::refused("the passkeys do not match").into());
    }
    Ok(passkey)
}

fn empty_passkey() -> anyhow::Error {
    ExitError::refused("the passkey is empty").into()
}

#[derive(Clone, Copy)]
pub(crate) enum KeyUse {
    ReadDatabase,
    WriteDatabase,
    KeysOnly,
}

pub(crate) struct ResolvedKeys {
    pub(crate) keys: KeySet,
    pub(crate) database: Option<Database>,
}

/// The key of a command that only opens the database, which has no use for the backup key.
pub(crate) struct ResolvedDatabaseKey {
    pub(crate) key: DerivedKey,
    /// The database, when the remembered device already opened it for the requested use.
    pub(crate) database: Option<Database>,
}

enum KeySource {
    Passkey(Zeroizing<String>),
    Remembered(Box<ResolvedKeys>),
}

/// What the remembered device gave for a directory.
enum Remembered {
    Keys(Box<ResolvedKeys>),
    /// The directory never opted in, so the credential store was not consulted.
    NotConsulted,
    /// The remembered device was consulted and not used. Holds the stderr line saying why, which
    /// names the outcome and never carries key material.
    NotUsed(String),
}

/// Looks up a remembered entry only when the directory opts in. Broken config, an unavailable
/// credential store, a stale entry, or an OS check that does not pass is reported on stderr
/// before trying the next source.
fn remembered_keys(
    sources: UnlockSources<'_>,
    data_dir: &Path,
    key_use: KeyUse,
) -> Result<Option<Box<ResolvedKeys>>> {
    match consult_remembered(sources, data_dir, key_use)? {
        Remembered::Keys(resolved) => Ok(Some(resolved)),
        Remembered::NotConsulted => Ok(None),
        Remembered::NotUsed(warning) => {
            eprintln!("{warning}");
            Ok(None)
        }
    }
}

/// [`remembered_keys`] without its warning on stderr. Errors only for a database that this build does
/// not open, or not yet for reading, which no other key source would change.
fn consult_remembered(
    sources: UnlockSources<'_>,
    data_dir: &Path,
    key_use: KeyUse,
) -> Result<Remembered> {
    if !matches!(classify(data_dir), Ok(DataDirState::Encrypted)) {
        return Ok(Remembered::NotConsulted);
    }
    match adamantine_config::load_at(&data_dir.join("config.toml")) {
        Ok(config) if !config.unlock.remember_device => return Ok(Remembered::NotConsulted),
        Ok(_) => {}
        Err(error) => {
            return Ok(Remembered::NotUsed(format!(
                "Warning: {}; the remembered device was not consulted",
                error_chain(&error)
            )));
        }
    }
    if matches!(key_use, KeyUse::WriteDatabase) {
        return match remembered_device::unlock(sources.store, sources.os_check(), data_dir) {
            Ok((database, keys)) => Ok(Remembered::Keys(Box::new(ResolvedKeys {
                keys,
                database: Some(database),
            }))),
            Err(RememberedDeviceError::Unlock(error))
                if made_by_newer_version(&error) || made_before_4_0_0(&error).is_some() =>
            {
                Err(error.into())
            }
            Err(error) => Ok(Remembered::NotUsed(format!(
                "Warning: {}",
                error_chain(&error)
            ))),
        };
    }

    let keys = match remembered_device::remembered_keys(sources.store, sources.os_check(), data_dir)
    {
        Ok(keys) => keys,
        Err(RememberedDeviceError::Salt(error)) => {
            return Ok(Remembered::NotUsed(format!(
                "Warning: Remembered device not used: {}",
                error_chain(&error)
            )));
        }
        Err(error) => {
            return Ok(Remembered::NotUsed(format!(
                "Warning: {}",
                error_chain(&error)
            )));
        }
    };
    let path = data_dir.join("data.db");
    let database = match key_use {
        KeyUse::ReadDatabase => Database::open_for_reading(&path, Some(keys.db_key())).map(Some),
        _ => match require_key_opens(&path, keys.db_key()) {
            // The keys read the version, so they are the right ones.
            Ok(()) | Err(DbError::OlderDatabase(_) | DbError::SchemaNewer { .. }) => Ok(None),
            Err(error) => Err(error),
        },
    };
    match database {
        Ok(database) => Ok(Remembered::Keys(Box::new(ResolvedKeys { keys, database }))),
        Err(
            error @ (DbError::SchemaOutdated { .. }
            | DbError::InterruptedChange { .. }
            | DbError::FolderNotWritable { .. }
            | DbError::OlderDatabase(_)
            | DbError::SchemaNewer { .. }),
        ) => Err(error.into()),
        Err(error) => Ok(Remembered::NotUsed(format!(
            "Warning: Remembered device not used: {}",
            error_chain(&error)
        ))),
    }
}

/// The keys of `passkey` in `data_dir`. A missing `.salt` is created for [`KeyUse::WriteDatabase`],
/// which may set up the directory, and is an error for any other use. Errors with
/// [`ExitError::InvalidRequest`] for an empty passkey, before anything is created.
pub(crate) fn derive_keys(
    data_dir: &Path,
    passkey: Zeroizing<String>,
    key_use: KeyUse,
) -> Result<KeySet> {
    let salt = salt_for(data_dir, &passkey, key_use)?;
    Ok(derive_key_set(passkey, &salt)?)
}

/// [`derive_keys`] without the backup key, which costs a second Argon2id run.
pub(crate) fn derive_database_key(
    data_dir: &Path,
    passkey: Zeroizing<String>,
    key_use: KeyUse,
) -> Result<DerivedKey> {
    let salt = salt_for(data_dir, &passkey, key_use)?;
    Ok(derive_key(&passkey, &salt)?)
}

/// Every passkey that keys are derived from passes here, whichever source it came from.
fn salt_for(data_dir: &Path, passkey: &str, key_use: KeyUse) -> Result<[u8; SALT_LEN]> {
    if passkey.is_empty() {
        return Err(empty_passkey());
    }
    let salt = data_dir.join(".salt");
    Ok(match key_use {
        KeyUse::WriteDatabase => crypto::load_or_create_salt(&salt)?,
        KeyUse::ReadDatabase | KeyUse::KeysOnly => crypto::read_salt(&salt)?,
    })
}

/// Resolves keys without a terminal prompt. Returns an open database when the remembered device
/// already opened it for the requested use.
pub(crate) fn automatic_keys(
    sources: UnlockSources<'_>,
    data_dir: &Path,
    key_use: KeyUse,
) -> Result<Option<ResolvedKeys>> {
    if let Some(resolved) = remembered_keys(sources, data_dir, key_use)? {
        return Ok(Some(*resolved));
    }
    if sources.askpass_program.is_none() {
        return Ok(None);
    }
    let passkey = sources.read_current_passkey(data_dir)?;
    derive_keys(data_dir, passkey, key_use).map(|keys| {
        Some(ResolvedKeys {
            keys,
            database: None,
        })
    })
}

/// Finds a supplied passkey, a remembered device, askpass or a terminal prompt, in that order (see
/// [`UnlockSources::read_database_passkey`]). Errors without asking for anything when the directory
/// has a database and no `.salt`.
fn find_key_source(
    sources: UnlockSources<'_>,
    data_dir: &Path,
    passkey: Option<Zeroizing<String>>,
    key_use: KeyUse,
) -> Result<KeySource> {
    require_salt(data_dir)?;
    if let Some(passkey) = passkey {
        return Ok(KeySource::Passkey(passkey));
    }
    if let Some(resolved) = remembered_keys(sources, data_dir, key_use)? {
        return Ok(KeySource::Remembered(resolved));
    }
    sources
        .read_database_passkey(data_dir)
        .map(KeySource::Passkey)
}

/// Resolves the database key alone, from the first source [`find_key_source`] finds. Errors as it
/// does, or when the key cannot be derived.
pub(crate) fn resolve_database_key(
    sources: UnlockSources<'_>,
    data_dir: &Path,
    passkey: Option<Zeroizing<String>>,
    key_use: KeyUse,
) -> Result<ResolvedDatabaseKey> {
    Ok(
        match find_key_source(sources, data_dir, passkey, key_use)? {
            KeySource::Passkey(passkey) => ResolvedDatabaseKey {
                key: derive_database_key(data_dir, passkey, key_use)?,
                database: None,
            },
            KeySource::Remembered(resolved) => ResolvedDatabaseKey {
                key: resolved.keys.db_key().clone(),
                database: resolved.database,
            },
        },
    )
}

/// Resolves the database and backup keys of a command that writes the database, without opening it,
/// from the first source [`find_key_source`] finds. Errors as it does, or when the keys cannot be
/// derived.
pub(crate) fn resolve_key_set(
    sources: UnlockSources<'_>,
    data_dir: &Path,
    passkey: Option<Zeroizing<String>>,
) -> Result<KeySet> {
    match find_key_source(sources, data_dir, passkey, KeyUse::KeysOnly)? {
        KeySource::Passkey(passkey) => derive_keys(data_dir, passkey, KeyUse::WriteDatabase),
        KeySource::Remembered(resolved) => Ok(resolved.keys),
    }
}

#[cfg(test)]
mod tests {
    use adamantine_app::data_dir::{read_salt, set_up_passkey};
    use adamantine_app::os_reauth::{OsReauthError, ScriptedAuthenticator};
    use adamantine_app::remembered_device::{Gate, InMemoryCredentialStore};
    #[cfg(unix)]
    use adamantine_config::test_support::executable_script;
    use adamantine_storage::db::migrations::stamp::stamp_newer_schema;

    use super::*;

    const PASSKEY: &str = "correct horse battery staple";

    /// Sources with `authenticator` as the OS check, no askpass program, a terminal on stdin and
    /// none on stderr, so the check may run and the passkey prompt never waits on a terminal.
    fn sources<'a>(
        store: &'a InMemoryCredentialStore,
        authenticator: &'a ScriptedAuthenticator,
    ) -> UnlockSources<'a> {
        UnlockSources {
            store,
            authenticator,
            askpass_program: None,
            stdin_is_terminal: true,
            stderr_is_terminal: false,
        }
    }

    fn remembered_directory(
        store: &InMemoryCredentialStore,
        gate: Gate,
    ) -> (tempfile::TempDir, KeySet) {
        let dir = tempfile::tempdir().unwrap();
        let (_database, keys) =
            set_up_passkey(dir.path(), Zeroizing::new(PASSKEY.to_owned())).unwrap();
        remembered_device::remember_directory(store, dir.path(), &keys, gate).unwrap();
        (dir, keys)
    }

    fn opted_in_directory(
        store: &InMemoryCredentialStore,
        gate: Gate,
    ) -> (tempfile::TempDir, KeySet) {
        let (dir, keys) = remembered_directory(store, gate);
        std::fs::write(
            dir.path().join("config.toml"),
            "[unlock]\nremember_device = true\n",
        )
        .unwrap();
        (dir, keys)
    }

    #[test]
    fn a_remembered_device_is_tried_for_its_keys_without_leaving_a_file() {
        let store = InMemoryCredentialStore::new();
        let authenticator = ScriptedAuthenticator::passing();
        let (dir, _) = opted_in_directory(&store, Gate::Ungated);
        let names = || {
            let mut names: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let before = names();

        let keys = automatic_keys(
            sources(&store, &authenticator),
            dir.path(),
            KeyUse::KeysOnly,
        );

        assert!(keys.unwrap().is_some());
        assert_eq!(names(), before);
    }

    /// What a prompt answered with Enter leads to.
    #[test]
    fn no_key_is_derived_and_no_salt_created_from_an_empty_passkey() {
        let dir = tempfile::tempdir().unwrap();
        let refused = [
            derive_keys(dir.path(), Zeroizing::default(), KeyUse::WriteDatabase).map(drop),
            derive_database_key(dir.path(), Zeroizing::default(), KeyUse::WriteDatabase).map(drop),
        ];

        for refusal in refused {
            let code = crate::exit::code_and_message(&refusal.unwrap_err()).map(|(code, _)| code);
            assert_eq!(code, Some(2));
        }
        assert!(!dir.path().join(".salt").exists());
    }

    #[test]
    fn an_opted_in_directory_unlocks_from_the_injected_store_without_a_prompt() {
        let store = InMemoryCredentialStore::new();
        let authenticator = ScriptedAuthenticator::passing();
        let (dir, keys) = opted_in_directory(&store, Gate::Ungated);
        let unrelated = tempfile::tempdir().unwrap();
        adamantine_config::set_data_dir(unrelated.path().to_path_buf()).unwrap();

        let unlocked = resolve_database_key(
            sources(&store, &authenticator),
            dir.path(),
            None,
            KeyUse::WriteDatabase,
        )
        .unwrap();

        assert_eq!(unlocked.key.as_bytes(), keys.db_key().as_bytes());
        assert!(
            unlocked
                .database
                .unwrap()
                .list_sessions()
                .unwrap()
                .is_empty()
        );
        let unlocked = resolve_database_key(
            sources(&store, &authenticator),
            dir.path(),
            None,
            KeyUse::ReadDatabase,
        )
        .unwrap();
        assert!(
            unlocked
                .database
                .unwrap()
                .execute_batch("CREATE TABLE extra (value)")
                .is_err()
        );
    }

    #[test]
    fn a_config_that_does_not_load_skips_the_remembered_device_instead_of_failing() {
        let store = InMemoryCredentialStore::new();
        let authenticator = ScriptedAuthenticator::passing();
        let (dir, _keys) = remembered_directory(&store, Gate::Ungated);
        std::fs::write(dir.path().join("config.toml"), "not = = toml").unwrap();

        assert!(
            remembered_keys(
                sources(&store, &authenticator),
                dir.path(),
                KeyUse::WriteDatabase
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn a_directory_that_never_opted_in_does_not_consult_the_store() {
        let store = InMemoryCredentialStore::new();
        let authenticator = ScriptedAuthenticator::passing();
        let (dir, _keys) = remembered_directory(&store, Gate::Ungated);

        assert!(
            remembered_keys(
                sources(&store, &authenticator),
                dir.path(),
                KeyUse::WriteDatabase
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn each_failed_os_check_is_one_warning_naming_its_outcome_and_reason() {
        let store = InMemoryCredentialStore::new();
        let (dir, _keys) = opted_in_directory(&store, Gate::Gated);
        let cases = [
            (
                OsReauthError::Cancelled,
                "Warning: Remembered device not used: OS sign-in was cancelled",
            ),
            (
                OsReauthError::Denied,
                "Warning: Remembered device not used: OS sign-in was denied",
            ),
            (
                OsReauthError::Unavailable {
                    reason: "no polkit authentication agent answered".to_owned(),
                },
                "Warning: Remembered device not used: OS sign-in is unavailable: \
                 no polkit authentication agent answered",
            ),
        ];

        for key_use in [
            KeyUse::WriteDatabase,
            KeyUse::ReadDatabase,
            KeyUse::KeysOnly,
        ] {
            for (outcome, line) in cases.clone() {
                let authenticator = ScriptedAuthenticator::failing(outcome);

                let consulted =
                    consult_remembered(sources(&store, &authenticator), dir.path(), key_use)
                        .unwrap();

                let Remembered::NotUsed(warning) = consulted else {
                    panic!("expected a warning for {line:?}");
                };
                assert_eq!(warning, line);
                assert_eq!(authenticator.checks(), 1);
            }
        }
    }

    #[test]
    fn without_a_terminal_on_stdin_the_check_is_reported_unavailable_for_every_use() {
        let store = InMemoryCredentialStore::new();
        let authenticator = ScriptedAuthenticator::passing();
        let (dir, _keys) = opted_in_directory(&store, Gate::Gated);
        let sources = UnlockSources {
            stdin_is_terminal: false,
            ..sources(&store, &authenticator)
        };

        for key_use in [
            KeyUse::WriteDatabase,
            KeyUse::ReadDatabase,
            KeyUse::KeysOnly,
        ] {
            let Remembered::NotUsed(warning) =
                consult_remembered(sources, dir.path(), key_use).unwrap()
            else {
                panic!("the gated remembered device was used without a terminal");
            };
            assert_eq!(
                warning,
                "Warning: Remembered device not used: OS sign-in is unavailable: \
                 stdin is not a terminal"
            );
        }
        assert_eq!(authenticator.checks(), 0);
    }

    #[test]
    fn a_newer_database_stops_every_use_but_one_that_needs_only_its_keys() {
        let store = InMemoryCredentialStore::new();
        let authenticator = ScriptedAuthenticator::passing();
        let (dir, keys) = opted_in_directory(&store, Gate::Ungated);
        let connection = rusqlite::Connection::open(dir.path().join("data.db")).unwrap();
        connection
            .execute_batch(&keys.db_key().key_pragma())
            .unwrap();
        stamp_newer_schema(&connection).unwrap();
        drop(connection);
        let resolve = |key_use| {
            resolve_database_key(sources(&store, &authenticator), dir.path(), None, key_use)
        };

        for key_use in [KeyUse::WriteDatabase, KeyUse::ReadDatabase] {
            let error = resolve(key_use).err().expect("a newer schema is refused");
            assert!(
                format!("{error:#}").contains("update the app to open it"),
                "{error:#}"
            );
        }
        assert_eq!(
            resolve(KeyUse::KeysOnly).unwrap().key.as_bytes(),
            keys.db_key().as_bytes()
        );
        assert_eq!(
            resolve_key_set(sources(&store, &authenticator), dir.path(), None)
                .unwrap()
                .to_bytes(),
            keys.to_bytes()
        );
    }

    /// No key helps a command that reads then, and one that writes undoes the change, so it needs the
    /// keys that open the database, and no others.
    #[test]
    fn an_interrupted_change_stops_a_reader_and_leaves_a_writer_the_right_keys() {
        let store = InMemoryCredentialStore::new();
        let authenticator = ScriptedAuthenticator::passing();
        let (dir, keys) = opted_in_directory(&store, Gate::Ungated);
        let running = tempfile::tempdir().unwrap();
        let path = |dir: &tempfile::TempDir, suffix| dir.path().join(format!("data.db{suffix}"));
        std::fs::copy(path(&dir, ""), path(&running, "")).unwrap();
        let writer = rusqlite::Connection::open(path(&running, "")).unwrap();
        writer.execute_batch(&keys.db_key().key_pragma()).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode = DELETE;
                 BEGIN; CREATE TABLE never_committed AS SELECT 1;",
            )
            .unwrap();
        writer.cache_flush().unwrap();
        for suffix in ["", "-journal"] {
            std::fs::copy(path(&running, suffix), path(&dir, suffix)).unwrap();
        }
        let consult =
            |key_use| consult_remembered(sources(&store, &authenticator), dir.path(), key_use);

        let reading = consult(KeyUse::ReadDatabase).err().expect("no reader can");
        assert!(
            matches!(
                reading.downcast_ref(),
                Some(DbError::InterruptedChange { .. })
            ),
            "{reading:?}"
        );
        let Remembered::Keys(resolved) = consult(KeyUse::KeysOnly).unwrap() else {
            panic!("the keys open the database once the change is undone");
        };
        assert_eq!(resolved.keys.to_bytes(), keys.to_bytes());

        let salt = read_salt(dir.path()).unwrap();
        let earlier = derive_key_set(Zeroizing::new("an earlier passkey".to_owned()), &salt);
        remembered_device::remember_directory(&store, dir.path(), &earlier.unwrap(), Gate::Ungated)
            .unwrap();
        assert!(matches!(
            consult(KeyUse::KeysOnly).unwrap(),
            Remembered::NotUsed(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_os_check_falls_to_askpass_then_to_the_no_passkey_error() {
        let store = InMemoryCredentialStore::new();
        let (dir, keys) = opted_in_directory(&store, Gate::Gated);
        let tools = tempfile::tempdir().unwrap();
        let program = executable_script(tools.path(), "askpass", &format!("echo '{PASSKEY}'"));
        let outcomes = [
            OsReauthError::Cancelled,
            OsReauthError::Denied,
            OsReauthError::Unavailable {
                reason: "no polkit authentication agent answered".to_owned(),
            },
        ];

        for outcome in outcomes {
            let authenticator = ScriptedAuthenticator::failing(outcome.clone());
            let with_askpass = UnlockSources {
                askpass_program: Some(&program),
                ..sources(&store, &authenticator)
            };

            let unlocked =
                resolve_database_key(with_askpass, dir.path(), None, KeyUse::WriteDatabase)
                    .unwrap();
            let Err(error) = resolve_database_key(
                sources(&store, &authenticator),
                dir.path(),
                None,
                KeyUse::WriteDatabase,
            ) else {
                panic!("unlocked without askpass or a passkey after {outcome:?}");
            };

            assert_eq!(
                unlocked.key.as_bytes(),
                keys.db_key().as_bytes(),
                "{outcome:?}"
            );
            assert_eq!(
                error.to_string(),
                PasskeyKind::Current {
                    data_dir: dir.path()
                }
                .missing_message()
            );
            assert_eq!(authenticator.checks(), 2);
        }
    }

    #[test]
    fn a_supplied_passkey_never_runs_the_check() {
        let store = InMemoryCredentialStore::new();
        let authenticator = ScriptedAuthenticator::passing();
        let (dir, keys) = opted_in_directory(&store, Gate::Gated);

        let unlocked = resolve_database_key(
            sources(&store, &authenticator),
            dir.path(),
            Some(Zeroizing::new(PASSKEY.to_owned())),
            KeyUse::WriteDatabase,
        )
        .unwrap();

        assert_eq!(unlocked.key.as_bytes(), keys.db_key().as_bytes());
        assert_eq!(authenticator.checks(), 0);
    }

    #[test]
    fn a_passing_check_unlocks_a_gated_device_on_a_terminal() {
        let store = InMemoryCredentialStore::new();
        let authenticator = ScriptedAuthenticator::passing();
        let (dir, keys) = opted_in_directory(&store, Gate::Gated);

        let unlocked = automatic_keys(
            sources(&store, &authenticator),
            dir.path(),
            KeyUse::KeysOnly,
        )
        .unwrap()
        .unwrap();

        assert_eq!(unlocked.keys.to_bytes(), keys.to_bytes());
        assert_eq!(authenticator.checks(), 1);
    }

    #[test]
    fn without_a_terminal_on_stdin_an_ungated_device_still_unlocks() {
        let store = InMemoryCredentialStore::new();
        let authenticator = ScriptedAuthenticator::passing();
        let (dir, keys) = opted_in_directory(&store, Gate::Ungated);
        let sources = UnlockSources {
            stdin_is_terminal: false,
            ..sources(&store, &authenticator)
        };

        let unlocked = automatic_keys(sources, dir.path(), KeyUse::WriteDatabase)
            .unwrap()
            .unwrap();

        assert_eq!(unlocked.keys.to_bytes(), keys.to_bytes());
        assert_eq!(authenticator.checks(), 0);
    }
}
