//! Typed error enum for the backup crate.

use std::path::{Path, PathBuf};

use adamantine_core::crypto::CryptoError;
use adamantine_core::redact::JsonError;
use adamantine_core::text::{MADE_BEFORE_4_0_0, MOVE_DATABASE_OUT, format_size};

use crate::index::SCHEMA_VERSION;
use crate::restore::SAFETY_COPY_FAILED;

/// Which passkey an archived chain can be under. A passkey change moves the chains of the passkey
/// before it along, and may have been killed once it had moved them.
const PASSKEYS_TO_TRY: &str = "Try each passkey this data directory has had since the backup was \
                               taken, and the new passkey of a change that was interrupted";

/// All errors produced by the backup crate.
///
/// The first five say what was tried and what went wrong. Each of the others is one that a caller
/// acts on, or that tells the user what to do or which point is wrong.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// A file or directory could not be read, written, moved or removed. `action` is a clause that
    /// says so in plain words, which both front ends show.
    #[error("{action}: {path}")]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// A file could not be replaced as a whole. It is as it was before. `action` is as in
    /// [`Self::Io`].
    #[error("{action}: {path}")]
    Write {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: CryptoError,
    },

    /// A copy or a checkpoint of the database failed.
    #[error("{action}")]
    Sqlite {
        action: &'static str,
        #[source]
        source: rusqlite::Error,
    },

    /// The index or the re-key journal could not be turned into JSON.
    #[error("{action}")]
    Json {
        action: &'static str,
        #[source]
        source: JsonError,
    },

    /// What a backup file holds could not be compressed, decompressed, diffed or patched.
    #[error("{action}")]
    Payload {
        action: &'static str,
        #[source]
        source: std::io::Error,
    },

    // ---- index ----
    /// The index file could not be read from disk.
    #[error("failed to read index file {path}")]
    IndexRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// The index file could not be deserialized.
    #[error("failed to parse index file {path}")]
    IndexParse {
        path: PathBuf,
        #[source]
        source: JsonError,
    },

    /// A version before 4.0.0 wrote the index. Nothing replaces it, because that version still reads
    /// it and its backups.
    #[error("the backup index {path} {MADE_BEFORE_4_0_0}; keep that version to read it")]
    OlderIndex { path: PathBuf },

    /// A newer build wrote the index. Nothing replaces it, because this build would drop what it
    /// does not know.
    #[error(
        "the backup index {path} has version {found}, newer than the {SCHEMA_VERSION} this \
         version of the app knows; update the app to open it"
    )]
    NewerIndex { path: PathBuf, found: u32 },

    /// The index contains an entry with an unsafe filename (path traversal, absolute path, etc.).
    #[error("backup index contains unsafe filename: {filename}")]
    UnsafeFilename { filename: String },

    /// A path that must be in a data directory has no parent.
    #[error("{path} has no parent")]
    NoParent { path: PathBuf },

    /// No backup point of the index has this id.
    #[error("unknown backup id: {id}")]
    UnknownPoint { id: String },

    /// A diff entry is missing its `base_id` field.
    #[error("the backup index does not say which full backup {id} needs; rebuild the index")]
    DiffWithoutBase { id: String },

    /// The base a diff names is not in the index.
    #[error(
        "the full backup {base_id} that {id} needs is not in the backup index; rebuild the index"
    )]
    BaseNotFound { id: String, base_id: String },

    /// The base a diff names is a diff.
    #[error(
        "the backup index is damaged: it says that {id} needs {base_id}, which is not a full \
         backup; rebuild the index"
    )]
    DiffOnDiff { id: String, base_id: String },

    /// The index has no entries while there are backup files (see
    /// [`crate::index::BackupIndex::lost_its_entries`]).
    #[error(
        "there are backups in {backups} that the backup index does not list; use Rebuild index \
         (`admc recover rebuild-index`), then try again"
    )]
    UnlistedBackups { backups: PathBuf },

    /// The index has no key for the chain of an encrypted base.
    #[error("the backup index has no key for the full backup {id}; rebuild the index")]
    MissingWrappedDek { id: String },

    // ---- restore ----
    /// An encrypted entry in the chain has no passkey.
    #[error("backup {id} is encrypted, and no passkey was given")]
    EncryptedWithoutPasskey { id: String },

    /// There is an encrypted backup, but not the salt that every key is derived with.
    #[error(
        "{path} is missing, and no encrypted backup opens without it, whatever the passkey; put \
         it back from a copy of the data directory, then try again"
    )]
    SaltMissing { path: PathBuf },

    /// The backup chain is archived under a different passkey.
    #[error(
        "backup {target_id} was made under an earlier passkey, with the fingerprint {fingerprint}. \
         Give that passkey with --archived-passkey or ADAMANTINE_ARCHIVED_PASSKEY"
    )]
    ArchivedChainKnown {
        target_id: String,
        fingerprint: String,
    },

    /// The backup chain has no recorded passkey fingerprint and is likely from a different passkey.
    #[error(
        "backup {target_id} was made under an earlier passkey, and the index does not say which. \
         Give that passkey with --archived-passkey or ADAMANTINE_ARCHIVED_PASSKEY"
    )]
    ArchivedChainUnknown { target_id: String },

    /// The archived passkey given is another one than the chain was made under.
    #[error(
        "the passkey given is not the one backup {target_id} was made with: that one has \
         the fingerprint {needed}, and the one given has {given}. {PASSKEYS_TO_TRY}"
    )]
    WrongArchivedPasskey {
        target_id: String,
        needed: String,
        given: String,
    },

    /// The archived passkey given does not open a chain that records no passkey fingerprint, so
    /// nothing says whether the passkey is wrong or the stored key is damaged.
    #[error(
        "the passkey given does not open backup {target_id}. The index does not say which \
         passkey it was made with, so this can be a wrong passkey or a damaged backup file. \
         {PASSKEYS_TO_TRY}"
    )]
    ArchivedPasskeyRefused { target_id: String },

    /// No stored copy of the chain's key opens with the passkey that was tried.
    #[error("the passkey does not open backup {id}")]
    ChainLocked {
        id: String,
        #[source]
        source: Box<BackupError>,
    },

    /// The chain's key is the right one, but the file does not decrypt with it.
    #[error(
        "the backup file {path} is damaged: the passkey is the right one, but this file \
         does not open"
    )]
    DamagedFile {
        path: PathBuf,
        #[source]
        source: Box<BackupError>,
    },

    /// The chain replay succeeded but the plaintext hash did not match the recorded value.
    #[error(
        "the backup does not hold what was backed up: its content has the hash {actual}, not \
         {expected}; restore another backup point"
    )]
    RestoreHashMismatch { expected: String, actual: String },

    /// The live database, or a log file of it, could not be copied as the safety copy.
    #[error(
        "{SAFETY_COPY_FAILED}: {path}. If no program can read the database, {MOVE_DATABASE_OUT}"
    )]
    CopyLiveDatabase {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// The new database is in place, but not known to survive a power cut yet.
    #[error(
        "the new database is in place, but could not be flushed to disk, so a power cut may still \
         undo the change"
    )]
    FlushReplacedDatabase(#[source] std::io::Error),

    /// The restore is done, but a safety copy that it replaced is still there.
    #[error(
        "the backup is restored, but an earlier safety copy could not be removed: {path}; the next \
         restore tries again"
    )]
    EarlierSafetyCopyKept {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    // ---- payload and crypto ----
    /// There is no database to take a backup point of.
    #[error(
        "the database {path} is missing or empty, so there is nothing to back up; put it back, or \
         restore a backup point"
    )]
    NoDatabase { path: PathBuf },

    /// The database is larger than a backup point can hold.
    #[error(
        "the database is too large to back up: a backup point holds at most {}",
        format_size(max_bytes.unsigned_abs())
    )]
    DatabaseTooLarge { bytes: i64, max_bytes: i64 },

    /// The decompressed payload exceeded the size cap.
    #[error("the backup holds more than {}, the most that can be restored", format_size(*cap))]
    DecompressTooLarge { cap: u64 },

    /// A new diff does not rebuild the database it was made from. A snapshot logs this and stores
    /// a base instead.
    #[error("the changes since the last full backup do not rebuild the database")]
    DiffMismatch,

    /// XChaCha20-Poly1305 encryption failed.
    #[error("encryption failed")]
    Encrypt(chacha20poly1305::Error),

    /// XChaCha20-Poly1305 decryption failed (authentication error).
    #[error("decryption failed")]
    Decrypt(chacha20poly1305::Error),

    /// The ciphertext blob is too short to contain a nonce and tag.
    #[error(
        "the encrypted data is cut short: {actual} bytes, where at least {expected} are needed"
    )]
    CiphertextTooShort { expected: usize, actual: usize },

    /// An encrypted base file does not start with the header that holds its chain's key.
    #[error("the file does not start as an encrypted full backup does")]
    NoBaseHeader,

    /// An unwrapped DEK has the wrong byte length.
    #[error("the key of the backup has {actual} bytes, not 32")]
    UnwrappedDekWrongLength { actual: usize },

    /// A wrapped DEK exceeds the u16 length field of an encrypted base file's header.
    #[error("wrapped DEK too large for base header: {len} bytes exceeds u16::MAX")]
    WrappedDekTooLarge { len: usize },

    // ---- rekey ----
    /// The file of a full backup is missing whose key a passkey change must move to the new passkey.
    /// Nobody can tell whether it is lost for good, so the chain is not left behind silently.
    #[error(
        "the full backup {path} is missing; put it back, or use Rebuild index (`admc recover \
         rebuild-index`) to go on without it, then try again"
    )]
    MissingFullBackup { path: PathBuf },

    /// The index does not list an encrypted full backup, so a passkey change would leave it under the
    /// old passkey without a word.
    #[error(
        "the full backup {path} is not in the backup index; use Rebuild index (`admc recover \
         rebuild-index`), then try again"
    )]
    UnlistedFullBackup { path: PathBuf },

    /// The index has a full backup under an unknown passkey, as a rebuild under another one leaves it,
    /// but the current passkey opens it. A passkey change would leave it under the old one.
    #[error(
        "the current passkey opens the full backup {id}, but the backup index does not say so; use \
         Rebuild index (`admc recover rebuild-index`), then try again"
    )]
    UnrecognizedFullBackup { id: String },

    /// A copy that a rebuild made of an earlier index cannot be read. A passkey change moves the keys
    /// in it too, or the old passkey and the copy would still open the backups. It is not the index,
    /// so a rebuild does not help.
    #[error(
        "{path}, a copy of an earlier backup index, could not be read, so it may still open backups \
         with the old passkey; make it readable, or move it out of the folder, then try again"
    )]
    IndexCopyRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// The header of an active base holds another key than the index.
    #[error(
        "the key in the file of the full backup {id} is not the one in the backup index; \
         rebuild the index, then try again"
    )]
    RekeyHeaderMismatch { id: String },

    /// Unwrapping a DEK during rekey failed.
    #[error("the passkey does not open the key of the full backup {id}; rebuild the backup index")]
    RekeyUnwrapDek {
        id: String,
        #[source]
        source: Box<BackupError>,
    },

    /// The rekey journal is present but the current passkey fingerprint matches neither old nor new.
    #[error(transparent)]
    RekeyJournalUnresolvable(Box<RekeyJournalUnresolvable>),

    /// The journal of an interrupted passkey change does not parse, so it does not name the two
    /// passkeys. The chain keys are safe without it: the index has them under the old passkey,
    /// and the headers have those already moved under the new one. A rebuild takes whichever of the
    /// two the passkey opens, but only once the journal is gone, because it would settle the change
    /// first.
    #[error(
        "a passkey change was interrupted, and its journal is damaged, so nothing was changed. \
         The backups still open with the old passkey or the new one: (1) keep a copy of {}, \
         (2) move {} out of it, (3) rebuild the backup index with the passkey that opens the \
         database, or with either one when the database is gone, (4) try again",
        path.with_file_name("").display(),
        path.display()
    )]
    RekeyJournalDamaged {
        path: PathBuf,
        #[source]
        source: JsonError,
    },

    /// No KEK was supplied but a rekey journal was found.
    #[error(
        "a passkey change was interrupted, and no passkey was given; \
         give the one that opens the database"
    )]
    RekeyJournalNoKek,

    /// A passkey change is pending and the given passkey does not open the database.
    #[error(
        "a passkey change was interrupted, and this passkey does not open {database}; \
         give the one that does, the old or the new. If the database is damaged and neither \
         does, {MOVE_DATABASE_OUT}"
    )]
    RekeyWrongPasskey { database: PathBuf },

    /// Which passkey opens the live database could not be found out.
    #[error(
        "the database {path} could not be read to see which passkey opens it. If no program can \
         read it, {MOVE_DATABASE_OUT}"
    )]
    ProbeDatabase {
        path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },
}

impl BackupError {
    /// Maps the error of a step on the file or directory at `path` to [`Self::Io`]. `action` says
    /// in a plain clause what could not be done, such as "a backup file could not be read"; the path
    /// follows it in the message.
    pub(crate) fn io(action: &'static str, path: &Path) -> impl Fn(std::io::Error) -> Self + use<> {
        let path = path.to_owned();
        move |source| Self::Io {
            action,
            path: path.clone(),
            source,
        }
    }

    /// Maps the error of replacing the file at `path` to [`Self::Write`], as [`Self::io`] does.
    pub(crate) fn write(
        action: &'static str,
        path: &Path,
    ) -> impl FnOnce(CryptoError) -> Self + use<> {
        let path = path.to_owned();
        move |source| Self::Write {
            action,
            path,
            source,
        }
    }

    /// Whether the index file itself cannot be used, which Rebuild index is for.
    pub fn is_unreadable_index(&self) -> bool {
        matches!(
            self,
            Self::IndexRead { .. } | Self::IndexParse { .. } | Self::UnsafeFilename { .. }
        )
    }
}

/// Detail payload for [`BackupError::RekeyJournalUnresolvable`]. Boxed inside the
/// enum so the common `BackupError` stays small (clippy `result_large_err`).
#[derive(Debug, thiserror::Error)]
#[error(
    "a passkey change was interrupted, and this passkey (fingerprint {current}) is neither the \
     old one ({old_fp}) nor the new one ({new_fp}); check the passkey and try again. \
     If it is right, abandon the change by hand: delete '{}' to remove the journal.",
    self.journal.display()
)]
pub struct RekeyJournalUnresolvable {
    pub current: String,
    pub old_fp: String,
    pub new_fp: String,
    pub journal: PathBuf,
}

/// Convenience alias used throughout the backup crate.
pub type Result<T> = std::result::Result<T, BackupError>;
