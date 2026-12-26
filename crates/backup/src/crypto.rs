//! Backup-specific encryption using XChaCha20-Poly1305 with Argon2id key derivation.

use std::fmt::Write;
use std::path::Path;

use adamantine_core::crypto::KeySet;
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit},
};
use hkdf::Hkdf;
use rand::Rng;
use sha2::Sha256;

use crate::error::{BackupError, Result};
use crate::index::WrappedDek;

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const MIN_CIPHERTEXT_LEN: usize = NONCE_LEN + TAG_LEN;

/// Borrows the backup key, or returns `None` for a plaintext data directory.
pub fn resolve_backup_key(keys: Option<&KeySet>) -> Option<&[u8; 32]> {
    keys.map(KeySet::backup_key)
}

/// Errors with [`BackupError::SaltMissing`] when the data directory of `backups_dir` has no
/// `.salt`. For where an encrypted backup is at hand.
pub(crate) fn require_salt(backups_dir: &Path) -> Result<()> {
    let path = backups_dir.with_file_name(".salt");
    if path.exists() {
        Ok(())
    } else {
        Err(BackupError::SaltMissing { path })
    }
}

/// Encrypts plaintext with XChaCha20-Poly1305.
///
/// Output format: [24-byte nonce][ciphertext + 16-byte Poly1305 tag].
pub fn encrypt_payload(plaintext: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = chacha20poly1305::XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(BackupError::Encrypt)?;

    let mut output = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    output.extend_from_slice(nonce_bytes.as_ref());
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

/// Decrypts a payload produced by `encrypt_payload`.
///
/// Expects at least 24 + 16 bytes (nonce + tag). Returns an error if the data is too
/// short or if authentication fails.
pub fn decrypt_payload(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
    if data.len() < MIN_CIPHERTEXT_LEN {
        return Err(BackupError::CiphertextTooShort {
            expected: MIN_CIPHERTEXT_LEN,
            actual: data.len(),
        });
    }

    let (nonce_bytes, ciphertext) = data.split_at(NONCE_LEN);
    let nonce = chacha20poly1305::XNonce::from_slice(nonce_bytes);
    let cipher = XChaCha20Poly1305::new(key.into());

    cipher
        .decrypt(nonce, ciphertext.as_ref())
        .map_err(BackupError::Decrypt)
}

const FINGERPRINT_CONTEXT: &[u8] = b"libllm-backup-kek-fingerprint-v1";
const FINGERPRINT_LEN: usize = 16;

/// Derives a 16-byte non-reversible fingerprint of a KEK, rendered as
/// 32 lowercase hex chars. Stable across rewraps of the same underlying key.
#[expect(
    clippy::expect_used,
    reason = "HKDF-SHA256 can expand to 16 bytes, and fmt::Write for String is infallible"
)]
pub fn compute_kek_fingerprint(kek: &[u8; 32]) -> String {
    let hk = Hkdf::<Sha256>::new(None, kek);
    let mut out = [0u8; FINGERPRINT_LEN];
    hk.expand(FINGERPRINT_CONTEXT, &mut out)
        .expect("16 bytes is within HKDF-SHA256's output limit");
    let mut hex = String::with_capacity(32);
    for byte in out {
        write!(hex, "{byte:02x}").expect("write to String cannot fail");
    }
    hex
}

/// Generates a random 32-byte data encryption key via the OS CSPRNG.
///
/// Panics if the OS CSPRNG is unavailable (this is the contract of `fill_bytes`).
pub(crate) fn generate_dek() -> [u8; 32] {
    let mut dek = [0u8; 32];
    rand::rng().fill_bytes(&mut dek);
    dek
}

/// Encrypts a DEK under a KEK using the existing AEAD.
pub fn wrap_dek(dek: &[u8; 32], kek: &[u8; 32]) -> Result<WrappedDek> {
    let blob = encrypt_payload(dek, kek)?;
    Ok(WrappedDek { blob })
}

/// Decrypts a wrapped DEK with a KEK. Returns error on authentication failure.
pub fn unwrap_dek(wrapped: &WrappedDek, kek: &[u8; 32]) -> Result<[u8; 32]> {
    let bytes = decrypt_payload(&wrapped.blob, kek)?;
    if bytes.len() != 32 {
        return Err(BackupError::UnwrappedDekWrongLength {
            actual: bytes.len(),
        });
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod kek_helpers_tests {
    use super::{compute_kek_fingerprint, unwrap_dek, wrap_dek};

    #[test]
    fn fingerprint_is_32_lowercase_hex() {
        let fp = compute_kek_fingerprint(&[0u8; 32]);
        assert_eq!(fp.len(), 32);
        assert!(
            fp.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );
    }

    #[test]
    fn unwrap_rejects_wrong_kek() {
        let wrapped = wrap_dek(&[3u8; 32], &[9u8; 32]).unwrap();
        assert!(unwrap_dek(&wrapped, &[10u8; 32]).is_err());
    }
}
