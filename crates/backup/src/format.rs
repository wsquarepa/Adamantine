//! On-disk layout for self-describing encrypted base backup files.
//!
//! An encrypted base file embeds the chain's wrapped DEK ahead of the payload so the
//! data-encryption key travels with the ciphertext, letting the index be rebuilt
//! from disk alone:
//!
//! ```text
//! MAGIC(4) | format_version(1) | wrapped_dek_len(u16 BE) | wrapped_dek | payload
//! ```

use std::fs::File;
use std::io::{self, Read as _};
use std::path::Path;

use crate::crypto::{encrypt_payload, generate_dek, wrap_dek};
use crate::error::Result;
use crate::index::WrappedDek;

const MAGIC: [u8; 4] = *b"LBKD";
const FORMAT_VERSION: u8 = 1;
const HEADER_PREFIX_LEN: usize = MAGIC.len() + 1 + 2;

/// Prepends the header carrying `wrapped` to `payload`. Panics when `wrapped` does not
/// fit the header's 16-bit length field.
#[expect(
    clippy::expect_used,
    reason = "callers pass a wrap that wrap_dek made or unwrap_dek opened, always 72 bytes"
)]
pub fn encode_base_blob(wrapped: &WrappedDek, payload: &[u8]) -> Vec<u8> {
    let dek_len = u16::try_from(wrapped.blob.len()).expect("a wrapped key has 72 bytes");
    let mut out = Vec::with_capacity(HEADER_PREFIX_LEN + wrapped.blob.len() + payload.len());
    out.extend_from_slice(&MAGIC);
    out.push(FORMAT_VERSION);
    out.extend_from_slice(&dek_len.to_be_bytes());
    out.extend_from_slice(&wrapped.blob);
    out.extend_from_slice(payload);
    out
}

/// A new encrypted base file, and the wrapped key of the chain it starts.
pub struct SealedBase {
    pub file: Vec<u8>,
    pub wrapped_dek: WrappedDek,
}

/// Encrypts `payload`, a compressed database, with a new chain key that the file's header holds
/// wrapped under the backup key `kek`.
pub fn seal_base(payload: &[u8], kek: &[u8; 32]) -> Result<SealedBase> {
    let dek = generate_dek();
    let wrapped_dek = wrap_dek(&dek, kek)?;
    let file = encode_base_blob(&wrapped_dek, &encrypt_payload(payload, &dek)?);
    Ok(SealedBase { file, wrapped_dek })
}

/// Whether `bytes` start as an encrypted base file of this format version does.
fn starts_with_header(bytes: &[u8]) -> bool {
    bytes
        .strip_prefix(&MAGIC)
        .is_some_and(|rest| rest.first() == Some(&FORMAT_VERSION))
}

/// Whether the file at `path` starts as an encrypted base file does. Reads no more
/// than that start.
pub(crate) fn file_has_header(path: &Path) -> io::Result<bool> {
    let mut start = Vec::new();
    File::open(path)?
        .take(HEADER_PREFIX_LEN as u64)
        .read_to_end(&mut start)?;
    Ok(starts_with_header(&start))
}

/// Splits an encrypted base file into its wrapped DEK and payload slice.
///
/// Returns `None` when the magic is absent, the format version is unknown, or the
/// header is truncated: the file is damaged or not an encrypted base.
pub fn decode_base_blob(bytes: &[u8]) -> Option<(WrappedDek, &[u8])> {
    if bytes.len() < HEADER_PREFIX_LEN || !starts_with_header(bytes) {
        return None;
    }
    let dek_len = u16::from_be_bytes([bytes[MAGIC.len() + 1], bytes[MAGIC.len() + 2]]) as usize;
    let dek_end = HEADER_PREFIX_LEN.checked_add(dek_len)?;
    if bytes.len() < dek_end {
        return None;
    }
    let blob = bytes[HEADER_PREFIX_LEN..dek_end].to_vec();
    let payload = &bytes[dek_end..];
    Some((WrappedDek { blob }, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_returns_none_for_truncated_header() {
        let wrapped = WrappedDek {
            blob: vec![3u8; 72],
        };
        let encoded = encode_base_blob(&wrapped, b"payload");
        let truncated = &encoded[..HEADER_PREFIX_LEN + 10];
        assert!(decode_base_blob(truncated).is_none());
    }

    #[test]
    fn decode_returns_none_for_magic_only_too_short() {
        let mut bytes = MAGIC.to_vec();
        bytes.push(FORMAT_VERSION);
        assert!(decode_base_blob(&bytes).is_none());
    }

    #[test]
    fn decode_returns_none_for_unknown_version() {
        let wrapped = WrappedDek {
            blob: vec![5u8; 72],
        };
        let mut encoded = encode_base_blob(&wrapped, b"payload");
        encoded[MAGIC.len()] = FORMAT_VERSION + 1;
        assert!(decode_base_blob(&encoded).is_none());
    }
}
