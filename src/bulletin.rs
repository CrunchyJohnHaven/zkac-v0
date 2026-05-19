//! Public bulletin for the ZKAC v0 protocol.
//!
//! Parent spec component: `PROTOCOL_V0.md` Component 5 (Public bulletin).
//!
//! The bulletin is a deterministic snapshot of the protocol's externally
//! visible state, written to a directory under canonical filenames. A
//! non-participant clones the directory, reads the files, and can verify
//! that the recorded trailing digest is exactly the digest produced by
//! replaying the log entries from `GENESIS_DIGEST`. No participant private
//! state is written.
//!
//! Files written by `write_snapshot`:
//!
//! - `version.txt`         — ASCII version string, currently `ZKAC-v0\n`.
//! - `log.bin`             — length-prefixed concatenation of log entries.
//! - `tail.hex`            — hex of the trailing SHA-256 digest.
//! - `group_pubkey.hex`    — hex of the FROST group verifying key bytes.
//! - `protocol_text.txt`   — verbatim agreed protocol text.
//! - `protocol_text_hash.hex` — hex of SHA-256(protocol_text.txt).
//!
//! Files read by `verify_snapshot`:
//!
//! - All of the above. The function reconstructs the log entries, replays
//!   the hashchain from `GENESIS_DIGEST`, and asserts the recomputed
//!   trailing digest equals the stored `tail.hex`. It also verifies that
//!   the recorded `protocol_text_hash.hex` matches the SHA-256 of the
//!   recorded `protocol_text.txt`.
//!
//! No cryptographic verification of the FROST group public key is
//! performed here; that key is consumed by external verifiers (any
//! conforming EdDSA verifier can verify per-entry FROST signatures that
//! the bulletin chooses to publish in extension files).

use std::fs;
use std::io;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::log::{replay, Entry, Log, DIGEST_LEN};

/// Canonical version string written into `version.txt`.
pub const BULLETIN_VERSION: &str = "ZKAC-v0";

/// Errors returned by the bulletin layer.
#[derive(Debug)]
pub enum BulletinError {
    /// File IO failure (open, read, write).
    Io(io::Error),
    /// A required file is missing from the bulletin directory.
    MissingFile(&'static str),
    /// A hex-encoded byte string did not decode.
    InvalidHex(&'static str),
    /// The length prefix of a log entry exceeded the remaining buffer.
    TruncatedEntry,
    /// The recomputed trailing digest does not match the stored
    /// `tail.hex`. Indicates tampering with `log.bin` or `tail.hex`.
    TailMismatch {
        /// Stored trailing digest (lowercase hex).
        stored: String,
        /// Recomputed trailing digest (lowercase hex).
        recomputed: String,
    },
    /// The recomputed protocol-text hash does not match
    /// `protocol_text_hash.hex`. Indicates tampering with either file.
    ProtocolHashMismatch {
        /// Stored protocol-text hash (lowercase hex).
        stored: String,
        /// Recomputed protocol-text hash (lowercase hex).
        recomputed: String,
    },
    /// The recorded `version.txt` is not a recognised bulletin version.
    UnsupportedVersion(String),
}

impl From<io::Error> for BulletinError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Snapshot recovered from a bulletin directory by `verify_snapshot`.
#[derive(Clone)]
pub struct BulletinSnapshot {
    /// Reconstructed log entries in publication order.
    pub entries: Vec<Entry>,
    /// Trailing digest recovered from `tail.hex` and re-verified by replay.
    pub tail: [u8; DIGEST_LEN],
    /// Group verifying key bytes recovered from `group_pubkey.hex`.
    pub group_pubkey_bytes: Vec<u8>,
    /// Agreed protocol text recovered from `protocol_text.txt`.
    pub protocol_text: String,
    /// SHA-256 of `protocol_text` (re-verified against `protocol_text_hash.hex`).
    pub protocol_text_hash: [u8; DIGEST_LEN],
}

/// Serialise a `Log` to the length-prefixed byte format consumed by
/// `parse_log_bin`. Each entry is encoded as a 4-byte big-endian length
/// followed by the payload bytes.
fn serialise_log_bin(log: &Log) -> Vec<u8> {
    let mut buf = Vec::new();
    for entry in log.entries() {
        let payload = entry.payload();
        let len = payload.len() as u32;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(payload);
    }
    buf
}

/// Parse the length-prefixed byte format produced by `serialise_log_bin`.
fn parse_log_bin(buf: &[u8]) -> Result<Vec<Entry>, BulletinError> {
    let mut entries = Vec::new();
    let mut cursor = 0usize;
    while cursor < buf.len() {
        if cursor + 4 > buf.len() {
            return Err(BulletinError::TruncatedEntry);
        }
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(&buf[cursor..cursor + 4]);
        let len = u32::from_be_bytes(len_bytes) as usize;
        cursor += 4;
        if cursor + len > buf.len() {
            return Err(BulletinError::TruncatedEntry);
        }
        entries.push(Entry::new(buf[cursor..cursor + len].to_vec()));
        cursor += len;
    }
    Ok(entries)
}

/// Write a bulletin snapshot to `dir`. Creates the directory if missing.
///
/// `group_pubkey_bytes` is the byte serialisation of the FROST group
/// verifying key (e.g. the 32-byte Ed25519 compressed form). The bulletin
/// stores it as hex; downstream verifiers parse it with their preferred
/// EdDSA / FROST library.
pub fn write_snapshot(
    dir: &Path,
    log: &Log,
    group_pubkey_bytes: &[u8],
    protocol_text: &str,
) -> Result<(), BulletinError> {
    fs::create_dir_all(dir)?;

    fs::write(dir.join("version.txt"), format!("{BULLETIN_VERSION}\n"))?;
    fs::write(dir.join("log.bin"), serialise_log_bin(log))?;
    fs::write(dir.join("tail.hex"), hex::encode(log.tail()))?;
    fs::write(
        dir.join("group_pubkey.hex"),
        hex::encode(group_pubkey_bytes),
    )?;
    fs::write(dir.join("protocol_text.txt"), protocol_text)?;
    let mut hasher = Sha256::new();
    hasher.update(protocol_text.as_bytes());
    let protocol_text_hash: [u8; DIGEST_LEN] = hasher.finalize().into();
    fs::write(
        dir.join("protocol_text_hash.hex"),
        hex::encode(protocol_text_hash),
    )?;

    Ok(())
}

/// Read and verify a bulletin snapshot at `dir`.
///
/// Verification steps:
///
/// 1. `version.txt` matches `BULLETIN_VERSION`.
/// 2. `log.bin` parses cleanly into a sequence of entries.
/// 3. `replay(GENESIS_DIGEST, &entries) == decode(tail.hex)`.
/// 4. `SHA-256(protocol_text.txt) == decode(protocol_text_hash.hex)`.
///
/// If all steps succeed, returns a `BulletinSnapshot` containing the
/// recovered, verified data.
pub fn verify_snapshot(dir: &Path) -> Result<BulletinSnapshot, BulletinError> {
    let version = read_required_string(dir, "version.txt")?;
    let trimmed_version = version.trim_end_matches('\n').to_string();
    if trimmed_version != BULLETIN_VERSION {
        return Err(BulletinError::UnsupportedVersion(trimmed_version));
    }

    let log_bytes = read_required_bytes(dir, "log.bin")?;
    let entries = parse_log_bin(&log_bytes)?;

    let stored_tail_hex = read_required_string(dir, "tail.hex")?;
    let stored_tail = decode_hex_array::<DIGEST_LEN>(&stored_tail_hex, "tail.hex")?;

    let recomputed_tail = replay(&crate::log::GENESIS_DIGEST, &entries);
    if recomputed_tail != stored_tail {
        return Err(BulletinError::TailMismatch {
            stored: hex::encode(stored_tail),
            recomputed: hex::encode(recomputed_tail),
        });
    }

    let group_pubkey_hex = read_required_string(dir, "group_pubkey.hex")?;
    let group_pubkey_bytes =
        hex::decode(group_pubkey_hex.trim()).map_err(|_| BulletinError::InvalidHex("group_pubkey.hex"))?;

    let protocol_text = read_required_string(dir, "protocol_text.txt")?;
    let stored_protocol_hash_hex = read_required_string(dir, "protocol_text_hash.hex")?;
    let stored_protocol_hash =
        decode_hex_array::<DIGEST_LEN>(&stored_protocol_hash_hex, "protocol_text_hash.hex")?;

    let mut hasher = Sha256::new();
    hasher.update(protocol_text.as_bytes());
    let recomputed_protocol_hash: [u8; DIGEST_LEN] = hasher.finalize().into();
    if recomputed_protocol_hash != stored_protocol_hash {
        return Err(BulletinError::ProtocolHashMismatch {
            stored: hex::encode(stored_protocol_hash),
            recomputed: hex::encode(recomputed_protocol_hash),
        });
    }

    Ok(BulletinSnapshot {
        entries,
        tail: recomputed_tail,
        group_pubkey_bytes,
        protocol_text,
        protocol_text_hash: recomputed_protocol_hash,
    })
}

fn read_required_string(dir: &Path, name: &'static str) -> Result<String, BulletinError> {
    let path = dir.join(name);
    if !path.exists() {
        return Err(BulletinError::MissingFile(name));
    }
    Ok(fs::read_to_string(path)?)
}

fn read_required_bytes(dir: &Path, name: &'static str) -> Result<Vec<u8>, BulletinError> {
    let path = dir.join(name);
    if !path.exists() {
        return Err(BulletinError::MissingFile(name));
    }
    Ok(fs::read(path)?)
}

fn decode_hex_array<const N: usize>(
    s: &str,
    field: &'static str,
) -> Result<[u8; N], BulletinError> {
    let bytes = hex::decode(s.trim()).map_err(|_| BulletinError::InvalidHex(field))?;
    if bytes.len() != N {
        return Err(BulletinError::InvalidHex(field));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}
