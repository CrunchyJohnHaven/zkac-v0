//! Standalone external verifier for a ZKAC v0 launch bulletin.
//!
//! This binary is the auditor's tool: a third party clones the bulletin
//! directory produced by the genesis ceremony and runs this verifier to
//! confirm the recorded state is internally consistent and signed by the
//! advertised threshold quorum, WITHOUT trusting any code from the
//! `zkac-v0` crate. The only dependencies are public Rust cryptography
//! crates (`sha2`, `ed25519-dalek`, `curve25519-dalek`, `hex`).
//!
//! Bulletin file layout (canonical, see `zkac-v0/src/bulletin.rs`):
//!
//! - `version.txt`            — ASCII version string, must equal `ZKAC-v0\n`.
//! - `log.bin`                — length-prefixed concatenation of log entries.
//!                              Each entry is 4-byte big-endian length, then
//!                              the payload. The launch entry's payload is
//!                              128 bytes of launch data followed by a
//!                              64-byte Ed25519/FROST signature.
//! - `tail.hex`               — hex of the trailing SHA-256 hashchain digest.
//! - `group_pubkey.hex`       — hex of the 32-byte Ed25519 group verifying key.
//! - `protocol_text.txt`      — verbatim agreed protocol text.
//! - `protocol_text_hash.hex` — hex of SHA-256(protocol_text.txt).
//!
//! Verification steps (in order):
//!
//! 1. `version.txt` (trimmed of a single trailing newline) equals `ZKAC-v0`.
//! 2. The SHA-256 hashchain replays from `GENESIS_DIGEST` over the parsed
//!    log entries and yields exactly the bytes in `tail.hex`.
//! 3. SHA-256 of `protocol_text.txt` equals `protocol_text_hash.hex`.
//! 4. For each log entry, the trailing 64 bytes parse as a standard
//!    Ed25519 RFC 8032 signature that verifies against the group public
//!    key in `group_pubkey.hex`, signing the bytes that precede it.
//!
//! Exit codes:
//!
//! - `0` on success; prints `VERIFIED: <tail_hex>` to stdout.
//! - non-zero on any failure; prints a single-line error to stderr.
//!
//! Independence guarantee: this binary does not link to the `zkac-v0`
//! crate. The `GENESIS_DIGEST` constant is the SHA-256 of the empty
//! string (the standard convention, recomputable by any third party).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(warnings)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ed25519_dalek::{Signature, Verifier, VerifyingKey, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};
use sha2::{Digest, Sha256};

/// Length of a SHA-256 digest in bytes.
const DIGEST_LEN: usize = 32;

/// Canonical version string written into `version.txt` (without trailing newline).
const BULLETIN_VERSION: &str = "ZKAC-v0";

/// Genesis digest for the hashchain. By convention this is
/// `SHA-256(<empty input>)`, which any third party can recover with no
/// secret material. Derived constant; the same value is used by
/// `zkac-v0/src/log.rs::GENESIS_DIGEST` and can be reconstructed locally
/// by running `sha256sum < /dev/null`.
const GENESIS_DIGEST: [u8; DIGEST_LEN] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// Typed verification errors. Each variant maps to a single-line error
/// message printed to stderr; the binary never panics on verification
/// failure.
#[derive(Debug)]
enum VerifyError {
    /// File IO failure (missing file, permission denied, etc.).
    Io {
        /// Bulletin-relative filename being read.
        file: &'static str,
        /// Underlying IO error message.
        message: String,
    },
    /// Required bulletin file is missing.
    MissingFile(&'static str),
    /// Version string is not `ZKAC-v0`.
    UnsupportedVersion(String),
    /// A hex-encoded byte string failed to decode or had wrong length.
    InvalidHex {
        /// Field name (e.g. `tail.hex`).
        field: &'static str,
        /// Optional decoding diagnostic.
        message: String,
    },
    /// `log.bin` is malformed (length prefix exceeds remaining buffer).
    MalformedLog(String),
    /// A log entry is too short to contain a 64-byte signature plus payload.
    LogEntryTooShort {
        /// Zero-based entry index.
        index: usize,
        /// Actual byte length.
        length: usize,
    },
    /// Recomputed hashchain tail does not match `tail.hex`.
    TailMismatch {
        /// Stored tail digest (lowercase hex).
        stored: String,
        /// Recomputed tail digest (lowercase hex).
        recomputed: String,
    },
    /// Recomputed protocol-text hash does not match
    /// `protocol_text_hash.hex`.
    ProtocolHashMismatch {
        /// Stored hash (lowercase hex).
        stored: String,
        /// Recomputed hash (lowercase hex).
        recomputed: String,
    },
    /// Group public key is not a valid 32-byte Ed25519 verifying key.
    InvalidGroupPubkey(String),
    /// Aggregate signature on some log entry did not verify.
    SignatureInvalid {
        /// Zero-based entry index.
        index: usize,
        /// Diagnostic from the Ed25519 verifier.
        message: String,
    },
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::Io { file, message } => {
                write!(f, "io error reading {file}: {message}")
            }
            VerifyError::MissingFile(name) => write!(f, "missing required file: {name}"),
            VerifyError::UnsupportedVersion(v) => {
                write!(f, "unsupported bulletin version: {v:?}, expected {BULLETIN_VERSION:?}")
            }
            VerifyError::InvalidHex { field, message } => {
                write!(f, "invalid hex in {field}: {message}")
            }
            VerifyError::MalformedLog(msg) => write!(f, "malformed log.bin: {msg}"),
            VerifyError::LogEntryTooShort { index, length } => write!(
                f,
                "log entry {index} too short ({length} bytes) to contain a 64-byte signature"
            ),
            VerifyError::TailMismatch { stored, recomputed } => write!(
                f,
                "tail mismatch: stored {stored} but recomputed {recomputed}"
            ),
            VerifyError::ProtocolHashMismatch { stored, recomputed } => write!(
                f,
                "protocol_text_hash mismatch: stored {stored} but recomputed {recomputed}"
            ),
            VerifyError::InvalidGroupPubkey(msg) => {
                write!(f, "invalid group_pubkey.hex: {msg}")
            }
            VerifyError::SignatureInvalid { index, message } => {
                write!(f, "signature invalid on log entry {index}: {message}")
            }
        }
    }
}

impl std::error::Error for VerifyError {}

/// Read a required text file from the bulletin directory and return its
/// contents as a `String`.
fn read_required_string(dir: &Path, name: &'static str) -> Result<String, VerifyError> {
    let path = dir.join(name);
    if !path.exists() {
        return Err(VerifyError::MissingFile(name));
    }
    fs::read_to_string(&path).map_err(|e| VerifyError::Io {
        file: name,
        message: e.to_string(),
    })
}

/// Read a required binary file from the bulletin directory.
fn read_required_bytes(dir: &Path, name: &'static str) -> Result<Vec<u8>, VerifyError> {
    let path = dir.join(name);
    if !path.exists() {
        return Err(VerifyError::MissingFile(name));
    }
    fs::read(&path).map_err(|e| VerifyError::Io {
        file: name,
        message: e.to_string(),
    })
}

/// Decode a hex-encoded fixed-size byte array.
fn decode_hex_array<const N: usize>(
    s: &str,
    field: &'static str,
) -> Result<[u8; N], VerifyError> {
    let bytes = hex::decode(s.trim()).map_err(|e| VerifyError::InvalidHex {
        field,
        message: e.to_string(),
    })?;
    if bytes.len() != N {
        return Err(VerifyError::InvalidHex {
            field,
            message: format!("expected {N} bytes, got {}", bytes.len()),
        });
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Parsed log entry payload (the entire payload bytes; the launch entry
/// has its FROST signature in the trailing 64 bytes).
struct LogEntry {
    payload: Vec<u8>,
}

/// Parse `log.bin` into a vector of length-prefixed entries.
///
/// Format: `(u32_be length || payload_bytes)*`, no trailing data.
fn parse_log_bin(buf: &[u8]) -> Result<Vec<LogEntry>, VerifyError> {
    let mut entries = Vec::new();
    let mut cursor: usize = 0;
    while cursor < buf.len() {
        if cursor + 4 > buf.len() {
            return Err(VerifyError::MalformedLog(format!(
                "truncated length prefix at offset {cursor}"
            )));
        }
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(&buf[cursor..cursor + 4]);
        let len = u32::from_be_bytes(len_bytes) as usize;
        cursor += 4;
        if cursor + len > buf.len() {
            return Err(VerifyError::MalformedLog(format!(
                "entry of declared length {len} at offset {cursor} would overrun buffer of {} bytes",
                buf.len()
            )));
        }
        entries.push(LogEntry {
            payload: buf[cursor..cursor + len].to_vec(),
        });
        cursor += len;
    }
    Ok(entries)
}

/// Replay the SHA-256 hashchain from `start_digest` over `entries`, where
/// each step is `current = SHA-256(current || entry.payload)`. Returns
/// the resulting trailing digest.
fn replay_hashchain(start_digest: &[u8; DIGEST_LEN], entries: &[LogEntry]) -> [u8; DIGEST_LEN] {
    let mut current: [u8; DIGEST_LEN] = *start_digest;
    for entry in entries {
        let mut hasher = Sha256::new();
        hasher.update(current);
        hasher.update(&entry.payload);
        current = hasher.finalize().into();
    }
    current
}

/// Run all four verification checks on a bulletin directory.
///
/// On success returns the recomputed trailing digest (lowercase hex).
fn verify_bulletin(dir: &Path) -> Result<String, VerifyError> {
    // --- Check 1: version.txt equals "ZKAC-v0". ---
    let version = read_required_string(dir, "version.txt")?;
    let trimmed = version.trim_end_matches('\n').to_string();
    if trimmed != BULLETIN_VERSION {
        return Err(VerifyError::UnsupportedVersion(trimmed));
    }

    // --- Check 2: hashchain replay. ---
    let log_bytes = read_required_bytes(dir, "log.bin")?;
    let entries = parse_log_bin(&log_bytes)?;

    let stored_tail_hex = read_required_string(dir, "tail.hex")?;
    let stored_tail = decode_hex_array::<DIGEST_LEN>(&stored_tail_hex, "tail.hex")?;

    let recomputed_tail = replay_hashchain(&GENESIS_DIGEST, &entries);
    if recomputed_tail != stored_tail {
        return Err(VerifyError::TailMismatch {
            stored: hex::encode(stored_tail),
            recomputed: hex::encode(recomputed_tail),
        });
    }

    // --- Check 3: protocol_text.txt hashes to protocol_text_hash.hex. ---
    let protocol_text = read_required_string(dir, "protocol_text.txt")?;
    let stored_protocol_hash_hex = read_required_string(dir, "protocol_text_hash.hex")?;
    let stored_protocol_hash =
        decode_hex_array::<DIGEST_LEN>(&stored_protocol_hash_hex, "protocol_text_hash.hex")?;

    let mut hasher = Sha256::new();
    hasher.update(protocol_text.as_bytes());
    let recomputed_protocol_hash: [u8; DIGEST_LEN] = hasher.finalize().into();
    if recomputed_protocol_hash != stored_protocol_hash {
        return Err(VerifyError::ProtocolHashMismatch {
            stored: hex::encode(stored_protocol_hash),
            recomputed: hex::encode(recomputed_protocol_hash),
        });
    }

    // --- Check 4: aggregate signature verifies. ---
    let group_pubkey_hex = read_required_string(dir, "group_pubkey.hex")?;
    let group_pubkey_bytes =
        decode_hex_array::<PUBLIC_KEY_LENGTH>(&group_pubkey_hex, "group_pubkey.hex")?;
    let verifying_key = VerifyingKey::from_bytes(&group_pubkey_bytes)
        .map_err(|e| VerifyError::InvalidGroupPubkey(e.to_string()))?;

    for (index, entry) in entries.iter().enumerate() {
        if entry.payload.len() < SIGNATURE_LENGTH {
            return Err(VerifyError::LogEntryTooShort {
                index,
                length: entry.payload.len(),
            });
        }
        let split = entry.payload.len() - SIGNATURE_LENGTH;
        let signed_bytes = &entry.payload[..split];
        let signature_bytes = &entry.payload[split..];
        let mut sig_array = [0u8; SIGNATURE_LENGTH];
        sig_array.copy_from_slice(signature_bytes);
        let signature = Signature::from_bytes(&sig_array);
        verifying_key
            .verify(signed_bytes, &signature)
            .map_err(|e| VerifyError::SignatureInvalid {
                index,
                message: e.to_string(),
            })?;
    }

    Ok(hex::encode(recomputed_tail))
}

/// Print usage to stderr and return exit code 2 (CLI-misuse convention).
fn usage(program: &str) -> ExitCode {
    eprintln!("usage: {program} <bulletin-directory>");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args();
    let program = args.next().unwrap_or_else(|| "zkac-v0-verify".to_string());
    let dir_arg: PathBuf = match args.next() {
        Some(p) => PathBuf::from(p),
        None => return usage(&program),
    };
    if args.next().is_some() {
        return usage(&program);
    }

    match verify_bulletin(&dir_arg) {
        Ok(tail_hex) => {
            println!("VERIFIED: {tail_hex}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
