//! OpenTimestamps anchor bridge for the ZKAC v0 bulletin.
//!
//! Parent spec component: `PROTOCOL_V0.md` Component 4 (Append-only log),
//! external-timestamp leg. Primitive pick: `PRIMITIVE_PICKS.md` section 4
//! (Bitcoin OP_RETURN via OpenTimestamps).
//!
//! This module is intentionally thin. It does not reimplement
//! OpenTimestamps; the official `ots` CLI (provided by
//! `opentimestamps-client` on npm) is the canonical implementation. The
//! module shells out, captures the resulting `.ots` receipt file, parses
//! the verifier output, and returns a typed receipt to the caller. The
//! caller persists the receipt next to the anchored file inside the
//! bulletin directory.
//!
//! Files produced and consumed:
//!
//! - Input: any file on disk whose digest should be anchored. The
//!   bulletin convention is `tail.hex` inside the bulletin directory.
//! - Output: a sibling `<filename>.ots` receipt file written by the `ots
//!   stamp` subprocess. This file is the OpenTimestamps proof object.
//!
//! Threat model and trust assumptions:
//!
//! 1. The Calendar server is a publication-only oracle. It cannot forge a
//!    timestamp earlier than the moment the Calendar received the commit;
//!    its only adversarial power is to refuse to issue a receipt.
//! 2. A pending-calendar receipt is acceptable at v0 to keep the build
//!    deterministic and offline-CI-friendly; promotion to a Bitcoin-block-
//!    confirmed receipt is a follow-up step controlled by
//!    `expect_confirmed` on [`verify_receipt`].
//! 3. The subprocess is invoked through `std::process::Command` with a
//!    fixed argument list. No shell interpolation. No environment
//!    inheritance is removed (callers may set `PATH` and proxy variables
//!    as needed for their environment).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// Conventional filename of the trailing-digest hex file inside a
/// bulletin directory. Matches the file written by
/// [`crate::bulletin::write_snapshot`].
pub const BULLETIN_TAIL_FILENAME: &str = "tail.hex";

/// Errors returned by the anchor layer.
#[derive(Debug)]
pub enum AnchorError {
    /// File IO failure (open, read, write of the anchored file or its
    /// `.ots` receipt sibling).
    Io(io::Error),
    /// The configured `ots` binary path does not exist or is not
    /// executable. Install with `npm install -g opentimestamps-client`
    /// (or the system package manager equivalent) and pass the resulting
    /// path; the module never auto-installs.
    OtsNotFound,
    /// The `ots` subprocess ran to completion but exited non-zero, or
    /// emitted unparseable output. The contained string is the captured
    /// stderr/stdout intended for operator debugging only.
    OtsCommandFailed(String),
    /// The `.ots` receipt file produced by the subprocess could not be
    /// parsed into an [`AnchorReceipt`]. Contains a human-readable
    /// reason; the file itself is preserved on disk for inspection.
    ReceiptParseError(String),
}

impl From<io::Error> for AnchorError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl core::fmt::Display for AnchorError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "anchor io error: {err}"),
            Self::OtsNotFound => write!(
                f,
                "ots binary not found; install opentimestamps-client and pass an executable path"
            ),
            Self::OtsCommandFailed(msg) => write!(f, "ots command failed: {msg}"),
            Self::ReceiptParseError(msg) => write!(f, "ots receipt parse error: {msg}"),
        }
    }
}

impl std::error::Error for AnchorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

/// A typed receipt returned by [`anchor_file`].
///
/// The receipt bundles three pieces of evidence that any third party can
/// re-verify against the OpenTimestamps Calendar and (after confirmation)
/// against the Bitcoin chain itself:
///
/// 1. [`AnchorReceipt::digest`] — the bytes that were anchored. For the
///    bulletin path this is the hex-decoded `tail.hex`. For ad-hoc
///    anchoring it is the raw bytes of the input file.
/// 2. [`AnchorReceipt::ots_bytes`] — the contents of the `.ots` receipt
///    file produced by the `ots stamp` subprocess. This is the canonical
///    OpenTimestamps proof object and is the artifact a verifier
///    consumes.
/// 3. [`AnchorReceipt::stamped_at_epoch_seconds`] — the operator's local
///    epoch-second timestamp at the moment of stamping. This is informa-
///    tion only; the authoritative time is the Bitcoin block timestamp
///    that the receipt eventually upgrades to, not this field. The field
///    exists so the bulletin can record when the operator initiated the
///    anchor request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorReceipt {
    /// The raw bytes that were anchored. For the bulletin convention
    /// these are the bytes of `tail.hex` (hex characters, not the
    /// decoded digest). `ots stamp` hashes whatever bytes are on disk.
    pub digest: Vec<u8>,
    /// Contents of the `.ots` receipt file produced by `ots stamp`.
    /// Treat as opaque bytes; only the `ots` verifier interprets them.
    pub ots_bytes: Vec<u8>,
    /// Operator-side epoch-second timestamp of when the stamp was
    /// initiated. Informational; the canonical time is the Bitcoin block
    /// timestamp the receipt resolves to.
    pub stamped_at_epoch_seconds: u64,
}

impl AnchorReceipt {
    /// Serialise the receipt to a deterministic byte representation.
    ///
    /// Format (big-endian length prefixes, no padding):
    ///
    /// ```text
    /// [4 bytes: digest length]
    /// [N bytes: digest]
    /// [4 bytes: ots_bytes length]
    /// [N bytes: ots_bytes]
    /// [8 bytes: stamped_at_epoch_seconds, big-endian]
    /// ```
    ///
    /// This format is internal to the module; the canonical on-disk
    /// representation is the `.ots` file written by `ots stamp` plus the
    /// anchored source file. The serialised form here exists so a caller
    /// can pin a receipt into a deterministic-byte test fixture and for
    /// the determinism property test.
    pub fn to_bytes(&self) -> Vec<u8> {
        let digest_len = self.digest.len() as u32;
        let ots_len = self.ots_bytes.len() as u32;
        let mut out =
            Vec::with_capacity(4 + self.digest.len() + 4 + self.ots_bytes.len() + 8);
        out.extend_from_slice(&digest_len.to_be_bytes());
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&ots_len.to_be_bytes());
        out.extend_from_slice(&self.ots_bytes);
        out.extend_from_slice(&self.stamped_at_epoch_seconds.to_be_bytes());
        out
    }

    /// Parse a receipt produced by [`AnchorReceipt::to_bytes`]. Returns
    /// `Err` with a descriptive reason if the buffer is truncated or any
    /// length prefix exceeds the remaining buffer.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, AnchorError> {
        if buf.len() < 4 {
            return Err(AnchorError::ReceiptParseError(
                "buffer shorter than digest length prefix".into(),
            ));
        }
        let mut cursor = 0usize;
        let digest_len = read_be_u32(buf, &mut cursor)? as usize;
        if cursor + digest_len > buf.len() {
            return Err(AnchorError::ReceiptParseError(
                "digest length exceeds remaining buffer".into(),
            ));
        }
        let digest = buf[cursor..cursor + digest_len].to_vec();
        cursor += digest_len;

        let ots_len = read_be_u32(buf, &mut cursor)? as usize;
        if cursor + ots_len > buf.len() {
            return Err(AnchorError::ReceiptParseError(
                "ots_bytes length exceeds remaining buffer".into(),
            ));
        }
        let ots_bytes = buf[cursor..cursor + ots_len].to_vec();
        cursor += ots_len;

        if cursor + 8 > buf.len() {
            return Err(AnchorError::ReceiptParseError(
                "buffer truncated before timestamp field".into(),
            ));
        }
        let mut ts_bytes = [0u8; 8];
        ts_bytes.copy_from_slice(&buf[cursor..cursor + 8]);
        let stamped_at_epoch_seconds = u64::from_be_bytes(ts_bytes);

        Ok(Self {
            digest,
            ots_bytes,
            stamped_at_epoch_seconds,
        })
    }
}

/// Anchor a file to the OpenTimestamps Calendar via the `ots` CLI.
///
/// `path` is the file to anchor. `ots_binary` is the absolute path to the
/// `ots` executable; the module never relies on `PATH` resolution because
/// the operator must explicitly choose which `ots` binary is trusted.
///
/// Behaviour:
///
/// 1. Validates that `ots_binary` is an existing path. If not, returns
///    [`AnchorError::OtsNotFound`].
/// 2. Reads the input file's bytes into memory to pin them in the
///    returned receipt's `digest` field.
/// 3. Invokes `ots_binary stamp <path>` as a subprocess. The CLI writes
///    a sibling `<path>.ots` file on success.
/// 4. Reads the `.ots` file back, packages it into an
///    [`AnchorReceipt`] with the operator's local timestamp, and returns.
///
/// The function does not delete the `.ots` file; persisting it next to
/// the source file is the canonical OpenTimestamps workflow.
pub fn anchor_file(path: &Path, ots_binary: &Path) -> Result<AnchorReceipt, AnchorError> {
    if !ots_binary.exists() {
        return Err(AnchorError::OtsNotFound);
    }
    if !path.exists() {
        return Err(AnchorError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("anchor input file not found: {}", path.display()),
        )));
    }

    let digest = fs::read(path)?;

    let output = Command::new(ots_binary)
        .arg("stamp")
        .arg(path)
        .output()
        .map_err(|err| match err.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => AnchorError::OtsNotFound,
            _ => AnchorError::Io(err),
        })?;

    if !output.status.success() {
        let mut combined = String::from_utf8_lossy(&output.stderr).into_owned();
        if combined.is_empty() {
            combined = String::from_utf8_lossy(&output.stdout).into_owned();
        }
        return Err(AnchorError::OtsCommandFailed(combined));
    }

    let ots_path = receipt_path_for(path);
    if !ots_path.exists() {
        return Err(AnchorError::ReceiptParseError(format!(
            "ots stamp completed but receipt file not found at {}",
            ots_path.display()
        )));
    }
    let ots_bytes = fs::read(&ots_path)?;
    if ots_bytes.is_empty() {
        return Err(AnchorError::ReceiptParseError(
            "ots receipt file is empty".into(),
        ));
    }

    let stamped_at_epoch_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    Ok(AnchorReceipt {
        digest,
        ots_bytes,
        stamped_at_epoch_seconds,
    })
}

/// Verify a receipt against the OpenTimestamps Calendar and, if
/// requested, against the Bitcoin chain.
///
/// `receipt` must reference a `.ots` file on disk; the verifier reads it
/// by path because the `ots` CLI itself takes a path. We materialise the
/// receipt to a temporary file, run the verifier, then clean up.
///
/// If `expect_confirmed` is true the function returns `Ok(())` only when
/// the verifier reports a Bitcoin-block-confirmed timestamp. If false, a
/// pending-calendar response is also acceptable; this is the v0 default
/// because confirmation requires waiting for a Bitcoin block (~10
/// minutes) and we do not want to block the build pipeline on chain
/// inclusion.
pub fn verify_receipt(
    receipt: &AnchorReceipt,
    ots_binary: &Path,
    expect_confirmed: bool,
) -> Result<(), AnchorError> {
    if !ots_binary.exists() {
        return Err(AnchorError::OtsNotFound);
    }

    let (digest_path, ots_path) = stage_receipt_for_verify(receipt)?;

    let output = Command::new(ots_binary)
        .arg("verify")
        .arg(&ots_path)
        .output()
        .map_err(|err| match err.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => AnchorError::OtsNotFound,
            _ => AnchorError::Io(err),
        });

    // Clean up before propagating any error so we do not leak temp files.
    let _ = fs::remove_file(&digest_path);
    let _ = fs::remove_file(&ots_path);

    let output = output?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let combined = format!("{stdout}\n{stderr}");

    if !output.status.success() {
        return Err(AnchorError::OtsCommandFailed(combined));
    }

    classify_verify_output(&combined, expect_confirmed)
}

/// Anchor the canonical `tail.hex` file inside a bulletin directory.
///
/// This is a convenience wrapper around [`anchor_file`] that resolves the
/// path `bulletin_dir/tail.hex` and returns the receipt. The caller is
/// expected to persist the receipt; the `ots` CLI will have already
/// written `bulletin_dir/tail.hex.ots` to disk.
pub fn anchor_bulletin_tail(
    bulletin_dir: &Path,
    ots_binary: &Path,
) -> Result<AnchorReceipt, AnchorError> {
    let tail_path = bulletin_tail_path(bulletin_dir);
    if !tail_path.exists() {
        return Err(AnchorError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "bulletin directory missing {}: {}",
                BULLETIN_TAIL_FILENAME,
                tail_path.display()
            ),
        )));
    }
    anchor_file(&tail_path, ots_binary)
}

/// Resolve the conventional path of `tail.hex` inside a bulletin
/// directory. Exposed for callers (and tests) that need to assert the
/// path without invoking the subprocess.
pub fn bulletin_tail_path(bulletin_dir: &Path) -> PathBuf {
    bulletin_dir.join(BULLETIN_TAIL_FILENAME)
}

/// Resolve the sibling `.ots` receipt path for a given anchored file.
/// The `ots` CLI writes `<path>.ots` in the same directory.
fn receipt_path_for(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".ots");
    PathBuf::from(s)
}

/// Materialise a receipt to a unique pair of temp files
/// (`<base>` and `<base>.ots`) so that the `ots verify` subprocess can
/// read them. Returns the two paths so the caller can clean them up.
fn stage_receipt_for_verify(receipt: &AnchorReceipt) -> Result<(PathBuf, PathBuf), AnchorError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let base_name = format!("zkac_v0_anchor_verify_{pid}_{nanos}");
    let digest_path = std::env::temp_dir().join(&base_name);
    let ots_path = receipt_path_for(&digest_path);

    fs::write(&digest_path, &receipt.digest)?;
    fs::write(&ots_path, &receipt.ots_bytes)?;
    Ok((digest_path, ots_path))
}

/// Classify the textual output of `ots verify`.
///
/// The current `opentimestamps-client` CLI emits messages along the
/// lines of:
///
/// - On confirmation: `Success! Bitcoin block <height> attests existence as of <date>`.
/// - On pending: `Pending confirmation in Bitcoin blockchain` or a
///   message indicating the calendar has the commitment but it is not
///   yet included in a block.
/// - On failure: `Failed to verify` or `No timestamp found`.
///
/// We match on lowercased substrings to be tolerant of minor format
/// changes between client versions. If `expect_confirmed` is true we
/// require a Bitcoin-block-confirmation indicator; otherwise either
/// outcome (confirmed or pending) is accepted.
fn classify_verify_output(combined: &str, expect_confirmed: bool) -> Result<(), AnchorError> {
    let lower = combined.to_lowercase();

    // Pending wins over confirmed on shared substrings: the phrase
    // "Pending confirmation in Bitcoin blockchain" contains both
    // "pending" and "bitcoin" but is decisively not a confirmation.
    let failure = lower.contains("failed to verify")
        || lower.contains("no timestamp found")
        || lower.contains("could not be verified")
        || (lower.contains("invalid") && !lower.contains("invalid argument"));
    if failure {
        return Err(AnchorError::OtsCommandFailed(combined.to_string()));
    }

    let pending = lower.contains("pending confirmation")
        || lower.contains("pending attestation")
        || lower.contains("not yet confirmed")
        || lower.contains("not yet been confirmed")
        || lower.contains("calendar.")
        || lower.contains("calendar attestation");

    // Confirmed requires a definitive "Bitcoin block <height>" attest-
    // ation line, which the CLI emits on success. We deliberately do
    // not accept the looser "success ... bitcoin" combination because
    // "Pending confirmation in Bitcoin blockchain" can include those
    // tokens in nearby lines.
    let confirmed = !pending
        && (lower.contains("bitcoin block ")
            || lower.contains("bitcoin attests")
            || lower.contains("attests data existed as of"));

    if expect_confirmed && !confirmed {
        return Err(AnchorError::OtsCommandFailed(format!(
            "expected Bitcoin-confirmed timestamp, got: {combined}"
        )));
    }
    if !confirmed && !pending {
        return Err(AnchorError::OtsCommandFailed(format!(
            "verifier output did not indicate confirmation or pending: {combined}"
        )));
    }
    Ok(())
}

/// Read a big-endian `u32` from `buf` at `*cursor` and advance the
/// cursor by 4. Returns a parse error if the buffer is too short.
fn read_be_u32(buf: &[u8], cursor: &mut usize) -> Result<u32, AnchorError> {
    if *cursor + 4 > buf.len() {
        return Err(AnchorError::ReceiptParseError(
            "buffer truncated before u32 length prefix".into(),
        ));
    }
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(&buf[*cursor..*cursor + 4]);
    *cursor += 4;
    Ok(u32::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_path_for_appends_ots_suffix() {
        let p = Path::new("/tmp/zkac/tail.hex");
        assert_eq!(
            receipt_path_for(p),
            PathBuf::from("/tmp/zkac/tail.hex.ots")
        );
    }

    #[test]
    fn bulletin_tail_path_uses_canonical_filename() {
        let dir = Path::new("/tmp/zkac/bulletin");
        assert_eq!(
            bulletin_tail_path(dir),
            PathBuf::from("/tmp/zkac/bulletin/tail.hex")
        );
    }

    #[test]
    fn classify_verify_output_accepts_confirmed_when_confirmed_required() {
        let out = "Success! Bitcoin block 800000 attests existence as of 2024-01-01";
        assert!(classify_verify_output(out, true).is_ok());
    }

    #[test]
    fn classify_verify_output_rejects_pending_when_confirmed_required() {
        let out = "Pending confirmation in Bitcoin blockchain";
        assert!(classify_verify_output(out, true).is_err());
    }

    #[test]
    fn classify_verify_output_accepts_pending_when_pending_ok() {
        let out = "Pending confirmation in Bitcoin blockchain";
        assert!(classify_verify_output(out, false).is_ok());
    }

    #[test]
    fn classify_verify_output_rejects_failure() {
        let out = "Failed to verify timestamp";
        assert!(classify_verify_output(out, false).is_err());
    }
}
