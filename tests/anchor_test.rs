//! Integration tests for the ZKAC v0 anchor module.
//!
//! Spec component: `PROTOCOL_V0.md` Component 4 (external-timestamp leg).
//! Primitive pick: `PRIMITIVE_PICKS.md` section 4 (Bitcoin OP_RETURN via
//! OpenTimestamps).
//!
//! None of the default tests in this file require the `ots` binary or
//! network access. CI runs them offline. The single `#[ignore]` test
//! exercises the live calendar and is opt-in via
//! `cargo test -- --ignored`.
//!
//! Naming aligns with the in-repo pattern: `tests/bulletin_integration_test.rs`,
//! `tests/log_integration_test.rs`, etc.

use std::fs;
use std::path::{Path, PathBuf};

use zkac_v0::anchor::{
    anchor_bulletin_tail, anchor_file, bulletin_tail_path, AnchorError, AnchorReceipt,
    BULLETIN_TAIL_FILENAME,
};

/// Create a per-test temp directory under the OS temp tree. Returns the
/// path. The caller is responsible for not interfering with other tests'
/// directories by using a distinct name. Pattern copied from
/// `bulletin_integration_test.rs` so anchor tests stay consistent with
/// the rest of the test suite.
fn fresh_tempdir(label: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    path.push(format!("zkac_v0_anchor_test_{label}_{pid}_{nanos}"));
    fs::create_dir_all(&path).expect("must be able to create temp dir");
    path
}

/// A synthetic input file populated with a known fixed payload so the
/// anchor module has a deterministic file to point at.
fn write_synthetic_tail(dir: &Path, bytes: &[u8]) -> PathBuf {
    let path = dir.join(BULLETIN_TAIL_FILENAME);
    fs::write(&path, bytes).expect("must be able to write tail.hex fixture");
    path
}

#[test]
fn anchor_error_when_binary_missing() {
    // Build a fixture directory with a tail.hex so the call reaches the
    // ots_binary check (rather than failing earlier with a missing
    // input).
    let dir = fresh_tempdir("missing_binary");
    let _tail = write_synthetic_tail(
        &dir,
        b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );

    // Path that is guaranteed not to exist on any sane system.
    let bogus = Path::new("/this/path/definitely/does/not/exist/ots");
    assert!(!bogus.exists(), "test precondition: bogus path must be absent");

    let err = anchor_bulletin_tail(&dir, bogus)
        .err()
        .expect("anchor must error when ots binary path is missing");
    assert!(
        matches!(err, AnchorError::OtsNotFound),
        "expected AnchorError::OtsNotFound, got: {err:?}"
    );

    // Same outcome through the lower-level entry point.
    let tail_path = bulletin_tail_path(&dir);
    let err2 = anchor_file(&tail_path, bogus)
        .err()
        .expect("anchor_file must error when ots binary path is missing");
    assert!(matches!(err2, AnchorError::OtsNotFound));

    fs::remove_dir_all(dir).ok();
}

#[test]
fn receipt_serializes_deterministically() {
    // Synthesise a receipt from known bytes. None of these come from a
    // live ots invocation; the point is to exercise the deterministic
    // round-trip property of the serialisation format.
    let receipt = AnchorReceipt {
        digest: vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33],
        ots_bytes: vec![
            // Mock 'open timestamps proof' bytes; arbitrary fixed payload.
            0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70,
            0x73, 0x00, 0x01, 0x02, 0x03,
        ],
        stamped_at_epoch_seconds: 1_700_000_000,
    };

    let first = receipt.to_bytes();
    let second = receipt.to_bytes();
    assert_eq!(
        first, second,
        "to_bytes must be byte-identical across repeated invocations"
    );

    let parsed = AnchorReceipt::from_bytes(&first).expect("round-trip parse must succeed");
    assert_eq!(parsed, receipt, "round-trip Eq mismatch");
    let reserialised = parsed.to_bytes();
    assert_eq!(
        first, reserialised,
        "serialise -> parse -> serialise must be byte-identical (determinism)"
    );

    // Sanity: tampering with the timestamp must alter the serialised
    // bytes. This guards against silent ordering bugs in to_bytes.
    let mut variant = receipt.clone();
    variant.stamped_at_epoch_seconds += 1;
    assert_ne!(variant.to_bytes(), first);
}

#[test]
fn bulletin_tail_path_resolution() {
    // Build a bulletin-shaped temp dir with a synthetic tail.hex.
    let dir = fresh_tempdir("tail_path");
    let payload = b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let written = write_synthetic_tail(&dir, payload);

    // Resolution helper points at the right file.
    let resolved = bulletin_tail_path(&dir);
    assert_eq!(resolved, written);
    assert!(resolved.exists(), "resolved tail.hex must exist on disk");
    let read_back = fs::read(&resolved).unwrap();
    assert_eq!(read_back, payload);

    // The anchor entry point sees the same file when shelling out;
    // verify by invoking with a bogus binary and confirming the error is
    // OtsNotFound (proves we got past the input-file check). If the
    // input file had not resolved, the error class would differ.
    let bogus = Path::new("/this/path/definitely/does/not/exist/ots");
    let err = anchor_bulletin_tail(&dir, bogus).err().expect("must err");
    assert!(matches!(err, AnchorError::OtsNotFound));

    // And: if tail.hex is missing entirely, anchor_bulletin_tail must
    // return an Io error rather than OtsNotFound, proving the path
    // resolution is the gating step.
    fs::remove_file(&resolved).unwrap();
    let err2 = anchor_bulletin_tail(&dir, bogus).err().expect("must err");
    assert!(
        matches!(err2, AnchorError::Io(_)),
        "missing tail.hex must surface as AnchorError::Io, got: {err2:?}"
    );

    fs::remove_dir_all(dir).ok();
}

/// Opt-in live anchor against the public OpenTimestamps Calendar. Runs
/// only when `ots` is on PATH and the user invokes
/// `cargo test -- --ignored`. Asserts that anchoring a tiny synthetic
/// file returns a non-empty `.ots` receipt; does not require Bitcoin
/// block confirmation because that takes ~10 minutes. The pending-
/// calendar response is acceptable for this smoke test.
#[test]
#[ignore]
fn live_anchor_against_real_calendar() {
    // Resolve `ots` via the OS-level `which` so the test cooperates with
    // both Unix and macOS Homebrew installs.
    let which_output = std::process::Command::new("which")
        .arg("ots")
        .output()
        .expect("`which` must be available on the test host");
    if !which_output.status.success() {
        eprintln!("ots not on PATH; skipping live anchor test");
        return;
    }
    let stdout = String::from_utf8_lossy(&which_output.stdout);
    let ots_path = PathBuf::from(stdout.trim());
    assert!(
        ots_path.exists(),
        "`which ots` returned a path that does not exist: {}",
        ots_path.display()
    );

    let dir = fresh_tempdir("live_anchor");
    let tail = write_synthetic_tail(
        &dir,
        b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );

    let receipt = anchor_file(&tail, &ots_path).expect("live anchor must succeed");
    assert!(
        !receipt.ots_bytes.is_empty(),
        "live receipt must contain non-empty .ots bytes"
    );
    assert_eq!(receipt.digest, fs::read(&tail).unwrap());

    fs::remove_dir_all(dir).ok();
}
