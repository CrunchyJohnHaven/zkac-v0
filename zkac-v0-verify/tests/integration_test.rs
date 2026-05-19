//! Integration tests for the standalone ZKAC v0 verifier.
//!
//! Each test copies the real launch bulletin produced by the genesis
//! ceremony (`../zkac-v0/launch-2026-05-18/`) into a fresh tempdir,
//! optionally tampers with a specific byte, and then invokes the compiled
//! `zkac-v0-verify` binary as a subprocess.
//!
//! The goal is to exercise the verifier exactly as an external auditor
//! would: as an opaque executable that reads a bulletin directory and
//! reports VERIFIED or a specific failure.
//!
//! Tests rely on Cargo setting `CARGO_BIN_EXE_zkac-v0-verify` to the path
//! of the built binary; this is the documented cross-platform way to
//! locate a bin target from an integration test.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

/// Absolute path to the genesis-ceremony bulletin directory.
fn source_bulletin_dir() -> PathBuf {
    // CARGO_MANIFEST_DIR is the directory containing this crate's Cargo.toml.
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .expect("manifest dir must have a parent")
        .join("zkac-v0")
        .join("launch-2026-05-18")
}

/// Path to the compiled verifier binary.
fn verifier_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zkac-v0-verify"))
}

/// Copy every regular file from `src` into `dst`. Subdirectories not
/// expected; the bulletin layout is flat.
fn copy_bulletin(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create dst dir");
    for entry in fs::read_dir(src).expect("read source bulletin dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        if path.is_file() {
            let name = path.file_name().expect("file name");
            fs::copy(&path, dst.join(name)).expect("copy bulletin file");
        }
    }
}

/// Create a fresh tempdir containing a copy of the genesis bulletin.
fn fresh_bulletin_copy() -> TempDir {
    let tempdir = tempfile::tempdir().expect("create tempdir");
    let bulletin_dst = tempdir.path().join("bulletin");
    copy_bulletin(&source_bulletin_dir(), &bulletin_dst);
    tempdir
}

/// Run the verifier on the given bulletin directory and return
/// `(exit_success, stdout, stderr)`.
fn run_verifier(bulletin_dir: &Path) -> (bool, String, String) {
    let output = Command::new(verifier_binary())
        .arg(bulletin_dir)
        .output()
        .expect("spawn verifier");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn verifies_known_good_bulletin() {
    let tempdir = fresh_bulletin_copy();
    let bulletin_dir = tempdir.path().join("bulletin");

    let (ok, stdout, stderr) = run_verifier(&bulletin_dir);
    assert!(
        ok,
        "verifier must accept the unmodified genesis bulletin; stderr was: {stderr}"
    );
    assert!(
        stdout.starts_with("VERIFIED:"),
        "stdout must start with VERIFIED:; got: {stdout:?}"
    );
    // Tail is 64 hex chars; full stdout is "VERIFIED: " + 64 + newline.
    assert!(
        stdout.trim_end().len() == "VERIFIED: ".len() + 64,
        "VERIFIED line must contain a 64-char hex tail; got: {stdout:?}"
    );
}

#[test]
fn rejects_tampered_tail() {
    let tempdir = fresh_bulletin_copy();
    let bulletin_dir = tempdir.path().join("bulletin");
    let tail_path = bulletin_dir.join("tail.hex");

    // Flip the first hex character so the stored tail no longer matches
    // the recomputed tail. The verifier should reject with a tail
    // mismatch error (or, if the byte happens to become invalid hex, an
    // invalid-hex error — either is an acceptable rejection mode for a
    // tampered file; we still expect non-zero exit).
    let original = fs::read_to_string(&tail_path).expect("read tail.hex");
    let mut chars: Vec<char> = original.chars().collect();
    // Flip first hex digit: '9' -> 'a' (or any change). We pick an
    // unambiguous swap that keeps the string valid hex so the verifier
    // exercises the tail-mismatch path, not the hex-decode path.
    let first = chars[0];
    let swapped = match first {
        '0'..='8' => ((first as u8) + 1) as char,
        '9' => 'a',
        'a'..='e' => ((first as u8) + 1) as char,
        'f' => '0',
        _ => panic!("tail.hex starts with non-hex char: {first}"),
    };
    chars[0] = swapped;
    let tampered: String = chars.into_iter().collect();
    fs::write(&tail_path, tampered).expect("write tampered tail.hex");

    let (ok, stdout, stderr) = run_verifier(&bulletin_dir);
    assert!(
        !ok,
        "verifier must reject a tampered tail.hex; stdout={stdout:?} stderr={stderr:?}"
    );
    assert!(
        stderr.contains("tail mismatch"),
        "stderr must mention tail mismatch; got: {stderr:?}"
    );
}

#[test]
fn rejects_tampered_signature() {
    let tempdir = fresh_bulletin_copy();
    let bulletin_dir = tempdir.path().join("bulletin");
    let log_path = bulletin_dir.join("log.bin");

    // Tampering strategy: flip a bit in the last byte of log.bin. That
    // byte is part of the trailing 64-byte FROST aggregate signature on
    // the launch entry. The hashchain replay would also notice this
    // change (because the entry payload covers the signature bytes), so
    // the verifier will hit the tail-mismatch check first. To exercise
    // the signature-check path specifically, we instead tamper with the
    // signature AND repair the recorded tail to match the new payload.
    //
    // Procedure:
    //   1. Read log.bin, flip the last byte (signature byte 63).
    //   2. Recompute SHA-256(GENESIS_DIGEST || new_payload) and write
    //      that as the new tail.hex.
    //   3. Run the verifier; the tail check passes (we just fixed it),
    //      the protocol-text check passes (untouched), but the
    //      Ed25519 verifier rejects the signature.
    let mut log_bytes = fs::read(&log_path).expect("read log.bin");
    let last_idx = log_bytes.len() - 1;
    log_bytes[last_idx] ^= 0x01;
    fs::write(&log_path, &log_bytes).expect("write tampered log.bin");

    // Parse the single launch entry's payload (length-prefixed) to
    // recompute the hashchain tail over the tampered payload.
    assert!(log_bytes.len() >= 4, "log.bin too short to parse");
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&log_bytes[..4]);
    let payload_len = u32::from_be_bytes(len_bytes) as usize;
    assert_eq!(
        4 + payload_len,
        log_bytes.len(),
        "test assumes a single launch entry; log.bin layout changed"
    );
    let tampered_payload = &log_bytes[4..];

    use sha2::{Digest, Sha256};
    let genesis: [u8; 32] = {
        // SHA-256 of empty input. Recomputed here, not imported, so the
        // test fixture is independent of the verifier's GENESIS_DIGEST.
        Sha256::new().finalize().into()
    };
    let mut hasher = Sha256::new();
    hasher.update(genesis);
    hasher.update(tampered_payload);
    let new_tail: [u8; 32] = hasher.finalize().into();
    fs::write(bulletin_dir.join("tail.hex"), hex::encode(new_tail))
        .expect("write repaired tail.hex");

    let (ok, stdout, stderr) = run_verifier(&bulletin_dir);
    assert!(
        !ok,
        "verifier must reject a tampered signature; stdout={stdout:?} stderr={stderr:?}"
    );
    assert!(
        stderr.contains("signature invalid"),
        "stderr must mention signature invalid; got: {stderr:?}"
    );
}
