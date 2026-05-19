//! Integration tests for the `genesis` launch-ceremony binary.
//!
//! Companion: `tests/launch_ceremony_test.rs` (the in-process equivalent).
//! These tests spawn the compiled binary as a subprocess and exercise the
//! operator-facing happy path and the most operator-relevant failure path
//! (wrong participant count). Together with `launch_ceremony_test` they
//! pin the bulletin format and the FROST signature compatibility.
//!
//! What is covered.
//!   - `genesis_runs_with_defaults`: spawn the binary with three
//!     participants, a fresh protocol-text file, and a fresh bulletin
//!     directory; assert exit code 0, summary on stdout, all six
//!     bulletin files present, and the snapshot replays under the
//!     library's own `verify_snapshot` plus the embedded FROST
//!     aggregate signature verifies under the published group pubkey.
//!     This is the same end-to-end guarantee
//!     `tests/launch_ceremony_test.rs` makes for the in-process flow.
//!   - `genesis_rejects_wrong_participant_count`: pass 2 and pass 4
//!     participant strings; assert non-zero exit and a usage line on
//!     stderr each time.
//!   - `genesis_anchor_flag_without_ots_errors`: when `--anchor` is
//!     passed but the configured `ots` binary path does not exist, the
//!     binary must fail cleanly with a single line on stderr and a
//!     non-zero exit code. The bulletin itself has already been written
//!     to disk by step 6; the anchor step is the last operation, so
//!     this test pins the partial-failure semantics the operator sees
//!     when their `opentimestamps-client` install is missing.
//!   - `genesis_rejects_unknown_flag`: any unrecognised flag must
//!     produce a usage error and exit non-zero.
//!
//! What is NOT covered here (covered elsewhere or out of scope).
//!   - Bulletin tamper detection: covered by
//!     `tests/bulletin_integration_test.rs`.
//!   - FROST per-signer share semantics: covered by
//!     `tests/frost_integration_test.rs`.
//!   - Anchor flow when B-L03 lands: will be added in that change.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use zkac_v0::bulletin::verify_snapshot;

/// Path to the compiled `genesis` binary.
///
/// Cargo sets `CARGO_BIN_EXE_<name>` for any `[[bin]]` target in the
/// crate at build time, including auto-discovered binaries under
/// `src/bin/<name>.rs`. The test harness therefore points at the
/// already-built binary; we do not need to invoke `cargo build` from
/// within the test.
fn genesis_bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_genesis"))
}

/// Create a fresh per-test scratch directory under the OS temp tree.
fn fresh_tempdir(label: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    path.push(format!("zkac_v0_genesis_{label}_{pid}_{nanos}"));
    fs::create_dir_all(&path).expect("must be able to create temp dir");
    path
}

/// Write a small protocol-text fixture into `dir` and return its path.
fn write_protocol_text(dir: &Path) -> PathBuf {
    let path = dir.join("protocol.txt");
    fs::write(
        &path,
        "ZKAC v0 genesis binary test protocol; cooperative-with-safety; \
         no surveillance of non-participants; reversibility on consensus; \
         no financial primitives in v0.",
    )
    .expect("write protocol text");
    path
}

#[test]
fn genesis_runs_with_defaults() {
    let scratch = fresh_tempdir("defaults");
    let protocol_path = write_protocol_text(&scratch);
    let bulletin_dir = scratch.join("bulletin");

    let output = Command::new(genesis_bin_path())
        .arg("--participants")
        .arg("alice,bob,carol")
        .arg("--protocol-text")
        .arg(&protocol_path)
        .arg("--bulletin-dir")
        .arg(&bulletin_dir)
        .output()
        .expect("spawn genesis");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "genesis must exit 0 on the happy path; got status={:?}\nstdout=\n{}\nstderr=\n{}",
        output.status,
        stdout,
        stderr
    );

    // Summary must mention the bulletin dir, the group pubkey hex, the
    // tail digest, and all three participants by name.
    assert!(
        stdout.contains("bulletin_dir:"),
        "stdout must include bulletin_dir line, got:\n{stdout}"
    );
    assert!(
        stdout.contains("group_pubkey_hex:"),
        "stdout must include group_pubkey_hex line, got:\n{stdout}"
    );
    assert!(
        stdout.contains("tail_digest_hex:"),
        "stdout must include tail_digest_hex line, got:\n{stdout}"
    );
    for who in ["alice", "bob", "carol"] {
        assert!(
            stdout.contains(who),
            "stdout must mention participant `{who}`, got:\n{stdout}"
        );
    }

    // All six canonical bulletin files must exist.
    for name in [
        "version.txt",
        "log.bin",
        "tail.hex",
        "group_pubkey.hex",
        "protocol_text.txt",
        "protocol_text_hash.hex",
    ] {
        let file = bulletin_dir.join(name);
        assert!(
            file.exists(),
            "bulletin file `{}` must exist at {}",
            name,
            file.display()
        );
    }

    // The bulletin must replay under the library verifier (i.e. it is
    // byte-compatible with the format `tests/launch_ceremony_test.rs`
    // and `tests/bulletin_integration_test.rs` exercise). This is the
    // operator-grade guarantee: a third party with only the bulletin
    // can verify.
    let snapshot = verify_snapshot(&bulletin_dir)
        .expect("external verifier must accept the bulletin produced by the binary");
    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.group_pubkey_bytes.len(), 32);

    // The embedded FROST aggregate signature must verify under the
    // recovered group public key as a standard EdDSA signature. This
    // mirrors the final assertion in `launch_ceremony_test.rs`.
    let payload = snapshot.entries[0].payload();
    assert!(
        payload.len() == 32 * 4 + 64,
        "launch entry payload must be 3*32 commitment bytes + 32 protocol-hash bytes + 64 signature bytes; got {}",
        payload.len()
    );
    let sig_bytes = &payload[payload.len() - 64..];
    let entry_bytes = &payload[..payload.len() - 64];

    let sig = frost_ed25519::Signature::deserialize(sig_bytes)
        .expect("signature must deserialise from bulletin payload tail");
    let pubkey_bytes: [u8; 32] = snapshot
        .group_pubkey_bytes
        .as_slice()
        .try_into()
        .expect("group pubkey must be 32 bytes");
    let verifying_key = frost_ed25519::VerifyingKey::deserialize(&pubkey_bytes)
        .expect("group public key must deserialise");
    verifying_key
        .verify(entry_bytes, &sig)
        .expect("recovered launch-entry signature must verify under the recovered group pubkey");

    fs::remove_dir_all(&scratch).ok();
}

#[test]
fn genesis_rejects_wrong_participant_count() {
    let scratch = fresh_tempdir("wrong_count");
    let protocol_path = write_protocol_text(&scratch);

    for (label, csv) in [("two_participants", "alice,bob"), ("four_participants", "alice,bob,carol,dave")] {
        let bulletin_dir = scratch.join(format!("bulletin_{label}"));
        let output = Command::new(genesis_bin_path())
            .arg("--participants")
            .arg(csv)
            .arg("--protocol-text")
            .arg(&protocol_path)
            .arg("--bulletin-dir")
            .arg(&bulletin_dir)
            .output()
            .expect("spawn genesis");

        assert!(
            !output.status.success(),
            "genesis must reject {} participants; status={:?}\nstdout=\n{}\nstderr=\n{}",
            csv,
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("usage") || stderr.contains("USAGE"),
            "stderr must contain a usage hint when rejecting wrong count, got:\n{stderr}"
        );
        assert!(
            stderr.contains("3 participants required"),
            "stderr must explain the participant-count rule, got:\n{stderr}"
        );

        // No partial bulletin must have been written.
        assert!(
            !bulletin_dir.exists() || fs::read_dir(&bulletin_dir).map(|mut d| d.next().is_none()).unwrap_or(true),
            "no partial bulletin should be written on usage failure (dir={})",
            bulletin_dir.display()
        );
    }

    fs::remove_dir_all(&scratch).ok();
}

#[test]
fn genesis_anchor_flag_without_ots_errors() {
    let scratch = fresh_tempdir("anchor_no_ots");
    let protocol_path = write_protocol_text(&scratch);
    let bulletin_dir = scratch.join("bulletin");
    // Point --ots-binary at a path guaranteed not to exist on any host so
    // the anchor primitive's existence check fires deterministically,
    // regardless of whether the developer happens to have ots installed.
    let bogus_ots = scratch.join("definitely-not-an-ots-binary");

    let output = Command::new(genesis_bin_path())
        .arg("--participants")
        .arg("alice,bob,carol")
        .arg("--protocol-text")
        .arg(&protocol_path)
        .arg("--bulletin-dir")
        .arg(&bulletin_dir)
        .arg("--anchor")
        .arg("--ots-binary")
        .arg(&bogus_ots)
        .output()
        .expect("spawn genesis");

    assert!(
        !output.status.success(),
        "--anchor with a non-existent ots binary must fail; status={:?}",
        output.status
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("anchor"),
        "stderr must mention `anchor` when the anchor step fails, got:\n{stderr}"
    );
    assert!(
        stderr.contains("ots"),
        "stderr must mention the `ots` binary problem, got:\n{stderr}"
    );

    // The bulletin write happens before the anchor step, so the bulletin
    // files must be present even though anchoring failed. This is the
    // partial-completion contract: the operator can re-run only the
    // anchor step against the already-written bulletin.
    for name in ["version.txt", "log.bin", "tail.hex"] {
        let file = bulletin_dir.join(name);
        assert!(
            file.exists(),
            "bulletin file `{}` should exist even when anchor fails",
            name
        );
    }

    fs::remove_dir_all(&scratch).ok();
}

#[test]
fn genesis_rejects_unknown_flag() {
    let output = Command::new(genesis_bin_path())
        .arg("--this-flag-does-not-exist")
        .output()
        .expect("spawn genesis");

    assert!(
        !output.status.success(),
        "genesis must reject an unknown flag; status={:?}",
        output.status
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown argument") || stderr.contains("usage"),
        "stderr must contain a usage error when an unknown flag is passed, got:\n{stderr}"
    );
}
