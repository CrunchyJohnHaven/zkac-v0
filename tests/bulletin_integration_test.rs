//! Integration tests for the ZKAC v0 bulletin layer.
//!
//! Spec component: `PROTOCOL_V0.md` Component 5 (Public bulletin).

use std::fs;
use std::path::PathBuf;

use zkac_v0::bulletin::{verify_snapshot, write_snapshot, BulletinError};
use zkac_v0::log::{Entry, Log};

/// Create a per-test temp directory under the OS temp tree. Returns the
/// path. The caller is responsible for not interfering with other tests'
/// directories by using a distinct name.
fn fresh_tempdir(label: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    path.push(format!("zkac_v0_test_{label}_{pid}_{nanos}"));
    fs::create_dir_all(&path).expect("must be able to create temp dir");
    path
}

fn fixture_log() -> Log {
    let mut log = Log::new();
    log.append(Entry::new(b"bulletin_fixture_entry_a".to_vec()));
    log.append(Entry::new(b"bulletin_fixture_entry_b".to_vec()));
    log.append(Entry::new(b"bulletin_fixture_entry_c".to_vec()));
    log
}

const FIXTURE_PROTOCOL_TEXT: &str = "ZKAC v0 cooperative-with-safety protocol; \
no coercion, no surveillance, verifiable behavior, reversibility on \
consensus, public auditability, no financial primitives in v0.";

const FIXTURE_GROUP_PUBKEY: &[u8] = &[
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
];

#[test]
fn round_trip_write_then_verify() {
    let dir = fresh_tempdir("round_trip");
    let log = fixture_log();

    write_snapshot(&dir, &log, FIXTURE_GROUP_PUBKEY, FIXTURE_PROTOCOL_TEXT)
        .expect("write_snapshot must succeed on a fresh directory");

    let snapshot = verify_snapshot(&dir).expect("verify_snapshot must succeed on a fresh write");

    assert_eq!(snapshot.entries.len(), 3);
    assert_eq!(&snapshot.tail, log.tail());
    assert_eq!(snapshot.group_pubkey_bytes, FIXTURE_GROUP_PUBKEY);
    assert_eq!(snapshot.protocol_text, FIXTURE_PROTOCOL_TEXT);
    for (a, b) in snapshot.entries.iter().zip(log.entries().iter()) {
        assert_eq!(a.payload(), b.payload());
    }

    fs::remove_dir_all(dir).ok();
}

#[test]
fn empty_log_round_trip() {
    let dir = fresh_tempdir("empty_log");
    let log = Log::new();

    write_snapshot(&dir, &log, FIXTURE_GROUP_PUBKEY, FIXTURE_PROTOCOL_TEXT)
        .expect("write_snapshot must succeed for an empty log");

    let snapshot = verify_snapshot(&dir).expect("verify_snapshot must succeed for an empty log");
    assert!(snapshot.entries.is_empty());
    assert_eq!(&snapshot.tail, log.tail());

    fs::remove_dir_all(dir).ok();
}

#[test]
fn tampered_tail_hex_is_detected() {
    let dir = fresh_tempdir("tamper_tail");
    let log = fixture_log();
    write_snapshot(&dir, &log, FIXTURE_GROUP_PUBKEY, FIXTURE_PROTOCOL_TEXT).unwrap();

    let tail_path = dir.join("tail.hex");
    let mut tampered_hex = fs::read_to_string(&tail_path).unwrap();
    // Flip the first hex digit (mapping '0'..'f' -> '1' or '0' as appropriate).
    let first = tampered_hex.chars().next().unwrap();
    let replacement = if first == '0' { '1' } else { '0' };
    tampered_hex.replace_range(0..1, &replacement.to_string());
    fs::write(&tail_path, tampered_hex).unwrap();

    let result = verify_snapshot(&dir);
    assert!(matches!(result, Err(BulletinError::TailMismatch { .. })));

    fs::remove_dir_all(dir).ok();
}

#[test]
fn tampered_log_bin_is_detected() {
    let dir = fresh_tempdir("tamper_log");
    let log = fixture_log();
    write_snapshot(&dir, &log, FIXTURE_GROUP_PUBKEY, FIXTURE_PROTOCOL_TEXT).unwrap();

    let log_path = dir.join("log.bin");
    let mut buf = fs::read(&log_path).unwrap();
    // Flip one bit deep in the buffer (past the 4-byte length prefix) to
    // alter a payload byte without changing the parsed length structure.
    buf[6] ^= 0x01;
    fs::write(&log_path, buf).unwrap();

    let result = verify_snapshot(&dir);
    assert!(matches!(result, Err(BulletinError::TailMismatch { .. })));

    fs::remove_dir_all(dir).ok();
}

#[test]
fn tampered_protocol_text_is_detected() {
    let dir = fresh_tempdir("tamper_protocol");
    let log = fixture_log();
    write_snapshot(&dir, &log, FIXTURE_GROUP_PUBKEY, FIXTURE_PROTOCOL_TEXT).unwrap();

    let text_path = dir.join("protocol_text.txt");
    let original = fs::read_to_string(&text_path).unwrap();
    let mutated = format!("{original} and tampered footer.");
    fs::write(&text_path, mutated).unwrap();

    let result = verify_snapshot(&dir);
    assert!(matches!(
        result,
        Err(BulletinError::ProtocolHashMismatch { .. })
    ));

    fs::remove_dir_all(dir).ok();
}

#[test]
fn missing_file_is_detected() {
    let dir = fresh_tempdir("missing_file");
    let log = fixture_log();
    write_snapshot(&dir, &log, FIXTURE_GROUP_PUBKEY, FIXTURE_PROTOCOL_TEXT).unwrap();

    fs::remove_file(dir.join("tail.hex")).unwrap();

    let result = verify_snapshot(&dir);
    assert!(matches!(result, Err(BulletinError::MissingFile("tail.hex"))));

    fs::remove_dir_all(dir).ok();
}

#[test]
fn unsupported_version_is_detected() {
    let dir = fresh_tempdir("bad_version");
    let log = fixture_log();
    write_snapshot(&dir, &log, FIXTURE_GROUP_PUBKEY, FIXTURE_PROTOCOL_TEXT).unwrap();

    fs::write(dir.join("version.txt"), "ZKAC-v9999\n").unwrap();

    let result = verify_snapshot(&dir);
    assert!(matches!(result, Err(BulletinError::UnsupportedVersion(_))));

    fs::remove_dir_all(dir).ok();
}
