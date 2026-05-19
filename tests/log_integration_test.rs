//! Integration tests for the append-only hashchain log.
//!
//! Spec component: `PROTOCOL_V0.md` Component 4 (Append-only log).
//! Module under test: `zkac_v0::log`.

use zkac_v0::log::{replay, Entry, Log, DIGEST_LEN, GENESIS_DIGEST};

#[test]
fn determinism_across_independent_logs() {
    let payloads: [&[u8]; 3] = [b"alpha", b"beta", b"gamma"];

    let mut log_a = Log::new();
    let mut log_b = Log::new();
    for p in &payloads {
        log_a.append(Entry::new(p.to_vec()));
        log_b.append(Entry::new(p.to_vec()));
    }

    assert_eq!(
        log_a.tail(),
        log_b.tail(),
        "two logs fed the same payloads in the same order must produce the same tail"
    );
}

#[test]
fn replay_reproduces_tail() {
    let mut log = Log::new();
    for i in 0..5 {
        let payload = format!("entry_{i}").into_bytes();
        log.append(Entry::new(payload));
    }

    let replayed = replay(&GENESIS_DIGEST, log.entries());
    assert_eq!(
        &replayed,
        log.tail(),
        "replay from GENESIS over the entry list must reproduce the trailing digest"
    );
}

#[test]
fn one_bit_payload_tamper_changes_tail() {
    let mut original = Log::new();
    original.append(Entry::new(b"signed_quorum_action_001".to_vec()));
    original.append(Entry::new(b"signed_quorum_action_002".to_vec()));
    original.append(Entry::new(b"signed_quorum_action_003".to_vec()));

    let mut tampered_entries: Vec<Entry> = original.entries().to_vec();
    let mut tampered_payload = tampered_entries[1].payload().to_vec();
    tampered_payload[0] ^= 0x01;
    tampered_entries[1] = Entry::new(tampered_payload);

    let tampered_tail = replay(&GENESIS_DIGEST, &tampered_entries);
    assert_ne!(
        &tampered_tail,
        original.tail(),
        "a one-bit flip in any past entry's payload must change the trailing digest"
    );
}

#[test]
fn order_matters_for_tail() {
    let mut log_ab = Log::new();
    log_ab.append(Entry::new(b"A".to_vec()));
    log_ab.append(Entry::new(b"B".to_vec()));

    let mut log_ba = Log::new();
    log_ba.append(Entry::new(b"B".to_vec()));
    log_ba.append(Entry::new(b"A".to_vec()));

    assert_ne!(
        log_ab.tail(),
        log_ba.tail(),
        "appending {{A, B}} and {{B, A}} must produce different tails; the chain is order-sensitive"
    );
}

#[test]
fn empty_replay_returns_start_digest() {
    let start: [u8; DIGEST_LEN] = GENESIS_DIGEST;
    let tail = replay(&start, &[]);
    assert_eq!(
        tail, start,
        "replaying zero entries must return the start digest unchanged"
    );
}

#[test]
fn intermediate_replay_resumes_correctly() {
    // The verifier's most powerful pattern: given a previously-published
    // intermediate digest, replay only the entries since then.
    let mut log = Log::new();
    log.append(Entry::new(b"e0".to_vec()));
    log.append(Entry::new(b"e1".to_vec()));
    let intermediate = *log.tail();

    log.append(Entry::new(b"e2".to_vec()));
    log.append(Entry::new(b"e3".to_vec()));
    let final_tail = *log.tail();

    let tail_entries: Vec<Entry> = log.entries()[2..].to_vec();
    let recomputed = replay(&intermediate, &tail_entries);
    assert_eq!(
        recomputed, final_tail,
        "replay from a published intermediate digest over the trailing entries must match the final tail"
    );
}
