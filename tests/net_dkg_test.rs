//! Integration tests for the networked Pedersen-VSS DKG (`src/net_dkg.rs`).
//!
//! Parent spec component: `PROTOCOL_V0.md` Component 2 (Voting layer); this
//! test file exercises module SA-2 (the wire-format + message-routing
//! layer on top of `src/dkg.rs`). The cryptographic state machine is the
//! same FROST DKG; the test surface is the additional shape-validation
//! and round-trip properties of the networked driver.
//!
//! Tests in this file:
//!
//! 1. `network_dkg_three_participants_succeed`: instantiate 3
//!    `Participant`s, drive the protocol through the in-process
//!    `Coordinator`, and verify the resulting group public key matches
//!    what `dkg::run_local_dkg` produces from the same RNG seed.
//!    Proves the networked driver is byte-equivalent to the in-process
//!    driver — no algebra differs.
//!
//! 2. `network_dkg_wire_format_roundtrip`: serialise each round-message
//!    type to bytes, deserialise, and verify byte-identical re-serialisation.
//!    Proves the wire format is canonical (deterministic given inputs)
//!    and that the parser is the inverse of the encoder.
//!
//! 3. `network_dkg_rejects_wrong_participant_count`: instantiate
//!    `Participant`s with 2 or 4 ids and expect a typed
//!    `InvalidParticipantSet` error. Proves the constructor enforces the
//!    v0 quorum invariant at the message-driven entry point, not only
//!    inside the deeper `run_local_dkg` driver.
//!
//! 4. `network_dkg_rejects_missing_round2_message`: drive through round 2
//!    with one peer's message omitted, then call `round3` and expect a
//!    typed `MissingRound2FromPeer` error. Proves the driver does not
//!    silently accept a partial round-2 inbox — a malicious coordinator
//!    cannot suppress one peer's message to corrupt the DKG.
//!
//! All randomness comes from a seeded `ChaCha20Rng`, per `SECURITY.md`
//! paragraph 6 ("Any deterministic randomness used in tests must come
//! from a seeded `rand_chacha::ChaCha20Rng` declared in the test file").

use std::collections::HashMap;

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use zkac_v0::dkg::{run_local_dkg, V0_MAX_SIGNERS, V0_MIN_SIGNERS};
use zkac_v0::net_dkg::{
    Coordinator, NetDkgError, Participant, Round1Public, Round2Message, TAG_ROUND1, TAG_ROUND2,
    WIRE_VERSION,
};

/// Seed convention: each test seeds its own `ChaCha20Rng` so that test
/// failures are reproducible without affecting the seed of sibling tests.
const SEED_THREE_SUCCEED: u64 = 0xed5_2026_0518_5a02;
const SEED_WIRE_ROUNDTRIP: u64 = 0xed5_2026_0518_5a03;
const SEED_MISSING_R2: u64 = 0xed5_2026_0518_5a05;

#[test]
fn network_dkg_three_participants_succeed() {
    // We compare the group public key produced by the networked driver
    // against the one produced by the in-process driver. Both must
    // consume RNG bytes in the same order so seed equivalence implies
    // output equivalence. The in-process driver creates IDs 1, 2, 3 in
    // ascending order and calls part1 for each in turn before doing
    // part2 across them. We mirror that order below.

    // (a) In-process reference run.
    let mut rng_a = ChaCha20Rng::seed_from_u64(SEED_THREE_SUCCEED);
    let in_process = run_local_dkg(V0_MAX_SIGNERS, V0_MIN_SIGNERS, &mut rng_a)
        .expect("in-process DKG must succeed under the seed");
    let in_process_group_key = in_process
        .canonical_pubkey_package()
        .verifying_key()
        .serialize()
        .expect("ed25519 verifying key must serialise to 32 bytes");

    // (b) Networked run with the same seed and same participant ordering.
    let mut rng_b = ChaCha20Rng::seed_from_u64(SEED_THREE_SUCCEED);
    let all_ids: [u8; 3] = [1, 2, 3];

    // Round 1: each participant runs part1 in ascending id order to
    // match the in-process driver's RNG consumption order.
    // Because Participant::new takes `&mut R`, we drive each round with
    // the same RNG sequentially.
    let p1 = Participant::new(1, &all_ids).expect("p1 new");
    let (msg1, p1) = p1.round1(&mut rng_b).expect("p1 round1");
    let p2 = Participant::new(2, &all_ids).expect("p2 new");
    let (msg2, p2) = p2.round1(&mut rng_b).expect("p2 round1");
    let p3 = Participant::new(3, &all_ids).expect("p3 new");
    let (msg3, p3) = p3.round1(&mut rng_b).expect("p3 round1");

    // Mediate round 1 through the coordinator.
    let mut coord = Coordinator::new(vec![1, 2, 3]);
    coord
        .round1_broadcast(1, msg1.clone())
        .expect("coord r1 broadcast for 1");
    coord
        .round1_broadcast(2, msg2.clone())
        .expect("coord r1 broadcast for 2");
    coord
        .round1_broadcast(3, msg3.clone())
        .expect("coord r1 broadcast for 3");

    // Sanity: each participant receives the *other* two participants'
    // commitments, not their own.
    for me in [1u8, 2, 3] {
        let r1 = coord.round1_receive(me).expect("coord r1 receive");
        assert_eq!(
            r1.len(),
            2,
            "participant {me} must receive exactly 2 peer round-1 packages"
        );
        for (sender_id, _) in &r1 {
            assert_ne!(
                *sender_id, me,
                "participant {me} must not receive its own round-1 broadcast"
            );
        }
    }

    // Round 2: each participant fetches its inbox, runs part2, then
    // posts each outgoing message to the coordinator routed by recipient.
    let r1_for_1 = coord.round1_receive(1).expect("r1 for 1");
    let (r2_out_1, p1) = p1.round2(&r1_for_1).expect("p1 round2");
    let r1_for_2 = coord.round1_receive(2).expect("r1 for 2");
    let (r2_out_2, p2) = p2.round2(&r1_for_2).expect("p2 round2");
    let r1_for_3 = coord.round1_receive(3).expect("r1 for 3");
    let (r2_out_3, p3) = p3.round2(&r1_for_3).expect("p3 round2");

    for (to, msg) in r2_out_1 {
        coord.round2_send(1, to, msg).expect("coord r2 from 1");
    }
    for (to, msg) in r2_out_2 {
        coord.round2_send(2, to, msg).expect("coord r2 from 2");
    }
    for (to, msg) in r2_out_3 {
        coord.round2_send(3, to, msg).expect("coord r2 from 3");
    }

    // Round 3: each participant fetches its round-2 inbox and finalises.
    let r2_for_1 = coord.round2_receive(1).expect("r2 for 1");
    let r2_for_2 = coord.round2_receive(2).expect("r2 for 2");
    let r2_for_3 = coord.round2_receive(3).expect("r2 for 3");
    assert_eq!(r2_for_1.len(), 2, "p1 must receive exactly 2 round-2 msgs");
    assert_eq!(r2_for_2.len(), 2, "p2 must receive exactly 2 round-2 msgs");
    assert_eq!(r2_for_3.len(), 2, "p3 must receive exactly 2 round-2 msgs");

    let (kp1, pkp1) = p1.round3(&r2_for_1).expect("p1 round3");
    let (kp2, pkp2) = p2.round3(&r2_for_2).expect("p2 round3");
    let (kp3, pkp3) = p3.round3(&r2_for_3).expect("p3 round3");

    let net_group_key = pkp1
        .verifying_key()
        .serialize()
        .expect("net pkp1 verifying key serialise");
    let net_group_key_2 = pkp2
        .verifying_key()
        .serialize()
        .expect("net pkp2 verifying key serialise");
    let net_group_key_3 = pkp3
        .verifying_key()
        .serialize()
        .expect("net pkp3 verifying key serialise");

    // All three participants must agree on the group key.
    assert_eq!(net_group_key, net_group_key_2, "p1 vs p2 group key");
    assert_eq!(net_group_key, net_group_key_3, "p1 vs p3 group key");

    // The networked group key must match the in-process group key (same seed).
    assert_eq!(
        net_group_key, in_process_group_key,
        "networked DKG group key must match in-process DKG group key under the same seed"
    );

    // KeyPackages must agree on the same verifying shares.
    // Cross-check: each participant's verifying_share() must equal the
    // shared PublicKeyPackage's view of that participant.
    for (id, kp) in [(1u8, &kp1), (2, &kp2), (3, &kp3)] {
        let fid: zkac_v0::dkg::ParticipantId =
            (id as u16).try_into().expect("frost identifier");
        let shared_vshare = pkp1
            .verifying_shares()
            .get(&fid)
            .expect("verifying share present in pkp1");
        assert_eq!(
            shared_vshare,
            kp.verifying_share(),
            "verifying share for id {id} must agree across kp and shared pkp"
        );
    }
}

#[test]
fn network_dkg_wire_format_roundtrip() {
    // Generate one Round1Public and one Round2Message from a real DKG
    // run (using the same primitives the production driver uses) and
    // then serialise / deserialise / re-serialise to confirm canonical
    // byte-identical round trip.
    let mut rng = ChaCha20Rng::seed_from_u64(SEED_WIRE_ROUNDTRIP);
    let all_ids: [u8; 3] = [1, 2, 3];

    // Spin up three participants and drive through round 1 + round 2
    // enough to harvest concrete wire objects.
    let p1 = Participant::new(1, &all_ids).expect("p1 new");
    let (msg1, p1) = p1.round1(&mut rng).expect("p1 round1");
    let p2 = Participant::new(2, &all_ids).expect("p2 new");
    let (msg2, p2) = p2.round1(&mut rng).expect("p2 round1");
    let p3 = Participant::new(3, &all_ids).expect("p3 new");
    let (msg3, _p3) = p3.round1(&mut rng).expect("p3 round1");

    // --- Round 1 wire-format round trip ---
    for msg in [&msg1, &msg2, &msg3] {
        let bytes_a = msg.to_frame().expect("round1 to_frame");
        // The frame must start with a 4-byte BE length prefix.
        assert!(bytes_a.len() >= 5, "frame must include length prefix + tag");
        let declared_len =
            u32::from_be_bytes([bytes_a[0], bytes_a[1], bytes_a[2], bytes_a[3]]) as usize;
        assert_eq!(
            bytes_a.len(),
            4 + declared_len,
            "frame length must match declared prefix"
        );
        // The tag must be TAG_ROUND1.
        assert_eq!(bytes_a[4], TAG_ROUND1, "tag must be TAG_ROUND1");
        // The version byte (first byte of payload) must be WIRE_VERSION.
        assert_eq!(bytes_a[5], WIRE_VERSION, "wire version byte");

        // Deserialise then re-serialise — must be byte-identical.
        let decoded = Round1Public::from_frame(&bytes_a).expect("round1 from_frame");
        assert_eq!(decoded.sender, msg.sender);
        assert_eq!(decoded.min_signers, msg.min_signers);
        let bytes_b = decoded.to_frame().expect("re-encode");
        assert_eq!(
            bytes_a, bytes_b,
            "round1 wire format must be canonical (byte-identical roundtrip)"
        );
    }

    // Drive round 2 so we have Round2Message wire objects to test.
    let mut coord = Coordinator::new(vec![1, 2, 3]);
    coord.round1_broadcast(1, msg1).unwrap();
    coord.round1_broadcast(2, msg2).unwrap();
    coord.round1_broadcast(3, msg3).unwrap();
    let r1_for_1 = coord.round1_receive(1).expect("r1 for 1");
    let r1_for_2 = coord.round1_receive(2).expect("r1 for 2");
    let (r2_out_1, _p1) = p1.round2(&r1_for_1).expect("p1 round2");
    let (r2_out_2, _p2) = p2.round2(&r1_for_2).expect("p2 round2");

    // --- Round 2 wire-format round trip ---
    let r2_samples: Vec<&Round2Message> = r2_out_1
        .values()
        .chain(r2_out_2.values())
        .collect();
    assert!(
        !r2_samples.is_empty(),
        "expected at least one Round2Message sample"
    );
    for msg in r2_samples {
        let bytes_a = msg.to_frame().expect("round2 to_frame");
        let declared_len =
            u32::from_be_bytes([bytes_a[0], bytes_a[1], bytes_a[2], bytes_a[3]]) as usize;
        assert_eq!(
            bytes_a.len(),
            4 + declared_len,
            "round2 frame length must match prefix"
        );
        assert_eq!(bytes_a[4], TAG_ROUND2, "tag must be TAG_ROUND2");
        assert_eq!(bytes_a[5], WIRE_VERSION, "wire version byte");
        let decoded = Round2Message::from_frame(&bytes_a).expect("round2 from_frame");
        assert_eq!(decoded.from, msg.from);
        assert_eq!(decoded.to, msg.to);
        let bytes_b = decoded.to_frame().expect("re-encode");
        assert_eq!(
            bytes_a, bytes_b,
            "round2 wire format must be canonical (byte-identical roundtrip)"
        );
    }
}

#[test]
fn network_dkg_rejects_wrong_participant_count() {
    // Case A: 2-element set (too few). v0 fixes N=3, so a 2-element
    // participant id list must be rejected up front.
    let err_under = Participant::new(1, &[1u8, 2])
        .err()
        .expect("must reject 2-element participant set");
    match err_under {
        NetDkgError::InvalidParticipantSet { supplied, required } => {
            assert_eq!(supplied, 2);
            assert_eq!(required, V0_MAX_SIGNERS);
        }
        other => panic!("expected InvalidParticipantSet for 2-element set, got {other:?}"),
    }

    // Case B: 4-element set (too many).
    let err_over = Participant::new(1, &[1u8, 2, 3, 4])
        .err()
        .expect("must reject 4-element participant set");
    match err_over {
        NetDkgError::InvalidParticipantSet { supplied, required } => {
            assert_eq!(supplied, 4);
            assert_eq!(required, V0_MAX_SIGNERS);
        }
        other => panic!("expected InvalidParticipantSet for 4-element set, got {other:?}"),
    }

    // Sanity: the well-formed 3-element set MUST succeed. If this
    // assertion fires it means the rejection conditions are too eager,
    // not that the negative cases were validated by accident.
    let _ok = Participant::new(2, &[1u8, 2, 3])
        .expect("a well-formed 3-element set must construct successfully");
}

#[test]
fn network_dkg_rejects_missing_round2_message() {
    // Drive a normal DKG up to round 2, then withhold one peer's
    // round-2 message from the round-3 inbox of another peer. The
    // affected participant's round3() call must abort with a typed
    // MissingRound2FromPeer error rather than silently accepting a
    // partial inbox.
    let mut rng = ChaCha20Rng::seed_from_u64(SEED_MISSING_R2);
    let all_ids: [u8; 3] = [1, 2, 3];

    let p1 = Participant::new(1, &all_ids).expect("p1 new");
    let (msg1, p1) = p1.round1(&mut rng).expect("p1 round1");
    let p2 = Participant::new(2, &all_ids).expect("p2 new");
    let (msg2, p2) = p2.round1(&mut rng).expect("p2 round1");
    let p3 = Participant::new(3, &all_ids).expect("p3 new");
    let (msg3, _p3) = p3.round1(&mut rng).expect("p3 round1");

    let mut coord = Coordinator::new(vec![1, 2, 3]);
    coord.round1_broadcast(1, msg1).unwrap();
    coord.round1_broadcast(2, msg2).unwrap();
    coord.round1_broadcast(3, msg3).unwrap();

    let r1_for_1 = coord.round1_receive(1).expect("r1 for 1");
    let r1_for_2 = coord.round1_receive(2).expect("r1 for 2");
    let (r2_out_1, p1) = p1.round2(&r1_for_1).expect("p1 round2");
    let (r2_out_2, _p2) = p2.round2(&r1_for_2).expect("p2 round2");

    // Build participant 1's inbox by hand and deliberately omit
    // participant 3's message to 1. p2's message to p1 is included.
    let mut partial_inbox: HashMap<u8, Round2Message> = HashMap::new();
    for (to, msg) in r2_out_2 {
        if to == 1 {
            partial_inbox.insert(2, msg);
        }
    }
    // (Intentionally do NOT include the message from p3 -> p1.)
    assert_eq!(
        partial_inbox.len(),
        1,
        "test precondition: p1's partial inbox contains only p2's message"
    );

    let err = p1
        .round3(&partial_inbox)
        .err()
        .expect("round3 must reject a partial round-2 inbox");
    match err {
        NetDkgError::MissingRound2FromPeer { peer } => {
            assert_eq!(peer, 3, "missing peer must be participant 3");
        }
        other => panic!("expected MissingRound2FromPeer, got {other:?}"),
    }

    // Drain the rest of the DKG so the test does not leak partial state.
    drop(r2_out_1);
}
