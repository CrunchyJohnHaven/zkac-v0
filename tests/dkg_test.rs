//! Integration tests for the Pedersen-VSS DKG (`src/dkg.rs`).
//!
//! Parent spec component: `PROTOCOL_V0.md` Component 2 (Voting layer); this
//! is the replacement for the trusted-dealer mode used in
//! `tests/launch_ceremony_test.rs` and the FROST integration test.
//! Lane-of-record primitive: Pedersen 1991 VSS DKG, instantiated by the
//! FROST KeyGen variant (Komlo and Goldberg, IACR ePrint 2020/852, Figure 1).
//! Implementation: `frost-ed25519` 3.0.0 `frost::keys::dkg::{part1, part2,
//! part3}` driven locally by `zkac_v0::dkg::run_local_dkg`.
//!
//! What is tested.
//!   1. `dkg_produces_consistent_group_key`: after a successful 3-round
//!      DKG with `(max_signers, min_signers) = (3, 2)`, every participant's
//!      `PublicKeyPackage` exposes the same group verifying key. This is
//!      the DKG correctness theorem and the precondition for FROST
//!      signing to verify.
//!   2. `dkg_2_of_3_can_sign`: a 2-of-3 quorum drawn from the DKG output
//!      produces an aggregate FROST signature that verifies under the
//!      group public key. This proves the DKG output is bit-compatible
//!      with the existing FROST signing path used by `frost_integration_test.rs`
//!      and `launch_ceremony_test.rs`, i.e. it is a drop-in replacement
//!      for `frost::keys::generate_with_dealer`.
//!   3. `dkg_rejects_wrong_round_inputs`: handing a malformed
//!      received-round-1 map (empty, missing the wrong participant, or of
//!      the wrong cardinality) to round 2 yields an error rather than
//!      silently producing usable shares. This is the "shape-validation"
//!      property that the FROST DKG state machine enforces.
//!
//! All randomness comes from a seeded `ChaCha20Rng`, per `SECURITY.md`
//! paragraph 6 ("Any deterministic randomness used in tests must come
//! from a seeded `rand_chacha::ChaCha20Rng` declared in the test file").

use std::collections::BTreeMap;

use frost_ed25519 as frost;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use zkac_v0::dkg::{
    participant_part1, participant_part2, run_local_dkg, DkgError, ParticipantId, Round1Package,
    V0_MAX_SIGNERS, V0_MIN_SIGNERS,
};

/// Seed convention: each test seeds its own `ChaCha20Rng` so that test
/// failures are reproducible without affecting the seed of sibling tests.
/// The literal values are pinned and meaningful only as "this test, this
/// run" identifiers.
const SEED_CONSISTENT_GROUP_KEY: u64 = 0xdcd_2026_0518_0001;
const SEED_TWO_OF_THREE_SIGN: u64 = 0xdcd_2026_0518_0002;
const SEED_WRONG_ROUND_INPUTS: u64 = 0xdcd_2026_0518_0003;

#[test]
fn dkg_produces_consistent_group_key() {
    let mut rng = ChaCha20Rng::seed_from_u64(SEED_CONSISTENT_GROUP_KEY);
    let output = run_local_dkg(V0_MAX_SIGNERS, V0_MIN_SIGNERS, &mut rng)
        .expect("v0 (3, 2) DKG must succeed on a clean run");

    assert_eq!(
        output.key_packages.len(),
        V0_MAX_SIGNERS as usize,
        "DKG must produce one KeyPackage per participant"
    );
    assert_eq!(
        output.pubkey_packages.len(),
        V0_MAX_SIGNERS as usize,
        "DKG must produce one PublicKeyPackage per participant"
    );

    // Per the FROST DKG correctness theorem, every participant's
    // `PublicKeyPackage` exposes byte-identical group verifying-key
    // serialisations. Compare them all against participant 1's view.
    let mut serialised_views: Vec<Vec<u8>> = Vec::with_capacity(V0_MAX_SIGNERS as usize);
    for pubkey_package in output.pubkey_packages.values() {
        let bytes = pubkey_package
            .verifying_key()
            .serialize()
            .expect("group verifying key must serialise to 32 bytes");
        assert_eq!(
            bytes.len(),
            32,
            "Ed25519 group verifying key serialisation must be exactly 32 bytes"
        );
        serialised_views.push(bytes);
    }
    let reference = &serialised_views[0];
    for (i, view) in serialised_views.iter().enumerate().skip(1) {
        assert_eq!(
            view, reference,
            "participant {i}'s group verifying key must match participant 0's view byte-for-byte"
        );
    }

    // The canonical-pubkey-package accessor must surface a value with the
    // same bytes as the per-participant views. Otherwise a downstream
    // signer using `canonical_pubkey_package` for verification would
    // disagree with peers' views, which is exactly the bug this DKG is
    // designed to make impossible.
    let canonical_bytes = output
        .canonical_pubkey_package()
        .verifying_key()
        .serialize()
        .expect("canonical group verifying key must serialise");
    assert_eq!(
        &canonical_bytes, reference,
        "canonical_pubkey_package().verifying_key() must match every participant's view"
    );
}

#[test]
fn dkg_2_of_3_can_sign() {
    // Run the DKG, then drive a 2-of-3 FROST signing path through the
    // same `frost::round1::commit`, `frost::round2::sign`,
    // `frost::aggregate` API used by the trusted-dealer test. If the DKG
    // output is a real drop-in for `generate_with_dealer`, this signing
    // path must succeed and the aggregate signature must verify under the
    // group public key. Otherwise the DKG output is not actually usable
    // for FROST signing and the protocol is broken.
    let mut rng = ChaCha20Rng::seed_from_u64(SEED_TWO_OF_THREE_SIGN);
    let dkg_output = run_local_dkg(V0_MAX_SIGNERS, V0_MIN_SIGNERS, &mut rng)
        .expect("v0 (3, 2) DKG must succeed before signing");

    // Pick the 2-signer subset {participant 1, participant 2}. Any
    // 2-of-3 subset must work; the FROST integration test exercises
    // alternate subsets in the trusted-dealer mode.
    let signer_indices: [u16; 2] = [1, 2];
    let mut signer_ids: Vec<ParticipantId> = Vec::with_capacity(signer_indices.len());
    for index in &signer_indices {
        let id: ParticipantId = (*index)
            .try_into()
            .expect("test signer identifier must be a valid frost identifier");
        signer_ids.push(id);
    }

    // Round 1: each chosen signer commits to a fresh nonce.
    let mut nonces_map = BTreeMap::new();
    let mut commitments_map = BTreeMap::new();
    for id in &signer_ids {
        let key_package = dkg_output
            .key_packages
            .get(id)
            .expect("key package must exist for the chosen signer");
        let (nonces, commitments) = frost::round1::commit(key_package.signing_share(), &mut rng);
        nonces_map.insert(*id, nonces);
        commitments_map.insert(*id, commitments);
    }

    let message: &[u8] = b"ZKAC_v0_dkg_test_vector_2026_05_18_dkg_2_of_3_can_sign";
    let signing_package = frost::SigningPackage::new(commitments_map, message);

    // Round 2: each chosen signer produces their signature share.
    let mut signature_shares = BTreeMap::new();
    for id in &signer_ids {
        let key_package = dkg_output
            .key_packages
            .get(id)
            .expect("key package must exist for the chosen signer");
        let nonces = &nonces_map[id];
        let share = frost::round2::sign(&signing_package, nonces, key_package)
            .expect("FROST round-2 sign must succeed with a DKG-produced key package");
        signature_shares.insert(*id, share);
    }

    // The canonical pubkey package is the one we publish; any one of the
    // three participant views would work because they are byte-equal by
    // the consistency-check property exercised in the previous test.
    let canonical_pubkey_package = dkg_output.canonical_pubkey_package();
    let group_signature = frost::aggregate(&signing_package, &signature_shares, canonical_pubkey_package)
        .expect("FROST aggregate must succeed when DKG produced consistent material");

    assert!(
        canonical_pubkey_package
            .verifying_key()
            .verify(message, &group_signature)
            .is_ok(),
        "the aggregate FROST signature produced from DKG keys must verify under the group public key"
    );

    // A bit-flip on the message must invalidate the signature; this is
    // the same property the trusted-dealer test asserts and is a
    // necessary correctness check on the DKG output.
    let mut tampered = message.to_vec();
    tampered[0] ^= 0x01;
    assert!(
        canonical_pubkey_package
            .verifying_key()
            .verify(&tampered, &group_signature)
            .is_err(),
        "a one-bit message tamper must invalidate the DKG-produced signature"
    );
}

#[test]
fn dkg_rejects_wrong_round_inputs() {
    // Generate a participant's round-1 secret package and the
    // legitimate round-1 broadcasts from the other two participants,
    // then construct intentionally malformed round-1 inputs and feed
    // them to round 2. Each case must produce an error rather than
    // silently fall through; this exercises the FROST DKG's shape
    // validation and confirms the driver surfaces those errors as
    // typed `DkgError::Frost` rather than swallowing them.
    let mut rng = ChaCha20Rng::seed_from_u64(SEED_WRONG_ROUND_INPUTS);

    let id1: ParticipantId = 1u16.try_into().expect("identifier must be nonzero");
    let id2: ParticipantId = 2u16.try_into().expect("identifier must be nonzero");
    let id3: ParticipantId = 3u16.try_into().expect("identifier must be nonzero");

    let (secret1, package1) =
        participant_part1(id1, V0_MAX_SIGNERS, V0_MIN_SIGNERS, &mut rng).expect("part1 must succeed for id1");
    let (_secret2, package2) =
        participant_part1(id2, V0_MAX_SIGNERS, V0_MIN_SIGNERS, &mut rng).expect("part1 must succeed for id2");
    let (_secret3, package3) =
        participant_part1(id3, V0_MAX_SIGNERS, V0_MIN_SIGNERS, &mut rng).expect("part1 must succeed for id3");

    // Case A: empty round-1 packages map. The FROST state machine
    // requires exactly `max_signers - 1` entries; an empty map is the
    // canonical "wrong cardinality" input.
    let empty: BTreeMap<ParticipantId, Round1Package> = BTreeMap::new();
    let err_empty = participant_part2(secret1.clone(), &empty)
        .expect_err("round 2 must reject an empty received-round-1 map");
    assert!(
        matches!(
            err_empty,
            DkgError::Frost(frost::Error::IncorrectNumberOfPackages)
        ),
        "expected IncorrectNumberOfPackages for an empty received-round-1 map, got {err_empty:?}"
    );

    // Case B: too-few packages (only one peer's broadcast). For
    // `(max_signers, min_signers) = (3, 2)` round 2 expects exactly
    // two entries (the two non-self peers). Providing one entry
    // triggers the same shape check.
    let mut only_one_peer: BTreeMap<ParticipantId, Round1Package> = BTreeMap::new();
    only_one_peer.insert(id2, package2.clone());
    let err_one = participant_part2(secret1.clone(), &only_one_peer)
        .expect_err("round 2 must reject a singleton received-round-1 map");
    assert!(
        matches!(
            err_one,
            DkgError::Frost(frost::Error::IncorrectNumberOfPackages)
        ),
        "expected IncorrectNumberOfPackages for a singleton received-round-1 map, got {err_one:?}"
    );

    // Case C: includes the participant's own round-1 package. The FROST
    // state machine forbids this: a participant must never see their
    // own round-1 package in the "received from peers" map (it would
    // mean the broadcast layer routed the package back to its sender,
    // which is a transport-layer bug or an adversary trying to confuse
    // the state machine). The expected error is `UnknownIdentifier`.
    let mut includes_self: BTreeMap<ParticipantId, Round1Package> = BTreeMap::new();
    includes_self.insert(id1, package1.clone());
    includes_self.insert(id2, package2.clone());
    let err_self = participant_part2(secret1.clone(), &includes_self)
        .expect_err("round 2 must reject a received-round-1 map that contains self");
    assert!(
        matches!(err_self, DkgError::Frost(frost::Error::UnknownIdentifier))
            || matches!(
                err_self,
                DkgError::Frost(frost::Error::IncorrectNumberOfPackages)
            ),
        "expected UnknownIdentifier (or IncorrectNumberOfPackages) for a received-round-1 map that includes self, got {err_self:?}"
    );

    // Sanity: the well-formed received-round-1 map MUST succeed. If
    // this assertion fires it means the rest of the test is wrong, not
    // that the negative cases were validated by accident.
    let mut well_formed: BTreeMap<ParticipantId, Round1Package> = BTreeMap::new();
    well_formed.insert(id2, package2);
    well_formed.insert(id3, package3);
    let _ok = participant_part2(secret1, &well_formed)
        .expect("a well-formed received-round-1 map must drive round 2 to success");
}
