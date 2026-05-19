//! Integration tests for the Pedersen commitment routine.
//!
//! Properties under test:
//!   1. Determinism: commit is a deterministic function of (value, blinding).
//!   2. Binding (positive): verify(commit(v, r), v, r) returns true.
//!   3. Hiding (negative): different blindings under the same value produce
//!      different commitments with overwhelming probability.
//!   4. Sensitivity to one-bit blinding flips: a one-bit change in the
//!      blinding produces a different commitment.
//!   5. Wrong-value rejection: verify(commit(v, r), v', r) returns false for
//!      v' != v.

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use zkac_v0::commitment::{commit, commit_bytes, verify, verify_bytes, Blinding};

/// Fixed test fixture. The values are arbitrary but stable, so the
/// determinism assertion is reproducible. Byte 31 of each scalar stays
/// strictly below 0x10 so the encoding is canonical mod the Ristretto255
/// group order (top byte of `l` is 0x10).
fn fixture() -> ([u8; 32], Blinding) {
    let value = {
        let mut v = [0u8; 32];
        v[0] = 0x2a;
        v[31] = 0x05;
        v
    };
    let blinding = Blinding::from_bytes({
        let mut b = [0u8; 32];
        b[0] = 0x01;
        b[31] = 0x0f;
        b
    });
    (value, blinding)
}

#[test]
fn commit_is_deterministic_given_fixed_inputs() {
    let (value, blinding) = fixture();

    let first = commit(&value, &blinding).expect("commit must succeed on canonical inputs");
    let second = commit(&value, &blinding).expect("commit must succeed on canonical inputs");

    assert_eq!(
        first.as_bytes(),
        second.as_bytes(),
        "Pedersen commitments must be a deterministic function of (value, blinding)"
    );
}

#[test]
fn commit_then_verify_succeeds_on_matching_opening() {
    let (value, blinding) = fixture();
    let c = commit(&value, &blinding).expect("commit must succeed on canonical inputs");
    assert!(
        verify(&c, &value, &blinding).expect("verify must succeed on canonical inputs"),
        "verify must accept the original (value, blinding) opening"
    );
}

#[test]
fn different_blindings_produce_different_commitments() {
    let value = [0x11u8; 32];
    let mut value_canonical = value;
    value_canonical[31] = 0x0f; // ensure canonical scalar

    let b1 = Blinding::from_bytes({
        let mut b = [0u8; 32];
        b[0] = 0x01;
        b[31] = 0x0a;
        b
    });
    let b2 = Blinding::from_bytes({
        let mut b = [0u8; 32];
        b[0] = 0x02;
        b[31] = 0x0a;
        b
    });

    let c1 = commit(&value_canonical, &b1).expect("commit must succeed");
    let c2 = commit(&value_canonical, &b2).expect("commit must succeed");

    assert_ne!(
        c1.as_bytes(),
        c2.as_bytes(),
        "hiding requires different blindings under the same value to give different commitments"
    );
}

#[test]
fn one_bit_blinding_flip_changes_commitment() {
    let (value, blinding) = fixture();
    let original = commit(&value, &blinding).expect("commit must succeed");

    // Flip the lowest bit of the first byte of the blinding scalar. The
    // resulting bytes remain canonical because the modification stays well
    // below the group order.
    let mut flipped_bytes = *blinding.scalar_bytes();
    flipped_bytes[0] ^= 0x01;
    let flipped = Blinding::from_bytes(flipped_bytes);
    let perturbed = commit(&value, &flipped).expect("commit must succeed");

    assert_ne!(
        original.as_bytes(),
        perturbed.as_bytes(),
        "a one-bit change in blinding must change the commitment"
    );
}

#[test]
fn verify_rejects_wrong_value() {
    let (value, blinding) = fixture();
    let c = commit(&value, &blinding).expect("commit must succeed");

    let mut wrong_value = value;
    wrong_value[0] ^= 0x01;

    assert!(
        !verify(&c, &wrong_value, &blinding).expect("verify must succeed on canonical inputs"),
        "verify must reject an opening with the wrong value"
    );
}

#[test]
fn commit_bytes_round_trip() {
    // The registry use case: commit to a hash of the agreed protocol text.
    // commit_bytes hashes internally and produces a commitment that
    // verify_bytes can re-verify by re-hashing.
    let message = b"PROTOCOL_V0_AGREED_TEXT_SHA256_PLACEHOLDER";
    let blinding = Blinding::from_bytes({
        let mut b = [0u8; 32];
        b[0] = 0x07;
        b[31] = 0x0c;
        b
    });

    let c = commit_bytes(message, &blinding).expect("commit_bytes must succeed");
    assert!(
        verify_bytes(&c, message, &blinding).expect("verify_bytes must succeed"),
        "verify_bytes must accept the original message"
    );

    let mut tampered = message.to_vec();
    tampered[0] ^= 0x01;
    assert!(
        !verify_bytes(&c, &tampered, &blinding).expect("verify_bytes must succeed"),
        "verify_bytes must reject a tampered message"
    );
}

#[test]
fn blinding_random_yields_canonical_and_distinct_values() {
    // Use a deterministic seeded CSPRNG so the test is reproducible. The
    // ChaCha20Rng family from rand_chacha is cryptographically suitable;
    // in production paths, OsRng is the recommended source.
    let mut rng = ChaCha20Rng::seed_from_u64(0xfeed_face_0042_d00d);

    let b1 = Blinding::random(&mut rng);
    let b2 = Blinding::random(&mut rng);

    // Distinct samples: not equal with overwhelming probability.
    assert_ne!(
        b1.scalar_bytes(),
        b2.scalar_bytes(),
        "two random blindings must not collide"
    );

    // Canonical encoding: commit must accept the random blinding without
    // returning InvalidBlindingScalar.
    let value = {
        let mut v = [0u8; 32];
        v[0] = 0x33;
        v[31] = 0x02;
        v
    };
    let _c = commit(&value, &b1).expect("commit must accept a canonical random blinding");
    let _c = commit(&value, &b2).expect("commit must accept a canonical random blinding");
}
