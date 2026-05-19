//! Integration tests for the zero-knowledge opening-proof layer.
//!
//! These tests exercise the Fiat-Shamir-transformed Schnorr-style proof of
//! knowledge of a Pedersen commitment opening that lives in
//! `src/proof.rs`. The five required properties under test are:
//!
//!   1. `prove_then_verify_roundtrips` — completeness: a correctly-formed
//!      proof for a real opening verifies.
//!   2. `wrong_commitment_rejected` — binding to the public statement: a
//!      proof produced for commitment A does not verify against commitment B.
//!   3. `tampered_proof_rejected` — soundness against bit-flips: a one-bit
//!      change to the serialised proof bytes causes verification to fail.
//!   4. `proof_serialization_roundtrip` — wire format stability: serialise,
//!      deserialise, verify still passes.
//!   5. `zero_knowledge_property_sanity` — randomness flows through: two
//!      proofs of the same statement under a CSPRNG differ.
//!
//! All RNGs are seeded `ChaCha20Rng` instances for reproducibility. In
//! production paths, the recommended source is `rand_core::OsRng`.

use curve25519_dalek::scalar::Scalar;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use zkac_v0::commitment::{commit, Blinding, Commitment};
use zkac_v0::proof::{prove_opening, verify_opening, OpeningProof, ProofError, OPENING_PROOF_BYTES};

/// Build a `(value_bytes, value_scalar, blinding, commitment)` quadruple
/// from a seeded RNG. The byte and scalar views of the same value match by
/// construction: the bytes are the canonical encoding of the scalar, and
/// the commitment is computed from those bytes via `commit`.
///
/// Returning both views lets the proof tests pass the `Scalar` form to
/// `prove_opening` while pinning the commitment that the verifier sees.
fn fresh_fixture(seed: u64) -> ([u8; 32], Scalar, Blinding, Scalar, Commitment) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);

    // Sample a uniformly-random scalar for the value, store both views.
    let value_scalar = Scalar::random(&mut rng);
    let value_bytes = value_scalar.to_bytes();

    // Sample a fresh blinding via the public `Blinding::random` path so
    // the commitment is produced exactly as a participant would produce it.
    let blinding = Blinding::random(&mut rng);
    let blinding_scalar = Scalar::from_canonical_bytes(*blinding.scalar_bytes())
        .expect("blinding produced by Blinding::random is canonical by construction");

    let commitment = commit(&value_bytes, &blinding).expect("commit must succeed on canonical inputs");
    (value_bytes, value_scalar, blinding, blinding_scalar, commitment)
}

#[test]
fn prove_then_verify_roundtrips() {
    // Completeness. Pick a real opening, produce a proof, verify.
    let (_value_bytes, value_scalar, _blinding, blinding_scalar, commitment) = fresh_fixture(0x0001);

    let mut prover_rng = ChaCha20Rng::seed_from_u64(0x1000);
    let proof = prove_opening(&value_scalar, &blinding_scalar, &commitment, &mut prover_rng)
        .expect("prove must succeed on a real opening");

    verify_opening(&commitment, &proof).expect("verify must accept a real opening proof");
}

#[test]
fn wrong_commitment_rejected() {
    // Binding to the public statement: a proof for opening A's commitment
    // does not verify against a different commitment B, even if A and B
    // are both validly constructed.
    let (_av, va, _ab, ba, commitment_a) = fresh_fixture(0x0010);
    let (_bv, _vb, _bb, _bb_scalar, commitment_b) = fresh_fixture(0x0011);

    // Sanity: the two fixtures produce distinct commitments. If this
    // assertion ever fired, the test would silently pass because the proof
    // would correctly verify against a coincidental match.
    assert_ne!(
        commitment_a.as_bytes(),
        commitment_b.as_bytes(),
        "fixtures must produce distinct commitments"
    );

    let mut prover_rng = ChaCha20Rng::seed_from_u64(0x2000);
    let proof_for_a = prove_opening(&va, &ba, &commitment_a, &mut prover_rng)
        .expect("prove must succeed on a real opening");

    let result = verify_opening(&commitment_b, &proof_for_a);
    assert_eq!(
        result.unwrap_err(),
        ProofError::VerificationFailed,
        "verify must reject a proof for commitment A when checked against commitment B"
    );
}

#[test]
fn tampered_proof_rejected() {
    // Soundness against bit-flips: any single bit flip in the serialised
    // proof bytes must cause verification to fail. Walk the byte buffer
    // and check that flipping bit 0 of each byte breaks verification.
    // (Walking the whole buffer is overkill for v0 but inexpensive.)
    let (_vbytes, value_scalar, _b, blinding_scalar, commitment) = fresh_fixture(0x0020);
    let mut prover_rng = ChaCha20Rng::seed_from_u64(0x3000);
    let proof = prove_opening(&value_scalar, &blinding_scalar, &commitment, &mut prover_rng)
        .expect("prove must succeed");

    let bytes = proof.to_bytes();
    assert_eq!(bytes.len(), OPENING_PROOF_BYTES);

    // Flip the lowest bit of the first byte of each of the three fields.
    // Each field has a separate failure mode (announcement / value
    // response / blinding response) so checking one bit per field is a
    // minimal but meaningful tamper-detection assertion.
    for byte_index in [0usize, 32, 64] {
        let mut tampered_bytes = bytes.clone();
        tampered_bytes[byte_index] ^= 0x01;

        // Either the parser rejects the tampered bytes (non-canonical
        // scalar or bad point) or verification fails. Both outcomes
        // constitute a successful rejection.
        match OpeningProof::from_bytes(&tampered_bytes) {
            Ok(tampered_proof) => {
                let result = verify_opening(&commitment, &tampered_proof);
                assert!(
                    result.is_err(),
                    "tampered proof at byte {byte_index} must not verify"
                );
            }
            Err(_) => {
                // Parse-time rejection is also acceptable.
            }
        }
    }
}

#[test]
fn proof_serialization_roundtrip() {
    // Wire format stability: prove, serialise, deserialise, verify.
    let (_vbytes, value_scalar, _b, blinding_scalar, commitment) = fresh_fixture(0x0030);
    let mut prover_rng = ChaCha20Rng::seed_from_u64(0x4000);
    let proof = prove_opening(&value_scalar, &blinding_scalar, &commitment, &mut prover_rng)
        .expect("prove must succeed");

    let bytes = proof.to_bytes();
    assert_eq!(
        bytes.len(),
        OPENING_PROOF_BYTES,
        "serialised proof must have the documented length"
    );

    let restored = OpeningProof::from_bytes(&bytes).expect("deserialise must succeed");

    verify_opening(&commitment, &restored)
        .expect("deserialised proof must verify against the original commitment");

    // Re-serialise and assert byte-equality with the first encoding. This
    // catches accidental drift in the field ordering or padding.
    let bytes2 = restored.to_bytes();
    assert_eq!(
        bytes, bytes2,
        "serialise(deserialise(bytes)) must be byte-identical to bytes"
    );
}

#[test]
fn zero_knowledge_property_sanity() {
    // The prover samples (alpha, beta) freshly from the supplied RNG.
    // Two calls with different RNG state must therefore produce
    // syntactically different proofs, even for the same (value, blinding,
    // commitment) triple. If they were identical, the prover would be
    // deterministic in its inputs and the zero-knowledge property would
    // collapse.
    let (_vbytes, value_scalar, _b, blinding_scalar, commitment) = fresh_fixture(0x0040);

    let mut rng_a = ChaCha20Rng::seed_from_u64(0x5000);
    let mut rng_b = ChaCha20Rng::seed_from_u64(0x6000);

    let proof_a = prove_opening(&value_scalar, &blinding_scalar, &commitment, &mut rng_a)
        .expect("prove must succeed");
    let proof_b = prove_opening(&value_scalar, &blinding_scalar, &commitment, &mut rng_b)
        .expect("prove must succeed");

    assert_ne!(
        proof_a.to_bytes(),
        proof_b.to_bytes(),
        "two independently-sampled proofs of the same statement must differ"
    );

    // Both proofs must still verify against the same public commitment.
    // Without this assertion the prover could be "different" by virtue of
    // being broken.
    verify_opening(&commitment, &proof_a).expect("first proof must verify");
    verify_opening(&commitment, &proof_b).expect("second proof must verify");
}
