//! Integration tests for the 1-of-3 quorum opening proof.
//!
//! These tests exercise the Cramer-Damgard-Schoenmakers OR-proof that lives
//! in `src/proof.rs` alongside the simple Schnorr opening proof. The five
//! required properties under test are:
//!
//!   1. `quorum_proof_index_0_roundtrips` — completeness for branch 0: a
//!      correctly-formed proof for the first commitment verifies.
//!   2. `quorum_proof_index_1_roundtrips` — completeness for branch 1: a
//!      correctly-formed proof for the second commitment verifies.
//!   3. `quorum_proof_index_2_roundtrips` — completeness for branch 2: a
//!      correctly-formed proof for the third commitment verifies.
//!   4. `quorum_proof_wrong_commitment_rejected` — soundness against
//!      witness misalignment: a proof produced with the wrong blinding
//!      under index 0 must fail verification.
//!   5. `quorum_proof_zero_knowledge_indistinguishability` — index hiding:
//!      a hundred proofs each at index 0 and index 1, taken together,
//!      show no statistically significant per-byte distinguisher in the
//!      first 32 bytes of the wire-encoded proof.
//!
//! All RNGs are seeded `ChaCha20Rng` instances for reproducibility. In
//! production paths, the recommended source is `rand_core::OsRng`. The
//! CDS construction itself does not depend on the RNG being deterministic;
//! seeds are pinned only so a test regression can be re-run bit-for-bit.

use curve25519_dalek::scalar::Scalar;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};

use zkac_v0::commitment::{commit, Blinding, Commitment};
use zkac_v0::proof::{
    prove_quorum_opening, verify_quorum_opening, ProofError, QuorumOpeningProof,
    QUORUM_OPENING_PROOF_BYTES, QUORUM_PROOF_ARITY,
};

/// Produce a single `(value_scalar, blinding_scalar, commitment)` triple
/// from a seeded RNG. Both scalar views are kept so the prover can be
/// invoked with the `Scalar` form while the verifier sees only the
/// commitment.
fn fresh_opening(seed: u64) -> (Scalar, Scalar, Commitment) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let value_scalar = Scalar::random(&mut rng);
    let value_bytes = value_scalar.to_bytes();
    let blinding = Blinding::random(&mut rng);
    let blinding_scalar = Scalar::from_canonical_bytes(*blinding.scalar_bytes())
        .expect("Blinding::random returns a canonical scalar by construction");
    let commitment =
        commit(&value_bytes, &blinding).expect("commit must succeed on canonical inputs");
    (value_scalar, blinding_scalar, commitment)
}

/// Generate three independent commitments and return the opening for the
/// branch identified by `real_index` plus the full `[Commitment; 3]` array.
///
/// The two non-real openings are discarded; the prover only knows the
/// witness for one of the three commitments. This mirrors the protocol
/// reality that the three committed identities have three independent
/// openings, and a single participant holds only their own.
fn quorum_fixture(
    seed: u64,
    real_index: usize,
) -> (Scalar, Scalar, [Commitment; QUORUM_PROOF_ARITY]) {
    let (v0, b0, c0) = fresh_opening(seed.wrapping_mul(7) ^ 0xA1);
    let (v1, b1, c1) = fresh_opening(seed.wrapping_mul(7) ^ 0xA2);
    let (v2, b2, c2) = fresh_opening(seed.wrapping_mul(7) ^ 0xA3);
    let commitments: [Commitment; QUORUM_PROOF_ARITY] = [c0, c1, c2];
    let (real_v, real_b) = match real_index {
        0 => (v0, b0),
        1 => (v1, b1),
        2 => (v2, b2),
        _ => panic!("real_index must be in 0..QUORUM_PROOF_ARITY"),
    };
    (real_v, real_b, commitments)
}

#[test]
fn quorum_proof_index_0_roundtrips() {
    // Completeness for the first branch: the prover knows the opening for
    // commitment 0 only, builds the OR-proof, and the verifier accepts.
    let (value, blinding, commitments) = quorum_fixture(0x0101, 0);
    let mut prover_rng = ChaCha20Rng::seed_from_u64(0x1000);

    let proof = prove_quorum_opening(&value, &blinding, 0, &commitments, &mut prover_rng)
        .expect("prove must succeed for a real opening at index 0");

    verify_quorum_opening(&commitments, &proof)
        .expect("verify must accept a real opening proof for index 0");

    // Cross-check the wire-format invariants for this proof shape.
    let bytes = proof.to_bytes();
    assert_eq!(
        bytes.len(),
        QUORUM_OPENING_PROOF_BYTES,
        "serialised quorum proof must be exactly QUORUM_OPENING_PROOF_BYTES"
    );

    // Round-trip through the wire encoding and re-verify. This catches any
    // accidental drift between the in-memory and serialised layouts.
    let restored = QuorumOpeningProof::from_bytes(&bytes)
        .expect("deserialise must accept a freshly-produced proof");
    verify_quorum_opening(&commitments, &restored)
        .expect("deserialised proof must verify against the same commitments");
}

#[test]
fn quorum_proof_index_1_roundtrips() {
    // Completeness for the middle branch. The middle index is interesting
    // because the prover-side branch loop visits the simulated branches in
    // the order 0, 2 around the real branch at index 1; we want to catch
    // any subtle ordering bug that misroutes a simulated triple into the
    // real slot.
    let (value, blinding, commitments) = quorum_fixture(0x0202, 1);
    let mut prover_rng = ChaCha20Rng::seed_from_u64(0x2000);

    let proof = prove_quorum_opening(&value, &blinding, 1, &commitments, &mut prover_rng)
        .expect("prove must succeed for a real opening at index 1");

    verify_quorum_opening(&commitments, &proof)
        .expect("verify must accept a real opening proof for index 1");

    // Independent re-prove with a different RNG must also verify; this
    // sanity-checks that the prover is not accidentally deterministic on
    // its inputs (which would collapse zero knowledge).
    let mut prover_rng_b = ChaCha20Rng::seed_from_u64(0x2001);
    let proof_b = prove_quorum_opening(&value, &blinding, 1, &commitments, &mut prover_rng_b)
        .expect("prove must succeed for a real opening at index 1 (second attempt)");
    assert_ne!(
        proof.to_bytes(),
        proof_b.to_bytes(),
        "independently-sampled proofs of the same statement must differ"
    );
    verify_quorum_opening(&commitments, &proof_b)
        .expect("the second proof must also verify");
}

#[test]
fn quorum_proof_index_2_roundtrips() {
    // Completeness for the last branch. Distinct from the first-branch
    // case because the prover's "split the challenge across branches" step
    // computes the real challenge as `c_global - c_0 - c_1`; an off-by-one
    // in the sum loop would show up here without showing up at index 0.
    let (value, blinding, commitments) = quorum_fixture(0x0303, 2);
    let mut prover_rng = ChaCha20Rng::seed_from_u64(0x3000);

    let proof = prove_quorum_opening(&value, &blinding, 2, &commitments, &mut prover_rng)
        .expect("prove must succeed for a real opening at index 2");

    verify_quorum_opening(&commitments, &proof)
        .expect("verify must accept a real opening proof for index 2");

    // Verifier must reject if the commitment array is shuffled. Soundness
    // assertion: the proof is bound to the specific tuple of commitments,
    // not to any permutation thereof. Move commitment[2] to position 0 and
    // re-verify: should fail.
    let shuffled: [Commitment; QUORUM_PROOF_ARITY] = [
        commitments[2].clone(),
        commitments[0].clone(),
        commitments[1].clone(),
    ];
    let shuffled_result = verify_quorum_opening(&shuffled, &proof);
    assert_eq!(
        shuffled_result.unwrap_err(),
        ProofError::VerificationFailed,
        "verifier must reject the same proof under a permuted commitment vector"
    );
}

#[test]
fn quorum_proof_wrong_commitment_rejected() {
    // Soundness: the prover claims to know the opening for commitment 0
    // but supplies the wrong blinding. The mismatched witness produces a
    // proof whose real branch fails the per-branch sigma equation, and the
    // verifier returns `VerificationFailed`.
    let (value_real, _correct_blinding, commitments) = quorum_fixture(0x0404, 0);

    // Use an unrelated, random blinding instead of the one that opens
    // `commitments[0]`. The chance of accidentally matching is
    // cryptographically negligible (~ 2^-252).
    let mut rng = ChaCha20Rng::seed_from_u64(0x4000_DEAD);
    let wrong_blinding = Scalar::random(&mut rng);

    let mut prover_rng = ChaCha20Rng::seed_from_u64(0x4000);
    let bad_proof =
        prove_quorum_opening(&value_real, &wrong_blinding, 0, &commitments, &mut prover_rng)
            .expect("prove returns Ok even when the witness is wrong; verify is the gate");

    let result = verify_quorum_opening(&commitments, &bad_proof);
    assert_eq!(
        result.unwrap_err(),
        ProofError::VerificationFailed,
        "verify must reject a quorum proof produced with the wrong blinding"
    );

    // Wire-format sanity: even though the proof does not verify, it must
    // still be a structurally-valid `QUORUM_OPENING_PROOF_BYTES`-long
    // record (the bug must be cryptographic, not structural).
    assert_eq!(bad_proof.to_bytes().len(), QUORUM_OPENING_PROOF_BYTES);
}

/// Compute the chi-square statistic for two byte-distribution samples.
///
/// For each position `j` and each byte value `b` we collect the observed
/// count `o_{j,b}` of proofs where `bytes[j] == b`. Under the null
/// hypothesis that the two samples come from the same distribution the
/// expected count at each `(j, b)` cell in either sample is
/// `(o_a + o_b) / 2`. The Pearson chi-square statistic is the standard
/// sum-of-squared-residuals divided by expectation, summed across the
/// `32 * 256` cells of the two-sample contingency table.
///
/// This is a coarse but standard test for sample-distribution equality;
/// see e.g. Knuth TAOCP vol. 2 section 3.3.1 for the canonical reference.
/// We sum only over cells where the expected count is non-zero, since
/// zero-expectation cells would otherwise inflate the denominator.
fn chi_square_byte_distribution(
    sample_a: &[Vec<u8>],
    sample_b: &[Vec<u8>],
    prefix_len: usize,
) -> f64 {
    let mut chi_sq = 0.0f64;
    for position in 0..prefix_len {
        let mut counts_a = [0u32; 256];
        let mut counts_b = [0u32; 256];
        for bytes in sample_a.iter() {
            counts_a[bytes[position] as usize] += 1;
        }
        for bytes in sample_b.iter() {
            counts_b[bytes[position] as usize] += 1;
        }
        for byte_value in 0..256 {
            let total = counts_a[byte_value] + counts_b[byte_value];
            if total == 0 {
                continue;
            }
            let expected = total as f64 / 2.0;
            let oa = counts_a[byte_value] as f64;
            let ob = counts_b[byte_value] as f64;
            chi_sq += (oa - expected).powi(2) / expected;
            chi_sq += (ob - expected).powi(2) / expected;
        }
    }
    chi_sq
}

#[test]
fn quorum_proof_zero_knowledge_indistinguishability() {
    // Index-hiding property: a proof at real index 0 must be statistically
    // indistinguishable from a proof at real index 1 on the wire. We
    // generate 100 of each and run a coarse chi-square test on the first
    // 32 bytes (the announcement of branch 0). If the construction leaked
    // the index, byte 0 of branch-0's announcement would be different
    // when index 0 is real (honest announcement) versus when index 1 is
    // real (simulated announcement). Under correct CDS, both branches
    // produce wire-indistinguishable bytes and the chi-square statistic
    // should fall well under a generous critical value.
    //
    // Sample size and threshold: 100 proofs per class is small enough to
    // run fast but large enough that even modest bias would produce a
    // visible chi-square. Across 32 positions x 256 byte values, the
    // contingency table has 32 * 256 = 8192 cells; the standard upper
    // critical value for chi-square at very high confidence with that
    // many degrees of freedom is dominated by the asymptotic mean
    // (df = 32 * 255 = 8160 expected under H0). We accept anything under
    // 12000 as "no bias detected" — a margin of roughly 50% above the
    // expected mean, well below any reasonable upper-tail critical value
    // for the relevant df.
    const SAMPLES_PER_CLASS: usize = 100;
    const PREFIX_LEN: usize = 32;
    const CHI_SQ_BUDGET: f64 = 12_000.0;

    // Use the same commitment vector for both classes so that the only
    // varying input across the two samples is the real index. This
    // eliminates extraneous variance from differing commitment bytes.
    let (value_0, blinding_0, commitments) = quorum_fixture(0x5000, 0);
    let (value_1, blinding_1, _commitments_other) = quorum_fixture(0x5000, 1);

    // Seed two independent RNG streams. Distinct seeds avoid any
    // coincidental correlation across the two classes.
    let mut rng_zero = ChaCha20Rng::seed_from_u64(0x5001);
    let mut rng_one = ChaCha20Rng::seed_from_u64(0x5002);

    let mut sample_zero: Vec<Vec<u8>> = Vec::with_capacity(SAMPLES_PER_CLASS);
    let mut sample_one: Vec<Vec<u8>> = Vec::with_capacity(SAMPLES_PER_CLASS);

    for _ in 0..SAMPLES_PER_CLASS {
        // Fork a fresh sub-seed for each proof so that the per-proof RNG
        // randomness is independent of the previous proof's state. We pull
        // 16 bytes from the master ChaCha stream and seed a fresh
        // ChaCha20Rng from them.
        let mut seed_bytes = [0u8; 32];
        rng_zero.fill_bytes(&mut seed_bytes);
        let prover_rng = ChaCha20Rng::from_seed(seed_bytes);
        let proof = prove_quorum_opening(&value_0, &blinding_0, 0, &commitments, prover_rng)
            .expect("prove must succeed at index 0");
        verify_quorum_opening(&commitments, &proof)
            .expect("every honest proof must verify");
        sample_zero.push(proof.to_bytes());

        let mut seed_bytes = [0u8; 32];
        rng_one.fill_bytes(&mut seed_bytes);
        let prover_rng = ChaCha20Rng::from_seed(seed_bytes);
        let proof = prove_quorum_opening(&value_1, &blinding_1, 1, &commitments, prover_rng)
            .expect("prove must succeed at index 1");
        verify_quorum_opening(&commitments, &proof)
            .expect("every honest proof must verify");
        sample_one.push(proof.to_bytes());
    }

    let chi_sq = chi_square_byte_distribution(&sample_zero, &sample_one, PREFIX_LEN);
    assert!(
        chi_sq.is_finite(),
        "chi-square statistic must be a finite number, got {chi_sq}"
    );
    assert!(
        chi_sq < CHI_SQ_BUDGET,
        "chi-square {chi_sq} exceeded the indistinguishability budget {CHI_SQ_BUDGET}; \
         this would indicate a wire-format index leak"
    );
}
