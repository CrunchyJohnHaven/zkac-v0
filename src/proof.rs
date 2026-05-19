//! Zero-knowledge proofs over Pedersen commitments.
//!
//! Parent spec component: `PROTOCOL_V0.md` Component 3 (Proof layer).
//! Primitive selection: see `PRIMITIVE_PICKS.md` section 3. The repository
//! pins `halo2_proofs` 0.3.2 as the transparent-setup PLONK line of record
//! for v1 expansion to richer relations; the v0 minimum-viable proof layer
//! lives in this module and supplies **two** Fiat-Shamir-transformed
//! sigma-protocol relations over the primitives already in the crate. The
//! `halo2_proofs` dependency stays pinned for v1; the bare sigma-protocol
//! arguments below are sufficient for v0 and avoid the substantial
//! halo2_proofs circuit-building boilerplate.
//!
//! ## The two v0 relations
//!
//! **Relation 1 (simple opening proof):** "I know an opening
//! `(value, blinding)` of a single publicly-known Pedersen commitment `C`."
//! Implemented by `prove_opening` / `verify_opening` with the
//! `OpeningProof` wire object.
//!
//! **Relation 2 (quorum opening proof):** "I know an opening of *one of*
//! three publicly-known Pedersen commitments `(C_0, C_1, C_2)`, without
//! revealing which one." This is a 1-of-3 set-membership argument: the
//! cryptographic shape of "this signature came from a quorum of committed
//! participants". Implemented by `prove_quorum_opening` /
//! `verify_quorum_opening` with the `QuorumOpeningProof` wire object.
//!
//! ## Construction summaries
//!
//! Both relations use the same Pedersen group: Ristretto255 with the standard
//! basepoint `g` and the nothing-up-my-sleeve second generator `h` derived
//! via `RistrettoPoint::hash_from_bytes::<Sha512>` over the constant
//! `commitment::PEDERSEN_H_GENERATOR_LABEL`. Both relations are
//! Fiat-Shamir-transformed via SHA-512 used as a hash-to-scalar through
//! `Scalar::from_bytes_mod_order_wide`.
//!
//! ### Relation 1 — Schnorr-style sigma protocol
//!
//! 1. Prover samples random scalars `(alpha, beta)` and computes the
//!    announcement `T = alpha * g + beta * h`.
//! 2. The challenge is `c = H(domain_label || g || h || C || T)` reduced
//!    mod `l` (the Ristretto255 group order).
//! 3. Prover computes the responses `z_v = alpha + c * v` and
//!    `z_r = beta + c * r` (all arithmetic mod `l`).
//! 4. Verifier checks `z_v * g + z_r * h == T + c * C`.
//!
//! **Why this is sufficient for v0:** Completeness follows from
//! `z_v * g + z_r * h = (alpha + c*v) * g + (beta + c*r) * h
//!  = T + c * (v * g + r * h) = T + c * C`. Knowledge soundness follows from
//! the standard sigma-protocol extractor (rewind on two different challenges
//! with the same announcement). Honest-verifier zero knowledge follows from
//! the uniform sampling of `(alpha, beta)`; the simulator picks
//! `(z_v, z_r)` uniformly, picks `c` uniformly, and sets
//! `T = z_v * g + z_r * h - c * C`. Fiat-Shamir preserves all three
//! properties in the random-oracle model on SHA-512.
//!
//! ### Relation 2 — Cramer-Damgard-Schoenmakers 1-of-3 OR-proof
//!
//! Construction follows Cramer, Damgard, and Schoenmakers,
//! *Proofs of Partial Knowledge and Simplified Design of Witness Hiding
//! Protocols*, CRYPTO 1994. The prover knows an opening `(v, r)` for
//! exactly one commitment `C_k` out of `(C_0, C_1, C_2)` and proves
//! membership without revealing `k`:
//!
//! 1. For each non-real branch `i != k`: sample uniformly random simulated
//!    `(c_i, z_v_i, z_r_i)` and compute the simulated announcement
//!    `T_i = z_v_i * g + z_r_i * h - c_i * C_i`. This is the standard
//!    HVZK simulator from Relation 1 run "backwards".
//! 2. For the real branch `i = k`: sample random `(alpha, beta)` and
//!    compute the honest announcement `T_k = alpha * g + beta * h`.
//! 3. Compute the global Fiat-Shamir challenge
//!    `c = H(domain_label || g || h || C_0 || C_1 || C_2 ||
//!           T_0 || T_1 || T_2)` mod `l`.
//! 4. Derive the real challenge as `c_k = c - sum_{i != k} c_i` mod `l`.
//! 5. Compute the real responses `z_v_k = alpha + c_k * v`,
//!    `z_r_k = beta + c_k * r`.
//! 6. Output `(T_0, T_1, T_2, c_0, c_1, c_2, z_v_0..2, z_r_0..2)`.
//!
//! Verifier: recompute `c` from the same hash input, check
//! `c == c_0 + c_1 + c_2` mod `l`, and for each `i` check
//! `z_v_i * g + z_r_i * h == T_i + c_i * C_i`.
//!
//! **Why this hides the index.** The simulated branches are
//! statistically indistinguishable from the real branch because both have
//! the same joint distribution `(T, c, z_v, z_r)` over the simulator's
//! randomness; the only thing that distinguishes the real branch is which
//! challenge `c_k` is *derived* from the others, and `c_k` has the same
//! uniform distribution as any other `c_i` because the simulated `c_i`'s
//! are sampled uniformly and the Fiat-Shamir `c` is uniform under the
//! random-oracle model. Soundness: any prover that produces a verifying
//! quorum proof must be able to answer the global challenge `c` as a sum
//! of branch challenges `c_0 + c_1 + c_2`, and the standard CDS extractor
//! rewinds two of the three branches to recover one opening — so at least
//! one opening must be known.
//!
//! ## Future migration
//!
//! `halo2_proofs` 0.3.2 stays pinned in `Cargo.toml`. The v1 proof layer
//! will wrap both v0 relations in a halo2 circuit and extend the statement
//! to "this transition matches the public protocol commitment" per
//! `PROTOCOL_V0.md` Component 3. The byte-level wire formats defined by
//! `OpeningProof::to_bytes` and `QuorumOpeningProof::to_bytes` are
//! unstable and will change at the v0-to-v1 migration boundary.

use core::fmt;

use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;

use crate::commitment::{Commitment, PEDERSEN_H_GENERATOR_LABEL};

/// Domain-separation label folded into the Fiat-Shamir hash input. Pinning
/// this label up front ensures that a proof produced for the v0 opening
/// relation cannot be replayed against a different relation that happens to
/// reuse the same wire format. Any change to this label changes the
/// protocol and must be coordinated with the parent specification.
pub const PROOF_FS_DOMAIN_LABEL: &[u8] = b"ZKAC_v0_OPENING_PROOF_FIAT_SHAMIR_v1";

/// Total serialized length of an `OpeningProof`: three 32-byte fields.
pub const OPENING_PROOF_BYTES: usize = 32 + 32 + 32;

/// A Schnorr-style zero-knowledge proof of knowledge of a Pedersen
/// commitment opening.
///
/// Wire format (96 bytes total):
///
/// - bytes 0..32: announcement `T` as a compressed-Ristretto point.
/// - bytes 32..64: response scalar `z_v` (canonical little-endian).
/// - bytes 64..96: response scalar `z_r` (canonical little-endian).
///
/// The internal fields are kept private so the wire format is the only
/// stable surface. Construct via `prove_opening`; serialise via `to_bytes`.
#[derive(Clone)]
pub struct OpeningProof {
    /// Announcement point `T = alpha * g + beta * h`, stored in compressed
    /// Ristretto encoding.
    announcement: [u8; 32],
    /// Response scalar `z_v = alpha + c * value` in canonical encoding.
    response_value: [u8; 32],
    /// Response scalar `z_r = beta + c * blinding` in canonical encoding.
    response_blinding: [u8; 32],
}

impl OpeningProof {
    /// Serialise the proof to its 96-byte canonical wire encoding.
    ///
    /// The encoding is the concatenation of the announcement
    /// (compressed-Ristretto, 32 bytes) and the two response scalars
    /// (canonical 32-byte little-endian). The output length is exactly
    /// `OPENING_PROOF_BYTES`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(OPENING_PROOF_BYTES);
        out.extend_from_slice(&self.announcement);
        out.extend_from_slice(&self.response_value);
        out.extend_from_slice(&self.response_blinding);
        out
    }

    /// Parse an `OpeningProof` from its 96-byte canonical wire encoding.
    ///
    /// Validates the length and that both response scalars are canonical
    /// encodings of elements of `Z/lZ`. The announcement point is parsed
    /// at verification time, not here, because a malformed announcement
    /// produces a verification failure rather than a parse failure (the
    /// proof is structurally well-formed but invalid).
    ///
    /// # Errors
    ///
    /// - `ProofError::InvalidLength` if `bytes.len() != OPENING_PROOF_BYTES`.
    /// - `ProofError::InvalidResponseScalar` if either response scalar is
    ///   not a canonical encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProofError> {
        if bytes.len() != OPENING_PROOF_BYTES {
            return Err(ProofError::InvalidLength {
                expected: OPENING_PROOF_BYTES,
                got: bytes.len(),
            });
        }
        let mut announcement = [0u8; 32];
        let mut response_value = [0u8; 32];
        let mut response_blinding = [0u8; 32];
        announcement.copy_from_slice(&bytes[0..32]);
        response_value.copy_from_slice(&bytes[32..64]);
        response_blinding.copy_from_slice(&bytes[64..96]);

        // Validate that the response scalars are canonical. The
        // announcement is left as raw bytes here; its point validity is
        // checked during verification.
        if Option::<Scalar>::from(Scalar::from_canonical_bytes(response_value)).is_none() {
            return Err(ProofError::InvalidResponseScalar);
        }
        if Option::<Scalar>::from(Scalar::from_canonical_bytes(response_blinding)).is_none() {
            return Err(ProofError::InvalidResponseScalar);
        }

        Ok(Self {
            announcement,
            response_value,
            response_blinding,
        })
    }
}

impl fmt::Debug for OpeningProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The proof is public material once produced, but the byte
        // representation is the only stable surface so render it as hex
        // rather than struct fields.
        f.debug_struct("OpeningProof")
            .field("bytes_hex", &hex::encode(self.to_bytes()))
            .finish()
    }
}

/// Errors returned by the proof module.
#[derive(Debug, PartialEq, Eq)]
pub enum ProofError {
    /// The supplied byte buffer was the wrong length for an `OpeningProof`.
    InvalidLength {
        /// Expected length in bytes (always `OPENING_PROOF_BYTES`).
        expected: usize,
        /// Actual length of the supplied buffer.
        got: usize,
    },
    /// A response scalar in the proof was not a canonical encoding.
    InvalidResponseScalar,
    /// The announcement point in the proof did not decode as a valid
    /// Ristretto255 point.
    InvalidAnnouncementPoint,
    /// The commitment did not decode as a valid Ristretto255 point.
    InvalidCommitmentPoint,
    /// Verification failed: the proof does not correspond to a valid
    /// opening of the supplied commitment.
    VerificationFailed,
    /// The supplied real-commitment index is outside the arity of the
    /// quorum proof. Returned only by `prove_quorum_opening`.
    IndexOutOfRange {
        /// The out-of-range index supplied by the caller.
        index: usize,
        /// The arity (`QUORUM_PROOF_ARITY`) the proof is parameterised
        /// over.
        arity: usize,
    },
}

impl fmt::Display for ProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProofError::InvalidLength { expected, got } => {
                write!(f, "invalid proof length: expected {expected}, got {got}")
            }
            ProofError::InvalidResponseScalar => f.write_str("invalid response scalar"),
            ProofError::InvalidAnnouncementPoint => f.write_str("invalid announcement point"),
            ProofError::InvalidCommitmentPoint => f.write_str("invalid commitment point"),
            ProofError::VerificationFailed => f.write_str("proof verification failed"),
            ProofError::IndexOutOfRange { index, arity } => write!(
                f,
                "real commitment index {index} is out of range for arity {arity}"
            ),
        }
    }
}

impl core::error::Error for ProofError {}

/// Derive the second Pedersen generator `h` by the same nothing-up-my-sleeve
/// construction used by `commitment::pedersen_h_generator`. Kept in-module
/// because the commitment module's helper is private; the construction is
/// pinned by the public constant `PEDERSEN_H_GENERATOR_LABEL` so any
/// regression that desyncs the two derivations would be caught by the
/// `prove_then_verify_roundtrips` test.
fn pedersen_h_generator() -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(PEDERSEN_H_GENERATOR_LABEL)
}

/// Compute the Fiat-Shamir challenge scalar.
///
/// The challenge binds the prover to the announcement and the commitment
/// being opened. The hash input is the concatenation of:
///
/// 1. `PROOF_FS_DOMAIN_LABEL` (relation-specific domain separation).
/// 2. Compressed-Ristretto encoding of `g` (the standard basepoint, 32 B).
/// 3. Compressed-Ristretto encoding of `h` (the NUMS second generator, 32 B).
/// 4. Compressed-Ristretto encoding of `C` (the commitment, 32 B).
/// 5. Compressed-Ristretto encoding of `T` (the announcement, 32 B).
///
/// The output is `Scalar::hash_from_bytes::<Sha512>` over this input, which
/// reduces a 64-byte SHA-512 digest mod the Ristretto255 group order. The
/// result is a scalar uniformly distributed in `Z/lZ` under the random-
/// oracle model on SHA-512.
fn fiat_shamir_challenge(commitment_bytes: &[u8; 32], announcement_bytes: &[u8; 32]) -> Scalar {
    let g = RISTRETTO_BASEPOINT_POINT;
    let h = pedersen_h_generator();
    let g_bytes = g.compress().to_bytes();
    let h_bytes = h.compress().to_bytes();

    // Concatenate the domain label and the four 32-byte field elements.
    // SHA-512 of this concatenation feeds `Scalar::hash_from_bytes`. The
    // intermediate buffer is short (length-bounded by the fixed schema) so
    // allocation here is acceptable.
    let mut hasher = Sha512::new();
    hasher.update(PROOF_FS_DOMAIN_LABEL);
    hasher.update(g_bytes);
    hasher.update(h_bytes);
    hasher.update(commitment_bytes);
    hasher.update(announcement_bytes);
    let digest = hasher.finalize();

    // Convert the 64-byte digest into a scalar via wide-reduction mod `l`.
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&digest);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Produce a Fiat-Shamir-transformed Schnorr proof of knowledge of a
/// Pedersen commitment opening.
///
/// The caller must supply the `(value, blinding)` opening that produced
/// `commitment` and a cryptographic RNG. The RNG is consumed once to sample
/// the proof randomness `(alpha, beta)`.
///
/// # Determinism
///
/// This function is **not** deterministic in `(value, blinding, commitment)`.
/// Each call samples fresh `(alpha, beta)` from the supplied RNG, so two
/// proofs produced for the same inputs differ. This is required for the
/// zero-knowledge property; a deterministic prover would leak the witness
/// across runs that share the announcement.
///
/// # Errors
///
/// - `ProofError::InvalidCommitmentPoint` if `commitment` does not decode as
///   a valid Ristretto255 point. (The `Commitment` type is constructed only
///   via `commitment::commit`, which always produces canonical encodings,
///   so this error is unreachable for any commitment obtained from the
///   commitment module's public API; it remains for defense-in-depth
///   against malformed bytes from foreign sources.)
///
/// # Security
///
/// - The RNG must be cryptographically secure. The `CryptoRng` bound is the
///   type-level promise. In production, use `rand_core::OsRng`; for tests,
///   a securely seeded `ChaCha20Rng` is acceptable.
/// - Never reuse the same `(alpha, beta)` across two proofs. Repeating
///   them under different commitments leaks the witness via two equations
///   in two unknowns.
/// - The proof's wire format is the public surface; the prover may publish
///   it freely.
pub fn prove_opening<R: RngCore + CryptoRng>(
    value: &Scalar,
    blinding: &Scalar,
    commitment: &Commitment,
    mut rng: R,
) -> Result<OpeningProof, ProofError> {
    // Decode the commitment point. This is the only step that can fail on a
    // well-formed call; commitments produced by `commitment::commit` are
    // always canonical, so the failure path is defensive.
    let commitment_compressed = CompressedRistretto(*commitment.as_bytes());
    let _commitment_point = commitment_compressed
        .decompress()
        .ok_or(ProofError::InvalidCommitmentPoint)?;

    let g = RISTRETTO_BASEPOINT_POINT;
    let h = pedersen_h_generator();

    // Sample announcement randomness. `Scalar::random` produces a uniform
    // scalar mod `l` and stores its canonical encoding.
    let alpha = Scalar::random(&mut rng);
    let beta = Scalar::random(&mut rng);

    // Compute the announcement T = alpha*g + beta*h.
    let announcement_point: RistrettoPoint = alpha * g + beta * h;
    let announcement_bytes = announcement_point.compress().to_bytes();

    // Fiat-Shamir challenge over (label, g, h, C, T).
    let challenge = fiat_shamir_challenge(commitment.as_bytes(), &announcement_bytes);

    // Responses: z_v = alpha + c*value, z_r = beta + c*blinding.
    let response_value = alpha + challenge * value;
    let response_blinding = beta + challenge * blinding;

    Ok(OpeningProof {
        announcement: announcement_bytes,
        response_value: response_value.to_bytes(),
        response_blinding: response_blinding.to_bytes(),
    })
}

/// Verify a Schnorr-style opening proof against a public commitment.
///
/// Recomputes the Fiat-Shamir challenge `c` from the commitment bytes and
/// the proof's announcement, then checks the algebraic identity
/// `z_v * g + z_r * h == T + c * C`. Returns `Ok(())` on success and a
/// specific `ProofError` variant otherwise.
///
/// # Errors
///
/// - `ProofError::InvalidCommitmentPoint` if `commitment` does not decode.
/// - `ProofError::InvalidAnnouncementPoint` if the proof's announcement
///   bytes do not decode as a valid Ristretto255 point.
/// - `ProofError::InvalidResponseScalar` if either response scalar in the
///   proof is non-canonical. (Already enforced by `OpeningProof::from_bytes`
///   for proofs deserialised from the wire; the check is repeated here for
///   proofs constructed via in-memory paths.)
/// - `ProofError::VerificationFailed` if the algebraic identity does not
///   hold. This is the cryptographically meaningful failure: the prover did
///   not supply a valid opening proof.
pub fn verify_opening(commitment: &Commitment, proof: &OpeningProof) -> Result<(), ProofError> {
    // Decode the commitment point.
    let commitment_point = CompressedRistretto(*commitment.as_bytes())
        .decompress()
        .ok_or(ProofError::InvalidCommitmentPoint)?;

    // Decode the announcement point. A malformed announcement (e.g. from a
    // tampered proof) surfaces here.
    let announcement_point = CompressedRistretto(proof.announcement)
        .decompress()
        .ok_or(ProofError::InvalidAnnouncementPoint)?;

    // Decode the response scalars. Non-canonical encodings are rejected;
    // accepting them would admit malleability where multiple bit patterns
    // verify for the same opening.
    let response_value: Scalar = Option::from(Scalar::from_canonical_bytes(proof.response_value))
        .ok_or(ProofError::InvalidResponseScalar)?;
    let response_blinding: Scalar =
        Option::from(Scalar::from_canonical_bytes(proof.response_blinding))
            .ok_or(ProofError::InvalidResponseScalar)?;

    // Recompute the challenge using the exact same hash input as the prover.
    let challenge = fiat_shamir_challenge(commitment.as_bytes(), &proof.announcement);

    // Verify z_v*g + z_r*h == T + c*C.
    let g = RISTRETTO_BASEPOINT_POINT;
    let h = pedersen_h_generator();
    let lhs: RistrettoPoint = response_value * g + response_blinding * h;
    let rhs: RistrettoPoint = announcement_point + challenge * commitment_point;

    // Use compressed encodings for the equality check so that the
    // comparison is byte-level and constant-time-friendly. Ristretto's
    // canonical compressed encoding is unique per point, so byte equality is
    // a sufficient and necessary condition for point equality.
    let lhs_bytes = lhs.compress().to_bytes();
    let rhs_bytes = rhs.compress().to_bytes();
    if bool::from(lhs_bytes.ct_eq(&rhs_bytes)) {
        Ok(())
    } else {
        Err(ProofError::VerificationFailed)
    }
}

// ---------------------------------------------------------------------------
// Quorum opening proof: Cramer-Damgard-Schoenmakers 1-of-3 OR-proof.
// ---------------------------------------------------------------------------

/// The arity of the quorum opening proof. Pinned to three because the v0
/// protocol commits exactly three participant identities; the parent
/// specification's "this signature came from a quorum of committed
/// participants" relation is therefore a 1-of-3 disjunction. Lifting the
/// arity to a general `N` is a v1 generalisation and would require a
/// vector-shaped wire format.
pub const QUORUM_PROOF_ARITY: usize = 3;

/// Total serialized length of a `QuorumOpeningProof`: for each of the
/// `QUORUM_PROOF_ARITY` branches we emit an announcement point (32 B), a
/// branch challenge (32 B), and the two response scalars `z_v_i, z_r_i`
/// (32 B each). That is four 32-byte fields per branch and three branches,
/// for a total of `4 * 32 * 3 = 384` bytes. The task summary's "~9 * 32"
/// counted the three Schnorr-tuple triples (T, z_v, z_r) only; the three
/// per-branch challenge scalars are emitted alongside them, bringing the
/// canonical wire length to twelve 32-byte fields.
pub const QUORUM_OPENING_PROOF_BYTES: usize = QUORUM_PROOF_ARITY * (32 + 32 + 32 + 32);

/// Domain-separation label for the quorum opening proof's Fiat-Shamir
/// transform.
///
/// Distinct from `PROOF_FS_DOMAIN_LABEL` so that a `QuorumOpeningProof`
/// cannot be replayed under the simple-opening relation and vice versa.
/// Any change to this label changes the protocol and must be coordinated
/// with the parent specification.
pub const QUORUM_PROOF_FS_DOMAIN_LABEL: &[u8] =
    b"ZKAC_v0_QUORUM_OPENING_PROOF_FIAT_SHAMIR_v1";

/// A 1-of-3 OR-proof of knowledge of a Pedersen commitment opening among
/// three publicly-known commitments.
///
/// The prover knows an opening to exactly one of `(C_0, C_1, C_2)` and
/// convinces the verifier of that fact without revealing which commitment
/// was opened. Construction follows Cramer-Damgard-Schoenmakers 1994;
/// see the module-level documentation for the full protocol.
///
/// ## Wire format
///
/// The proof serialises to exactly `QUORUM_OPENING_PROOF_BYTES` (384) bytes,
/// laid out as three contiguous per-branch records of 128 bytes each:
///
/// - For each branch `i` in `0..QUORUM_PROOF_ARITY`, in order:
///   - bytes `i*128 + 0  ..i*128 + 32 `: announcement `T_i` (compressed
///     Ristretto).
///   - bytes `i*128 + 32 ..i*128 + 64 `: branch challenge `c_i` (canonical
///     scalar).
///   - bytes `i*128 + 64 ..i*128 + 96 `: response `z_v_i` (canonical
///     scalar).
///   - bytes `i*128 + 96 ..i*128 + 128`: response `z_r_i` (canonical
///     scalar).
///
/// The fields are kept private so that the wire format is the only stable
/// surface. Construct via `prove_quorum_opening`; serialise via `to_bytes`.
#[derive(Clone)]
pub struct QuorumOpeningProof {
    /// Per-branch announcements, in compressed-Ristretto encoding.
    announcements: [[u8; 32]; QUORUM_PROOF_ARITY],
    /// Per-branch challenge scalars, in canonical encoding.
    challenges: [[u8; 32]; QUORUM_PROOF_ARITY],
    /// Per-branch value responses `z_v_i`, in canonical encoding.
    response_values: [[u8; 32]; QUORUM_PROOF_ARITY],
    /// Per-branch blinding responses `z_r_i`, in canonical encoding.
    response_blindings: [[u8; 32]; QUORUM_PROOF_ARITY],
}

impl QuorumOpeningProof {
    /// Serialise the proof to its canonical `QUORUM_OPENING_PROOF_BYTES`
    /// wire encoding.
    ///
    /// The layout matches the documented wire format on the struct: for
    /// each branch `i`, emit `T_i || c_i || z_v_i || z_r_i`, concatenated
    /// across all branches.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(QUORUM_OPENING_PROOF_BYTES);
        for i in 0..QUORUM_PROOF_ARITY {
            out.extend_from_slice(&self.announcements[i]);
            out.extend_from_slice(&self.challenges[i]);
            out.extend_from_slice(&self.response_values[i]);
            out.extend_from_slice(&self.response_blindings[i]);
        }
        out
    }

    /// Parse a `QuorumOpeningProof` from its canonical wire encoding.
    ///
    /// Validates the total length and that every branch's challenge and
    /// response scalars are canonical encodings of elements of `Z/lZ`.
    /// Announcement points are parsed at verification time, not here,
    /// because a malformed announcement produces a verification failure
    /// rather than a parse failure (the proof is structurally well-formed
    /// but invalid).
    ///
    /// # Errors
    ///
    /// - `ProofError::InvalidLength` if
    ///   `bytes.len() != QUORUM_OPENING_PROOF_BYTES`.
    /// - `ProofError::InvalidResponseScalar` if any branch challenge or
    ///   response scalar is not a canonical encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProofError> {
        if bytes.len() != QUORUM_OPENING_PROOF_BYTES {
            return Err(ProofError::InvalidLength {
                expected: QUORUM_OPENING_PROOF_BYTES,
                got: bytes.len(),
            });
        }
        let mut announcements = [[0u8; 32]; QUORUM_PROOF_ARITY];
        let mut challenges = [[0u8; 32]; QUORUM_PROOF_ARITY];
        let mut response_values = [[0u8; 32]; QUORUM_PROOF_ARITY];
        let mut response_blindings = [[0u8; 32]; QUORUM_PROOF_ARITY];
        for i in 0..QUORUM_PROOF_ARITY {
            let base = i * 128;
            announcements[i].copy_from_slice(&bytes[base..base + 32]);
            challenges[i].copy_from_slice(&bytes[base + 32..base + 64]);
            response_values[i].copy_from_slice(&bytes[base + 64..base + 96]);
            response_blindings[i].copy_from_slice(&bytes[base + 96..base + 128]);

            // Canonicality of every scalar in the proof. Non-canonical
            // scalars are rejected; accepting them would admit malleability
            // where multiple bit patterns verify for the same statement.
            if Option::<Scalar>::from(Scalar::from_canonical_bytes(challenges[i])).is_none() {
                return Err(ProofError::InvalidResponseScalar);
            }
            if Option::<Scalar>::from(Scalar::from_canonical_bytes(response_values[i])).is_none()
            {
                return Err(ProofError::InvalidResponseScalar);
            }
            if Option::<Scalar>::from(Scalar::from_canonical_bytes(response_blindings[i]))
                .is_none()
            {
                return Err(ProofError::InvalidResponseScalar);
            }
        }
        Ok(Self {
            announcements,
            challenges,
            response_values,
            response_blindings,
        })
    }
}

impl fmt::Debug for QuorumOpeningProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The proof is public material once produced, but the byte
        // representation is the only stable surface so render it as hex.
        f.debug_struct("QuorumOpeningProof")
            .field("bytes_hex", &hex::encode(self.to_bytes()))
            .finish()
    }
}

/// Compute the global Fiat-Shamir challenge for the quorum opening
/// proof.
///
/// Binds the prover to the three public commitments and all three
/// announcements. The hash input is the concatenation of:
///
/// 1. `QUORUM_PROOF_FS_DOMAIN_LABEL` (relation-specific separation).
/// 2. Compressed-Ristretto encoding of `g` (the standard basepoint, 32 B).
/// 3. Compressed-Ristretto encoding of `h` (the NUMS second generator,
///    32 B).
/// 4. Compressed-Ristretto encodings of `C_0`, `C_1`, `C_2` (32 B each).
/// 5. Compressed-Ristretto encodings of `T_0`, `T_1`, `T_2` (32 B each).
///
/// The output is `Scalar::from_bytes_mod_order_wide` over the 64-byte
/// SHA-512 digest of the concatenation, which yields a scalar uniformly
/// distributed in `Z/lZ` under the random-oracle model on SHA-512.
fn quorum_fiat_shamir_challenge(
    commitments: &[Commitment; QUORUM_PROOF_ARITY],
    announcements: &[[u8; 32]; QUORUM_PROOF_ARITY],
) -> Scalar {
    let g = RISTRETTO_BASEPOINT_POINT;
    let h = pedersen_h_generator();
    let g_bytes = g.compress().to_bytes();
    let h_bytes = h.compress().to_bytes();

    let mut hasher = Sha512::new();
    hasher.update(QUORUM_PROOF_FS_DOMAIN_LABEL);
    hasher.update(g_bytes);
    hasher.update(h_bytes);
    for c in commitments.iter() {
        hasher.update(c.as_bytes());
    }
    for t in announcements.iter() {
        hasher.update(t);
    }
    let digest = hasher.finalize();

    let mut wide = [0u8; 64];
    wide.copy_from_slice(&digest);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Produce a Fiat-Shamir-transformed 1-of-3 OR-proof of knowledge of one
/// opening among three publicly-known Pedersen commitments.
///
/// The prover supplies the *real* opening `(committed_value,
/// committed_blinding)` and the index `real_commitment_index` of the
/// commitment it opens. The verifier learns only that the prover knows an
/// opening to *one* of the three commitments; the index is hidden.
///
/// Construction: Cramer, Damgard, and Schoenmakers, *Proofs of Partial
/// Knowledge and Simplified Design of Witness Hiding Protocols*, CRYPTO
/// 1994. See the module documentation for the explicit step-by-step.
///
/// # Determinism
///
/// This function is **not** deterministic in its inputs. Each call samples
/// fresh announcement randomness for the real branch and fresh simulated
/// `(c_i, z_v_i, z_r_i)` for the two simulated branches, so two proofs
/// produced for the same `(value, blinding, index, commitments)` differ on
/// the wire. This is required for both the zero-knowledge and the
/// index-hiding properties; a deterministic prover would leak the witness
/// or the index across runs that share announcements.
///
/// # Errors
///
/// - `ProofError::IndexOutOfRange` if
///   `real_commitment_index >= QUORUM_PROOF_ARITY`. (The caller passes a
///   `usize`, not a typed index, so this is a defensive bounds check.)
/// - `ProofError::InvalidCommitmentPoint` if any of `commitments` does
///   not decode as a valid Ristretto255 point. As with the simple
///   opening proof, this is unreachable for any commitment obtained from
///   `commitment::commit` and remains for defense-in-depth.
///
/// # Security
///
/// - The RNG must be cryptographically secure (`CryptoRng` bound). In
///   production, use `rand_core::OsRng`; for tests, a securely seeded
///   `ChaCha20Rng` is acceptable. The same RNG cannot be reused with the
///   same inputs across two calls without breaking zero knowledge.
/// - Never reuse a simulated `(c_i, z_v_i, z_r_i)` triple across two
///   proofs. Both relations are sensitive to nonce reuse in the standard
///   sigma-protocol sense.
/// - The branch index is the secret. The function reads it as a plain
///   `usize`; downstream callers that handle the index alongside other
///   secret material must ensure it is not leaked via timing or logs.
pub fn prove_quorum_opening<R: RngCore + CryptoRng>(
    committed_value: &Scalar,
    committed_blinding: &Scalar,
    real_commitment_index: usize,
    commitments: &[Commitment; QUORUM_PROOF_ARITY],
    mut rng: R,
) -> Result<QuorumOpeningProof, ProofError> {
    if real_commitment_index >= QUORUM_PROOF_ARITY {
        return Err(ProofError::IndexOutOfRange {
            index: real_commitment_index,
            arity: QUORUM_PROOF_ARITY,
        });
    }

    // Decode every commitment point up front. A malformed commitment from a
    // foreign source surfaces here rather than mid-protocol.
    let mut commitment_points: [Option<RistrettoPoint>; QUORUM_PROOF_ARITY] =
        [None, None, None];
    for (i, c) in commitments.iter().enumerate() {
        let point = CompressedRistretto(*c.as_bytes())
            .decompress()
            .ok_or(ProofError::InvalidCommitmentPoint)?;
        commitment_points[i] = Some(point);
    }

    let g = RISTRETTO_BASEPOINT_POINT;
    let h = pedersen_h_generator();

    // Pre-allocate per-branch wire fields.
    let mut announcements = [[0u8; 32]; QUORUM_PROOF_ARITY];
    let mut challenges = [[0u8; 32]; QUORUM_PROOF_ARITY];
    let mut response_values = [[0u8; 32]; QUORUM_PROOF_ARITY];
    let mut response_blindings = [[0u8; 32]; QUORUM_PROOF_ARITY];

    // Step 1: simulate the two non-real branches. For each `i !=
    // real_commitment_index`, sample a uniform fake challenge `c_i` and a
    // uniform fake response pair `(z_v_i, z_r_i)`, then compute the
    // backwards announcement `T_i = z_v_i * g + z_r_i * h - c_i * C_i`.
    //
    // This is the HVZK simulator for the simple opening relation run in
    // reverse; the triple `(T_i, c_i, z_v_i, z_r_i)` it produces has
    // exactly the same joint distribution as an honestly-generated triple
    // would, so a verifier cannot distinguish simulated from real branches.
    for i in 0..QUORUM_PROOF_ARITY {
        if i == real_commitment_index {
            continue;
        }
        let fake_challenge = Scalar::random(&mut rng);
        let fake_z_v = Scalar::random(&mut rng);
        let fake_z_r = Scalar::random(&mut rng);

        let commitment_point = commitment_points[i]
            .expect("decoded above; the loop never sees a None branch here");
        let fake_announcement: RistrettoPoint =
            fake_z_v * g + fake_z_r * h - fake_challenge * commitment_point;

        announcements[i] = fake_announcement.compress().to_bytes();
        challenges[i] = fake_challenge.to_bytes();
        response_values[i] = fake_z_v.to_bytes();
        response_blindings[i] = fake_z_r.to_bytes();
    }

    // Step 2: honestly construct the real branch's announcement.
    let alpha = Scalar::random(&mut rng);
    let beta = Scalar::random(&mut rng);
    let real_announcement_point: RistrettoPoint = alpha * g + beta * h;
    announcements[real_commitment_index] = real_announcement_point.compress().to_bytes();

    // Step 3: derive the global Fiat-Shamir challenge over (label, g, h,
    // C_0, C_1, C_2, T_0, T_1, T_2). Now that every announcement is
    // populated, we can hash them as a block.
    let global_challenge = quorum_fiat_shamir_challenge(commitments, &announcements);

    // Step 4: split the global challenge across branches. The real
    // branch's challenge is fixed by the requirement that
    // `c_0 + c_1 + c_2 == c_global`. The two simulated challenges were
    // sampled uniformly above, so the real challenge is the difference.
    let mut sum_simulated_challenges = Scalar::ZERO;
    for i in 0..QUORUM_PROOF_ARITY {
        if i == real_commitment_index {
            continue;
        }
        let c_i: Scalar = Option::from(Scalar::from_canonical_bytes(challenges[i]))
            .expect("just sampled via Scalar::random; canonical by construction");
        sum_simulated_challenges += c_i;
    }
    let real_challenge: Scalar = global_challenge - sum_simulated_challenges;
    challenges[real_commitment_index] = real_challenge.to_bytes();

    // Step 5: honestly compute the real branch's responses.
    let real_z_v: Scalar = alpha + real_challenge * committed_value;
    let real_z_r: Scalar = beta + real_challenge * committed_blinding;
    response_values[real_commitment_index] = real_z_v.to_bytes();
    response_blindings[real_commitment_index] = real_z_r.to_bytes();

    Ok(QuorumOpeningProof {
        announcements,
        challenges,
        response_values,
        response_blindings,
    })
}

/// Verify a 1-of-3 OR-proof against three publicly-known Pedersen
/// commitments.
///
/// Recomputes the global Fiat-Shamir challenge from the commitments and
/// the proof's announcements, then performs the two CDS checks:
///
/// 1. Sum check: `c_0 + c_1 + c_2 == c_global` (mod `l`).
/// 2. Per-branch check: `z_v_i * g + z_r_i * h == T_i + c_i * C_i` for
///    every `i` in `0..QUORUM_PROOF_ARITY`.
///
/// On success returns `Ok(())`. The verifier learns only that the prover
/// knows an opening to *one* of the three commitments — the construction
/// is index-hiding by design.
///
/// # Errors
///
/// - `ProofError::InvalidCommitmentPoint` if any commitment does not
///   decode.
/// - `ProofError::InvalidAnnouncementPoint` if any branch announcement
///   does not decode as a valid Ristretto255 point.
/// - `ProofError::InvalidResponseScalar` if any branch challenge or
///   response scalar is non-canonical. (Already enforced by
///   `QuorumOpeningProof::from_bytes` for proofs deserialised from the
///   wire; the check is repeated here for in-memory paths.)
/// - `ProofError::VerificationFailed` if either the sum check or any
///   per-branch check does not hold. This is the cryptographically
///   meaningful failure: the prover did not supply a valid quorum opening.
pub fn verify_quorum_opening(
    commitments: &[Commitment; QUORUM_PROOF_ARITY],
    proof: &QuorumOpeningProof,
) -> Result<(), ProofError> {
    // Decode every commitment.
    let mut commitment_points: [Option<RistrettoPoint>; QUORUM_PROOF_ARITY] =
        [None, None, None];
    for (i, c) in commitments.iter().enumerate() {
        let point = CompressedRistretto(*c.as_bytes())
            .decompress()
            .ok_or(ProofError::InvalidCommitmentPoint)?;
        commitment_points[i] = Some(point);
    }

    // Decode every announcement.
    let mut announcement_points: [Option<RistrettoPoint>; QUORUM_PROOF_ARITY] =
        [None, None, None];
    for i in 0..QUORUM_PROOF_ARITY {
        let point = CompressedRistretto(proof.announcements[i])
            .decompress()
            .ok_or(ProofError::InvalidAnnouncementPoint)?;
        announcement_points[i] = Some(point);
    }

    // Decode every branch challenge and response. Rejecting non-canonical
    // scalars closes the malleability hole the sigma protocol would
    // otherwise admit.
    let mut branch_challenges = [Scalar::ZERO; QUORUM_PROOF_ARITY];
    let mut branch_response_values = [Scalar::ZERO; QUORUM_PROOF_ARITY];
    let mut branch_response_blindings = [Scalar::ZERO; QUORUM_PROOF_ARITY];
    for i in 0..QUORUM_PROOF_ARITY {
        branch_challenges[i] = Option::from(Scalar::from_canonical_bytes(proof.challenges[i]))
            .ok_or(ProofError::InvalidResponseScalar)?;
        branch_response_values[i] =
            Option::from(Scalar::from_canonical_bytes(proof.response_values[i]))
                .ok_or(ProofError::InvalidResponseScalar)?;
        branch_response_blindings[i] =
            Option::from(Scalar::from_canonical_bytes(proof.response_blindings[i]))
                .ok_or(ProofError::InvalidResponseScalar)?;
    }

    // Recompute the global Fiat-Shamir challenge over the exact same hash
    // input the prover used.
    let global_challenge = quorum_fiat_shamir_challenge(commitments, &proof.announcements);

    // Sum check: the three branch challenges must add to the global
    // challenge mod `l`. We compare canonical 32-byte encodings via
    // constant-time equality. Both sides are public values once the proof
    // is published, but the constant-time form is preserved to avoid
    // accidental drift on intermediate values touched alongside.
    let sum_of_branches: Scalar =
        branch_challenges[0] + branch_challenges[1] + branch_challenges[2];
    let sum_bytes = sum_of_branches.to_bytes();
    let global_bytes = global_challenge.to_bytes();
    if !bool::from(sum_bytes.ct_eq(&global_bytes)) {
        return Err(ProofError::VerificationFailed);
    }

    // Per-branch check. Each branch must satisfy the standard sigma
    // equation `z_v_i * g + z_r_i * h == T_i + c_i * C_i`.
    let g = RISTRETTO_BASEPOINT_POINT;
    let h = pedersen_h_generator();
    for i in 0..QUORUM_PROOF_ARITY {
        let commitment_point = commitment_points[i]
            .expect("decoded above into Some; loop never observes None");
        let announcement_point = announcement_points[i]
            .expect("decoded above into Some; loop never observes None");
        let lhs: RistrettoPoint =
            branch_response_values[i] * g + branch_response_blindings[i] * h;
        let rhs: RistrettoPoint = announcement_point + branch_challenges[i] * commitment_point;

        let lhs_bytes = lhs.compress().to_bytes();
        let rhs_bytes = rhs.compress().to_bytes();
        if !bool::from(lhs_bytes.ct_eq(&rhs_bytes)) {
            return Err(ProofError::VerificationFailed);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_proof_bytes_length_constant_is_consistent() {
        // The serialised proof is exactly three 32-byte fields. If this ever
        // drifts, downstream consumers of OPENING_PROOF_BYTES would silently
        // accept the wrong length; pin it here.
        assert_eq!(OPENING_PROOF_BYTES, 96);
    }

    #[test]
    fn fiat_shamir_challenge_is_deterministic() {
        // The challenge is a pure function of its inputs. Same inputs must
        // produce the same scalar across calls; this is the invariant the
        // verifier relies on.
        let c_bytes = [0x42u8; 32];
        let t_bytes = [0xaau8; 32];
        let chal1 = fiat_shamir_challenge(&c_bytes, &t_bytes);
        let chal2 = fiat_shamir_challenge(&c_bytes, &t_bytes);
        assert_eq!(chal1.to_bytes(), chal2.to_bytes());
    }

    #[test]
    fn quorum_opening_proof_bytes_length_constant_is_consistent() {
        // The serialised quorum proof is exactly twelve 32-byte fields:
        // for each of the three branches, one announcement, one challenge,
        // and two response scalars. If this ever drifts, downstream wire
        // parsers would silently accept the wrong length; pin it here.
        assert_eq!(QUORUM_OPENING_PROOF_BYTES, 12 * 32);
        assert_eq!(QUORUM_OPENING_PROOF_BYTES, 384);
        assert_eq!(QUORUM_PROOF_ARITY, 3);
    }

    #[test]
    fn quorum_fiat_shamir_challenge_is_deterministic() {
        // The quorum challenge is a pure function of (label, g, h, three
        // commitments, three announcements). Pinning determinism is the
        // invariant the verifier relies on to recompute the global
        // challenge over the exact same hash input as the prover.
        let zero_commitment = Commitment {
            bytes: [0u8; 32],
        };
        let commitments: [Commitment; 3] = [
            zero_commitment.clone(),
            zero_commitment.clone(),
            zero_commitment.clone(),
        ];
        let announcements = [[0xAAu8; 32]; 3];
        let chal1 = quorum_fiat_shamir_challenge(&commitments, &announcements);
        let chal2 = quorum_fiat_shamir_challenge(&commitments, &announcements);
        assert_eq!(chal1.to_bytes(), chal2.to_bytes());
    }
}
