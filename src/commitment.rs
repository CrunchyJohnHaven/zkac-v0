//! Pedersen commitment routine for the ZKAC v0 commitment registry.
//!
//! Parent spec component: PROTOCOL_V0.md, Component 1 (Commitment registry).
//! Primitive citation: Pedersen, *Non-Interactive and Information-Theoretic
//! Secure Verifiable Secret Sharing*, CRYPTO 1991.
//! Library: `curve25519-dalek` 4.1.3 over the Ristretto255 prime-order group,
//! pinned in `Cargo.toml` and registered in `SECURITY.md`.
//!
//! Status: working primitive. The functions in this module compute Pedersen
//! commitments `C = value * g + blinding * h` over Ristretto255 where `g` is
//! the standard Ristretto basepoint and `h` is a nothing-up-my-sleeve second
//! generator derived from a fixed domain-separation label via
//! `RistrettoPoint::hash_from_bytes::<Sha512>`. The accompanying tests in
//! `tests/commitment_test.rs` exercise determinism, hiding, binding, and
//! domain-separation properties.

use core::fmt;

use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use rand_core::{CryptoRng, RngCore};
use sha2::Sha512;
use subtle::{Choice, ConstantTimeEq};

/// Domain-separation label used to derive the second Pedersen generator `h`
/// from a hash-to-curve construction. Choosing a fixed label up front makes
/// the generator nothing-up-my-sleeve: a third-party reviewer can verify
/// that `h` was not chosen to create a hidden trapdoor between `g` and `h`.
///
/// This constant is part of the public protocol. Changing it changes the
/// commitment scheme. It must not be changed without amending the parent
/// spec.
pub const PEDERSEN_H_GENERATOR_LABEL: &[u8] = b"ZKAC_v0_PEDERSEN_H_GENERATOR_v1";

/// A Pedersen commitment over the Ristretto255 prime-order group.
///
/// Represented opaquely. The internal byte layout is the canonical
/// 32-byte Ristretto compressed encoding produced by
/// `curve25519_dalek::ristretto::CompressedRistretto`.
///
/// Equality is intentionally not derived in a way that would constant-time
/// compare; callers that need to compare commitments containing secret
/// material must use `Commitment::ct_eq`. Public-vs-public commitment
/// comparison is allowed via the standard `PartialEq` derived below; this is
/// safe because the compressed encoding of a published commitment is itself
/// public.
#[derive(Clone, PartialEq, Eq)]
pub struct Commitment {
    pub(crate) bytes: [u8; 32],
}

impl Commitment {
    /// Borrow the canonical compressed-Ristretto byte representation.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Constant-time equality.
    ///
    /// Use this when comparing a commitment that has not yet been published
    /// against a candidate value-and-blinding opening. The standard
    /// `PartialEq` is sufficient for public-vs-public comparisons.
    pub fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.ct_eq(&other.bytes)
    }
}

impl fmt::Debug for Commitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Commitment")
            .field("compressed_ristretto_hex", &hex::encode(self.bytes))
            .finish()
    }
}

/// A blinding scalar used to randomise a Pedersen commitment.
///
/// Secret. The wrapping type exists so that `Drop` can zero the bytes once
/// `zeroize` is wired up in a later change.
#[derive(Clone)]
pub struct Blinding {
    pub(crate) scalar_bytes: [u8; 32],
}

impl Blinding {
    /// Wrap a 32-byte little-endian canonical scalar as a blinding factor.
    ///
    /// No validation is performed at construction; canonicality is enforced
    /// at the point of use inside `commit`. Callers receive a typed wrapper
    /// so that blindings cannot be confused with arbitrary byte arrays at the
    /// type level.
    pub fn from_bytes(scalar_bytes: [u8; 32]) -> Self {
        Self { scalar_bytes }
    }

    /// Sample a fresh blinding from a cryptographic RNG.
    ///
    /// Uses `Scalar::random` over the supplied `CryptoRng`, which produces a
    /// uniformly-distributed scalar mod the Ristretto255 group order, then
    /// stores its canonical 32-byte encoding. The resulting blinding is
    /// guaranteed canonical at construction; the canonicality check inside
    /// `commit` will pass by construction.
    ///
    /// # Security
    ///
    /// The `CryptoRng` bound is the type-level promise that the supplied RNG
    /// is suitable for cryptographic use. In production paths the recommended
    /// source is `rand_core::OsRng`; for tests, a securely seeded
    /// `ChaCha20Rng` is acceptable. Never reuse a blinding across commitments
    /// under the same generators.
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let scalar = Scalar::random(rng);
        Self {
            scalar_bytes: scalar.to_bytes(),
        }
    }

    /// Borrow the canonical encoding. Exposed only for test vectors; should
    /// not be used in production logging or telemetry paths.
    #[doc(hidden)]
    pub fn scalar_bytes(&self) -> &[u8; 32] {
        &self.scalar_bytes
    }
}

impl fmt::Debug for Blinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Blinding(<redacted>)")
    }
}

/// Errors returned by the commitment routine.
#[derive(Debug, PartialEq, Eq)]
pub enum CommitmentError {
    /// The blinding bytes did not represent a valid canonical scalar mod `l`.
    InvalidBlindingScalar,
    /// The value bytes did not represent a valid canonical scalar mod `l`.
    InvalidValueScalar,
}

impl fmt::Display for CommitmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommitmentError::InvalidBlindingScalar => f.write_str("invalid blinding scalar"),
            CommitmentError::InvalidValueScalar => f.write_str("invalid value scalar"),
        }
    }
}

impl core::error::Error for CommitmentError {}

/// Derive the second Pedersen generator `h` by hashing the fixed
/// domain-separation label to a Ristretto point.
///
/// The construction uses `RistrettoPoint::hash_from_bytes::<Sha512>` which
/// implements the Elligator-2 map twice and adds the results, giving a
/// uniformly-distributed Ristretto point over a 64-byte SHA-512 digest of
/// the input. The result is independent of the standard basepoint `g` in the
/// sense that no party knows the discrete log of `h` with respect to `g`
/// unless they can break the SHA-512 to-curve construction.
///
/// This function is deterministic and pure. Inlining it here rather than
/// caching a `OnceLock` keeps the v0 implementation free of any runtime
/// initialisation. The cost is one SHA-512 plus two Elligator-2 maps per
/// commitment; both are fast.
fn pedersen_h_generator() -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(PEDERSEN_H_GENERATOR_LABEL)
}

/// Compute a Pedersen commitment `C = value * g + blinding * h` over
/// Ristretto255.
///
/// `value` is the 32-byte little-endian canonical encoding of a scalar
/// mod `l` (the Ristretto255 group order). `blinding` is the secret
/// randomness; it must be sampled from a cryptographic RNG and must not be
/// reused across commitments under the same generators.
///
/// # Determinism
///
/// Given fixed `value` and `blinding`, this routine returns byte-for-byte
/// identical output across runs and platforms. The test in
/// `tests/commitment_test.rs` asserts this property.
///
/// # Errors
///
/// Returns `CommitmentError::InvalidValueScalar` if `value` is not a
/// canonical encoding of an element of `Z/lZ`. Returns
/// `CommitmentError::InvalidBlindingScalar` if `blinding` is not canonical.
///
/// # Security notes
///
/// - The blinding must come from a cryptographic RNG (`rand_core::OsRng` or
///   a securely seeded `ChaCha20Rng`). Never reuse a blinding under the same
///   `(g, h)` pair.
/// - Do not log `blinding` or include it in error messages. `SECURITY.md`
///   paragraph 1 forbids it. The `Debug` impl on `Blinding` already redacts.
pub fn commit(value: &[u8; 32], blinding: &Blinding) -> Result<Commitment, CommitmentError> {
    let value_scalar: Scalar = Option::from(Scalar::from_canonical_bytes(*value))
        .ok_or(CommitmentError::InvalidValueScalar)?;
    let blinding_scalar: Scalar = Option::from(Scalar::from_canonical_bytes(blinding.scalar_bytes))
        .ok_or(CommitmentError::InvalidBlindingScalar)?;

    let g = RISTRETTO_BASEPOINT_POINT;
    let h = pedersen_h_generator();

    let point: RistrettoPoint = value_scalar * g + blinding_scalar * h;
    let compressed: CompressedRistretto = point.compress();
    Ok(Commitment {
        bytes: compressed.to_bytes(),
    })
}

/// Commit to an arbitrary-length message by first hashing it to a scalar
/// and then committing to that scalar with `commit`.
///
/// This is the function the v0 commitment registry actually calls when a
/// participant commits to a hashed-with-pepper identity, a public key, or
/// the SHA-256 hash of the agreed protocol text. The hash-to-scalar step
/// uses `Scalar::hash_from_bytes::<Sha512>` which feeds the input through
/// SHA-512 and reduces the 64-byte digest mod the Ristretto255 group order.
///
/// # Determinism
///
/// Identical `message` and `blinding` produce identical commitments.
///
/// # Errors
///
/// Returns `CommitmentError::InvalidBlindingScalar` if `blinding` is not
/// canonical. The message-derived scalar is canonical by construction
/// (`hash_from_bytes` reduces mod `l`), so no `InvalidValueScalar` is
/// possible.
pub fn commit_bytes(message: &[u8], blinding: &Blinding) -> Result<Commitment, CommitmentError> {
    let value_scalar = Scalar::hash_from_bytes::<Sha512>(message);
    let blinding_scalar: Scalar = Option::from(Scalar::from_canonical_bytes(blinding.scalar_bytes))
        .ok_or(CommitmentError::InvalidBlindingScalar)?;

    let g = RISTRETTO_BASEPOINT_POINT;
    let h = pedersen_h_generator();

    let point: RistrettoPoint = value_scalar * g + blinding_scalar * h;
    let compressed: CompressedRistretto = point.compress();
    Ok(Commitment {
        bytes: compressed.to_bytes(),
    })
}

/// Verify that `commitment` opens to `(message, blinding)` under
/// `commit_bytes`.
///
/// Recomputes `commit_bytes(message, blinding)` and compares in constant
/// time against the supplied commitment's compressed encoding.
///
/// # Errors
///
/// Returns `CommitmentError::InvalidBlindingScalar` if `blinding` is not
/// canonical.
pub fn verify_bytes(
    commitment: &Commitment,
    message: &[u8],
    blinding: &Blinding,
) -> Result<bool, CommitmentError> {
    let recomputed = commit_bytes(message, blinding)?;
    Ok(bool::from(commitment.ct_eq(&recomputed)))
}

/// Verify that `commitment` opens to `(value, blinding)`.
///
/// Recomputes `value * g + blinding * h` and compares in constant time
/// against the supplied commitment's compressed encoding. The Ristretto
/// compressed encoding is canonical, so byte-equality of the encodings is a
/// sufficient check for point equality.
///
/// # Errors
///
/// Returns the same errors as `commit`: `InvalidValueScalar` or
/// `InvalidBlindingScalar` if either input is not a canonical scalar.
pub fn verify(
    commitment: &Commitment,
    value: &[u8; 32],
    blinding: &Blinding,
) -> Result<bool, CommitmentError> {
    let recomputed = commit(value, blinding)?;
    Ok(bool::from(commitment.ct_eq(&recomputed)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_succeeds_on_canonical_zero_inputs() {
        let value = [0u8; 32];
        let blinding = Blinding::from_bytes([0u8; 32]);
        let result = commit(&value, &blinding);
        assert!(result.is_ok());
    }

    #[test]
    fn commit_rejects_non_canonical_value() {
        // 0xFF in every byte exceeds the group order l ~ 2^252 + 27742... and
        // is therefore not a canonical encoding under Scalar::from_canonical_bytes.
        let value = [0xFFu8; 32];
        let blinding = Blinding::from_bytes([0u8; 32]);
        assert_eq!(
            commit(&value, &blinding).unwrap_err(),
            CommitmentError::InvalidValueScalar
        );
    }

    #[test]
    fn commit_rejects_non_canonical_blinding() {
        let value = [0u8; 32];
        let blinding = Blinding::from_bytes([0xFFu8; 32]);
        assert_eq!(
            commit(&value, &blinding).unwrap_err(),
            CommitmentError::InvalidBlindingScalar
        );
    }

    #[test]
    fn h_generator_is_independent_of_basepoint() {
        // Sanity: the derived h must not be the identity and must not equal
        // the standard basepoint g. Either failure would mean the Pedersen
        // commitment degenerates and binding or hiding is lost.
        let h = pedersen_h_generator();
        let g = RISTRETTO_BASEPOINT_POINT;
        assert_ne!(h.compress().to_bytes(), [0u8; 32], "h must not be identity");
        assert_ne!(
            h.compress().to_bytes(),
            g.compress().to_bytes(),
            "h must not equal the standard basepoint g"
        );
    }
}
