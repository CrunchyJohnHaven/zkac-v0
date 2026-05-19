//! Pedersen-VSS distributed key generation (DKG) for the ZKAC v0 voting layer.
//!
//! Parent spec component: `PROTOCOL_V0.md` Component 2 (Voting layer). The
//! voting layer's keys must be produced without a trusted dealer so that no
//! single participant ever sees the full FROST group signing key. This module
//! provides that DKG.
//!
//! Lane-of-record primitive: Pedersen 1991 verifiable secret sharing, lifted
//! to the FROST KeyGen variant (Pedersen DKG with an additional Schnorr proof
//! of knowledge per participant to defeat rogue-key attacks when
//! `t >= n/2`), specified in the FROST paper (Komlo and Goldberg, IACR
//! ePrint 2020/852, Figure 1) and instantiated in `frost-ed25519` 3.0.0 via
//! `frost::keys::dkg::{part1, part2, part3}`. The Pedersen-VSS DKG line in
//! `SECURITY.md`'s primitive-to-library map covers this dependency.
//!
//! Citations:
//! - Pedersen, T. P. *Non-Interactive and Information-Theoretic Secure
//!   Verifiable Secret Sharing.* CRYPTO 1991, Springer LNCS 576.
//! - Gennaro, R.; Jarecki, S.; Krawczyk, H.; Rabin, T. *Secure Distributed
//!   Key Generation for Discrete-Log Based Cryptosystems.* J. Cryptology 20,
//!   2007.
//! - Komlo, C.; Goldberg, I. *FROST: Flexible Round-Optimized Schnorr
//!   Threshold Signatures.* SAC 2020, IACR ePrint 2020/852 (Figure 1).
//!
//! What this module is.
//!
//! A thin, fully in-process driver around the three-round FROST DKG. For v0
//! the launch ceremony runs all three participants under a single coordinator
//! process; the audit story is identical to running the same protocol
//! across three authenticated/confidential channels because the algebra is
//! identical and the wire formats are the protocol's own serialisation.
//! The same `KeyPackage` and `PublicKeyPackage` outputs feed the FROST
//! signing path in `tests/frost_integration_test.rs` and
//! `tests/launch_ceremony_test.rs`; this is the drop-in replacement for
//! the trusted-dealer mode currently used in the latter.
//!
//! What this module is not.
//!
//! - It is not a transport layer. Participants in production run on
//!   separate hosts and pass `Round1Package`/`Round2Package` over an
//!   authenticated, confidential channel (and Round 1 over a broadcast
//!   channel). That orchestration is the bulletin/transport concern; this
//!   module just drives the algebra.
//! - It is not a custom DKG. Every cryptographic step is delegated to
//!   `frost-ed25519` 3.0.0 (which itself wraps `frost-core` 3.0.0). No
//!   bespoke crypto lives here. Per `SECURITY.md` "Crypto and sessions",
//!   we use the vetted library; we do not invent custom crypto.

use alloc::collections::BTreeMap;
use core::fmt;

use frost_ed25519 as frost;
use frost_ed25519::keys::dkg as frost_dkg;
use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;

extern crate alloc;

/// Maximum number of participants supported by the v0 DKG. Hard-coded to
/// match the v0 quorum invariant from `SECURITY.md` paragraph 4
/// (`N = 3`). Changing this is a protocol change, not a library setting.
pub const V0_MAX_SIGNERS: u16 = 3;

/// Minimum number of signers (threshold) for the v0 DKG. Hard-coded to
/// match the v0 quorum invariant from `SECURITY.md` paragraph 4
/// (`t = 2`). Changing this is a protocol change.
pub const V0_MIN_SIGNERS: u16 = 2;

/// A participant identifier, re-exported from `frost-ed25519` so that
/// downstream call sites do not need to import the crate directly.
///
/// The DKG identifiers are the same `frost::Identifier` values used by the
/// signing path; the same `1u16`/`2u16`/`3u16`-derived identifiers used in
/// `tests/launch_ceremony_test.rs` continue to work after the DKG swap-in.
pub type ParticipantId = frost::Identifier;

/// A FROST DKG round-1 package, re-exported from `frost-ed25519`.
///
/// Each participant produces one and broadcasts it (over the broadcast
/// channel) to every other participant. Per `frost::keys::dkg::round1`
/// documentation, this package is public and may be transmitted in the
/// clear (though over an authenticated channel).
pub type Round1Package = frost_dkg::round1::Package;

/// A FROST DKG round-2 package, re-exported from `frost-ed25519`.
///
/// Round 2 packages are recipient-specific (one per `(sender, receiver)`
/// pair, with `sender != receiver`). Per `frost::keys::dkg::round2`
/// documentation, this package is **secret** and must be transmitted over
/// a confidential authenticated channel.
pub type Round2Package = frost_dkg::round2::Package;

/// A FROST key package — the per-participant long-lived signing material
/// produced by the final round of the DKG. Re-exported from `frost-ed25519`.
///
/// This is the input to `frost::round2::sign` and is bit-identical to the
/// key package produced by `frost::keys::generate_with_dealer` for the
/// signing path. The trusted-dealer-to-DKG swap-in is transparent to all
/// downstream code that already operates on `KeyPackage`.
pub type KeyPackage = frost::keys::KeyPackage;

/// A FROST public-key package — the group verifying key plus per-participant
/// verifying shares. Re-exported from `frost-ed25519`.
///
/// All `N` participants compute byte-identical `PublicKeyPackage` outputs
/// at the end of a successful DKG run; this is verified by
/// [`group_keys_consistent`] and by the
/// `dkg_produces_consistent_group_key` test in `tests/dkg_test.rs`.
pub type PublicKeyPackage = frost::keys::PublicKeyPackage;

/// Errors returned by the DKG driver.
///
/// Wraps the underlying `frost::Error` and adds a small number of
/// shape-validation errors that catch out-of-band misuse before the FROST
/// state machine even runs.
#[derive(Debug)]
pub enum DkgError {
    /// Underlying FROST library error. Includes DKG-specific variants such
    /// as `InvalidProofOfKnowledge`, `InvalidSecretShare`,
    /// `IncorrectNumberOfPackages`, `UnknownIdentifier`, and
    /// `IncorrectPackage`. Surfaced verbatim because the FROST error
    /// taxonomy already names the failure precisely.
    Frost(frost::Error),
    /// The configuration violated the v0 quorum invariant (`N = 3, t = 2`).
    /// `SECURITY.md` paragraph 4 forbids changing these constants at the
    /// configuration layer.
    QuorumInvariantViolated {
        /// Total signers requested.
        max_signers: u16,
        /// Threshold requested.
        min_signers: u16,
    },
    /// Different participants produced different group public keys at the
    /// end of round 3. This indicates that at least one participant
    /// equivocated during round 1 broadcast or that the local DKG driver
    /// has a bug. The DKG output must not be used; the protocol aborts.
    InconsistentGroupKey,
}

impl From<frost::Error> for DkgError {
    fn from(err: frost::Error) -> Self {
        Self::Frost(err)
    }
}

impl fmt::Display for DkgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DkgError::Frost(err) => write!(f, "frost dkg error: {err:?}"),
            DkgError::QuorumInvariantViolated {
                max_signers,
                min_signers,
            } => write!(
                f,
                "quorum invariant violated: v0 fixes (max_signers, min_signers) = ({V0_MAX_SIGNERS}, {V0_MIN_SIGNERS}), got ({max_signers}, {min_signers})",
            ),
            DkgError::InconsistentGroupKey => f.write_str(
                "participants produced inconsistent group public keys; aborting protocol",
            ),
        }
    }
}

impl core::error::Error for DkgError {}

/// Outcome of a completed DKG run: one `(KeyPackage, PublicKeyPackage)` per
/// participant, keyed by participant identifier.
///
/// All `PublicKeyPackage` values in `pubkey_packages` are bit-equal when
/// the DKG succeeds. The constructor enforces this invariant via
/// [`group_keys_consistent`].
pub struct DkgOutput {
    /// Per-participant secret signing material, keyed by identifier.
    /// `KeyPackage` contains the participant's signing share and verifying
    /// share. Secret — never log, never serialise to bulletin.
    pub key_packages: BTreeMap<ParticipantId, KeyPackage>,
    /// Per-participant view of the group public-key material, keyed by
    /// identifier. All values are byte-equal; the redundancy lets the
    /// caller pick any one for downstream signing and verify equality of
    /// the others.
    pub pubkey_packages: BTreeMap<ParticipantId, PublicKeyPackage>,
}

impl DkgOutput {
    /// Borrow the canonical group public-key package (the one produced by
    /// the lowest-identifier participant). All other entries are
    /// byte-equal to this one when the DKG succeeded.
    pub fn canonical_pubkey_package(&self) -> &PublicKeyPackage {
        // BTreeMap iterates in sorted key order, so the first value is the
        // lowest-identifier participant's view. By the DKG correctness
        // theorem and the consistency check in `run_local_dkg`, all values
        // are byte-equal. We surface one for downstream signing.
        self.pubkey_packages
            .values()
            .next()
            .expect("DkgOutput must contain at least one participant")
    }
}

impl fmt::Debug for DkgOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DkgOutput")
            .field("num_participants", &self.key_packages.len())
            .field("key_packages", &"<redacted>")
            .field(
                "canonical_group_pubkey",
                &self
                    .canonical_pubkey_package()
                    .verifying_key()
                    .serialize()
                    .map(hex::encode)
                    .unwrap_or_else(|_| "<unserialisable>".to_string()),
            )
            .finish()
    }
}

/// Validate that `(max_signers, min_signers)` matches the v0 quorum
/// invariant (`N = 3, t = 2`). Used at the entry to [`run_local_dkg`].
fn validate_v0_quorum(max_signers: u16, min_signers: u16) -> Result<(), DkgError> {
    if max_signers != V0_MAX_SIGNERS || min_signers != V0_MIN_SIGNERS {
        return Err(DkgError::QuorumInvariantViolated {
            max_signers,
            min_signers,
        });
    }
    Ok(())
}

/// Constant-time check that all `PublicKeyPackage`s in `pubkey_packages`
/// agree on the group verifying key.
///
/// FROST DKG is correct: when every participant follows the protocol, all
/// participants compute the same `PublicKeyPackage`. A divergence indicates
/// either a buggy driver or an equivocating participant during round 1
/// broadcast. We compare the 32-byte serialised verifying keys in constant
/// time so a malicious co-located process cannot deduce key bytes from
/// timing of the equality check.
///
/// Returns `Ok(())` iff every participant's view of the group key matches
/// the first participant's view. Otherwise returns
/// `DkgError::InconsistentGroupKey`.
pub fn group_keys_consistent(
    pubkey_packages: &BTreeMap<ParticipantId, PublicKeyPackage>,
) -> Result<(), DkgError> {
    let mut iter = pubkey_packages.values();
    let first = match iter.next() {
        Some(p) => p,
        None => return Ok(()),
    };
    let reference_bytes = first
        .verifying_key()
        .serialize()
        .map_err(DkgError::Frost)?;
    let mut all_match = subtle::Choice::from(1u8);
    for other in iter {
        let other_bytes = other.verifying_key().serialize().map_err(DkgError::Frost)?;
        // Length check first: serialise of the Ed25519 verifying key is
        // always 32 bytes by the ciphersuite contract. If the lengths
        // differ, fail constant-time-wise to zero.
        if other_bytes.len() != reference_bytes.len() {
            all_match &= subtle::Choice::from(0u8);
            continue;
        }
        all_match &= other_bytes.ct_eq(&reference_bytes);
    }
    if bool::from(all_match) {
        Ok(())
    } else {
        Err(DkgError::InconsistentGroupKey)
    }
}

/// Drive the three-round FROST DKG locally with `max_signers` participants
/// and threshold `min_signers`.
///
/// This is the function the v0 launch ceremony calls in place of
/// `frost::keys::generate_with_dealer`. The output is bit-compatible: the
/// returned `KeyPackage` and `PublicKeyPackage` values feed directly into
/// the existing FROST signing path (`frost::round1::commit`,
/// `frost::round2::sign`, `frost::aggregate`).
///
/// The driver runs all participants in the same process; this is the
/// in-process simulation appropriate for a single-coordinator v0 launch
/// ceremony. The protocol's algebra is identical to the multi-host case;
/// the differences are purely transport. See module documentation.
///
/// # Determinism
///
/// Given a deterministic `rng` (e.g. a seeded `ChaCha20Rng`), this function
/// is deterministic: the same seed produces the same `KeyPackage`s,
/// `PublicKeyPackage`s, and group verifying key across runs and platforms.
/// The test `dkg_produces_consistent_group_key` exercises this property.
///
/// # Security
///
/// - `rng` must satisfy `CryptoRng + RngCore`. In production paths, use
///   `rand_core::OsRng`. For tests, use a securely seeded
///   `ChaCha20Rng`. Never use a real-randomness-source-seeded RNG in tests
///   committed to git (`SECURITY.md` paragraph 6).
/// - Per-participant `round1::SecretPackage` and `round2::SecretPackage`
///   values are constructed and consumed entirely inside this function and
///   never returned to the caller. They are dropped at function exit and
///   their `Zeroize` impl runs. The caller never holds raw share material.
/// - The output `KeyPackage` values contain each participant's signing
///   share. They must be routed to the appropriate participant's secure
///   storage and not aggregated in any single process longer than
///   necessary. In the v0 launch ceremony, the same single coordinator
///   process that runs the DKG also runs the signing step; this is
///   acceptable because the coordinator is the same trust principal as
///   each participant in the v0 model (`SECURITY.md` threat model delta
///   1). When the protocol moves to a multi-host model, each participant
///   runs `part1`/`part2`/`part3` locally and only the cleartext
///   round-1 package and ciphertext round-2 packages cross hosts.
///
/// # Errors
///
/// Returns `DkgError::QuorumInvariantViolated` if `(max_signers,
/// min_signers) != (V0_MAX_SIGNERS, V0_MIN_SIGNERS)`. Returns
/// `DkgError::Frost(_)` if any FROST library call fails (e.g., an invalid
/// proof of knowledge, an invalid secret share, or a malformed package
/// shape). Returns `DkgError::InconsistentGroupKey` if the final
/// `PublicKeyPackage` differs across participants; this would indicate a
/// driver bug or an equivocating round-1 broadcast and is treated as a
/// hard abort.
pub fn run_local_dkg<R: RngCore + CryptoRng>(
    max_signers: u16,
    min_signers: u16,
    rng: &mut R,
) -> Result<DkgOutput, DkgError> {
    validate_v0_quorum(max_signers, min_signers)?;

    // ----- Round 1: each participant generates their secret coefficients,
    // their public commitment to those coefficients, and a Schnorr proof of
    // knowledge of the constant-term secret. -----
    let mut round1_secret_packages: BTreeMap<ParticipantId, frost_dkg::round1::SecretPackage> =
        BTreeMap::new();
    let mut round1_packages: BTreeMap<ParticipantId, Round1Package> = BTreeMap::new();

    for index in 1..=max_signers {
        let id: ParticipantId = index
            .try_into()
            .expect("u16 in 1..=max_signers must be a valid frost identifier");
        let (secret_pkg, public_pkg) =
            frost_dkg::part1(id, max_signers, min_signers, &mut *rng).map_err(DkgError::Frost)?;
        round1_secret_packages.insert(id, secret_pkg);
        round1_packages.insert(id, public_pkg);
    }

    // ----- Round 2: each participant verifies every other participant's
    // round-1 proof of knowledge, then produces a signing share for every
    // other participant. The shares are recipient-specific. -----
    let mut round2_secret_packages: BTreeMap<ParticipantId, frost_dkg::round2::SecretPackage> =
        BTreeMap::new();

    // For each recipient `r`, this map holds the round-2 packages they
    // received from every other participant.
    let mut received_round2_packages: BTreeMap<
        ParticipantId,
        BTreeMap<ParticipantId, Round2Package>,
    > = BTreeMap::new();

    // For each recipient `r`, the round-1 packages they received from
    // every other participant (i.e., every entry of `round1_packages`
    // except the one whose key is `r`).
    let mut received_round1_packages: BTreeMap<
        ParticipantId,
        BTreeMap<ParticipantId, Round1Package>,
    > = BTreeMap::new();

    for index in 1..=max_signers {
        let id: ParticipantId = index
            .try_into()
            .expect("u16 in 1..=max_signers must be a valid frost identifier");
        let mut from_others: BTreeMap<ParticipantId, Round1Package> = BTreeMap::new();
        for (sender, package) in &round1_packages {
            if *sender == id {
                continue;
            }
            from_others.insert(*sender, package.clone());
        }
        received_round1_packages.insert(id, from_others);
    }

    for index in 1..=max_signers {
        let id: ParticipantId = index
            .try_into()
            .expect("u16 in 1..=max_signers must be a valid frost identifier");
        let secret_pkg = round1_secret_packages
            .remove(&id)
            .expect("round1 secret package must exist for every participant");
        let received = received_round1_packages
            .get(&id)
            .expect("received round1 packages must exist for every participant");

        let (round2_secret, round2_outgoing) =
            frost_dkg::part2(secret_pkg, received).map_err(DkgError::Frost)?;

        round2_secret_packages.insert(id, round2_secret);

        // Route each outgoing round-2 package to its recipient's inbox.
        for (recipient, pkg) in round2_outgoing {
            received_round2_packages
                .entry(recipient)
                .or_default()
                .insert(id, pkg);
        }
    }

    // ----- Round 3: each participant combines their own round-2 secret
    // package with the round-1 and round-2 packages they received, verifies
    // each peer's share, and derives their long-lived `KeyPackage` plus the
    // group `PublicKeyPackage`. -----
    let mut key_packages: BTreeMap<ParticipantId, KeyPackage> = BTreeMap::new();
    let mut pubkey_packages: BTreeMap<ParticipantId, PublicKeyPackage> = BTreeMap::new();

    for index in 1..=max_signers {
        let id: ParticipantId = index
            .try_into()
            .expect("u16 in 1..=max_signers must be a valid frost identifier");
        let round2_secret = round2_secret_packages
            .get(&id)
            .expect("round2 secret package must exist for every participant");
        let received_r1 = received_round1_packages
            .get(&id)
            .expect("received round1 packages must exist for every participant");
        let received_r2 = received_round2_packages
            .get(&id)
            .expect("received round2 packages must exist for every participant");

        let (key_package, pubkey_package) =
            frost_dkg::part3(round2_secret, received_r1, received_r2).map_err(DkgError::Frost)?;

        key_packages.insert(id, key_package);
        pubkey_packages.insert(id, pubkey_package);
    }

    // Defence-in-depth: cross-check that every participant's view of the
    // group public key agrees. A divergence here would be a hard abort.
    group_keys_consistent(&pubkey_packages)?;

    Ok(DkgOutput {
        key_packages,
        pubkey_packages,
    })
}

/// Helper for callers that want to drive a single participant's round-1
/// step. Exposes the underlying FROST DKG so a future multi-host transport
/// can use the same surface as the in-process driver.
///
/// # Errors
///
/// Forwards any error from `frost::keys::dkg::part1`.
pub fn participant_part1<R: RngCore + CryptoRng>(
    id: ParticipantId,
    max_signers: u16,
    min_signers: u16,
    rng: &mut R,
) -> Result<(frost_dkg::round1::SecretPackage, Round1Package), DkgError> {
    frost_dkg::part1(id, max_signers, min_signers, rng).map_err(DkgError::Frost)
}

/// Helper for callers that want to drive a single participant's round-2
/// step. Takes ownership of the round-1 secret package by value, matching
/// the FROST API contract that the round-1 secret is consumed by round 2.
///
/// # Errors
///
/// Forwards any error from `frost::keys::dkg::part2`. Notably this includes
/// `Error::IncorrectNumberOfPackages` when `received_round1` is empty or
/// otherwise of the wrong cardinality, and
/// `Error::InvalidProofOfKnowledge { culprit }` when a peer's round-1
/// proof fails verification.
pub fn participant_part2(
    secret: frost_dkg::round1::SecretPackage,
    received_round1: &BTreeMap<ParticipantId, Round1Package>,
) -> Result<
    (
        frost_dkg::round2::SecretPackage,
        BTreeMap<ParticipantId, Round2Package>,
    ),
    DkgError,
> {
    frost_dkg::part2(secret, received_round1).map_err(DkgError::Frost)
}

/// Helper for callers that want to drive a single participant's round-3
/// step.
///
/// # Errors
///
/// Forwards any error from `frost::keys::dkg::part3`. Notably this
/// includes `Error::IncorrectNumberOfPackages`, `Error::IncorrectPackage`,
/// `Error::InvalidSecretShare { culprit }`, and `Error::PackageNotFound`.
pub fn participant_part3(
    round2_secret: &frost_dkg::round2::SecretPackage,
    received_round1: &BTreeMap<ParticipantId, Round1Package>,
    received_round2: &BTreeMap<ParticipantId, Round2Package>,
) -> Result<(KeyPackage, PublicKeyPackage), DkgError> {
    frost_dkg::part3(round2_secret, received_round1, received_round2).map_err(DkgError::Frost)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    #[test]
    fn run_local_dkg_with_v0_parameters_succeeds() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xda_2026_0518_0001);
        let output = run_local_dkg(V0_MAX_SIGNERS, V0_MIN_SIGNERS, &mut rng)
            .expect("v0 (3, 2) DKG must succeed under a deterministic seed");
        assert_eq!(output.key_packages.len(), V0_MAX_SIGNERS as usize);
        assert_eq!(output.pubkey_packages.len(), V0_MAX_SIGNERS as usize);
    }

    #[test]
    fn run_local_dkg_rejects_non_v0_parameters() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xda_2026_0518_0002);
        let err = run_local_dkg(5, 3, &mut rng)
            .expect_err("DKG must reject parameters other than the v0 (3, 2) invariant");
        match err {
            DkgError::QuorumInvariantViolated {
                max_signers,
                min_signers,
            } => {
                assert_eq!(max_signers, 5);
                assert_eq!(min_signers, 3);
            }
            other => panic!("expected QuorumInvariantViolated, got {other:?}"),
        }
    }

    #[test]
    fn group_keys_consistent_accepts_byte_equal_views() {
        // Run a successful DKG, then re-verify the consistency check on
        // its output directly. This is a positive unit test for the
        // helper exposed in the module surface.
        let mut rng = ChaCha20Rng::seed_from_u64(0xda_2026_0518_0003);
        let output = run_local_dkg(V0_MAX_SIGNERS, V0_MIN_SIGNERS, &mut rng)
            .expect("v0 (3, 2) DKG must succeed");
        group_keys_consistent(&output.pubkey_packages)
            .expect("a fresh DKG output must satisfy group_keys_consistent");
    }
}
