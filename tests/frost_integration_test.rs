//! Integration test for the FROST threshold-Schnorr voting layer.
//!
//! Spec component: `PROTOCOL_V0.md` Component 2 (Voting layer).
//! Lane-of-record primitive: FROST Schnorr over Ed25519, RFC 9591, 2024;
//! `PRIMITIVE_PICKS.md` §2.
//! Implementation: `frost-ed25519` 3.0.0 (audited reference; see
//! `ZKAC_PRIMITIVE_SURVEY.md` §3 layer 5).
//!
//! What is tested.
//!   1. A trusted-dealer key generation produces three secret shares plus a
//!      group public key whose threshold is 2.
//!   2. A 2-of-3 quorum drawn from those shares can produce a valid
//!      aggregate FROST signature over an arbitrary message.
//!   3. The aggregate signature verifies under the group public key as a
//!      standard Schnorr-over-Ed25519 signature; this is the property that
//!      makes the public bulletin (`PROTOCOL_V0.md` Component 5) auditable
//!      by any third-party EdDSA verifier without ZKAC-specific tooling.
//!   4. A counter-quorum (size 1) cannot complete the protocol; FROST
//!      requires at least `min_signers` participants.
//!   5. A bit-flipped message fails verification under the group public key.
//!
//! What is NOT tested in this commit.
//!   - Full Pedersen-VSS DKG (no trusted dealer). The trusted-dealer mode is
//!     v0-acceptable per `PROTOCOL_V0.md` §"Build plan" phase 0; the DKG
//!     replacement lands in a later commit. The audit story stays clean
//!     because both modes share the FROST signing path and the trusted
//!     dealer is the same engineer landing this test.
//!   - Per-participant transport security (the test runs in-process and
//!     does not exercise the authenticated-channel requirement called out
//!     in the FROST documentation; that is an integration concern for the
//!     bulletin/transport layer, not the threshold primitive itself).

use frost_ed25519 as frost;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use std::collections::BTreeMap;

/// Helper: build a deterministic RNG seeded for test reproducibility. The
/// ChaCha20Rng family is cryptographically suitable per its security proof;
/// in production paths, `rand_core::OsRng` is the recommended source.
fn test_rng() -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(0xdbac_57e1_2026_0518)
}

/// Run the full FROST trusted-dealer flow with `n` participants and
/// threshold `t`. Returns the aggregate signature and the group public key
/// package so the caller can verify under any conforming verifier.
fn frost_quorum_sign(
    max_signers: u16,
    min_signers: u16,
    signers_indices: &[u16],
    message: &[u8],
) -> Result<(frost::Signature, frost::keys::PublicKeyPackage), frost::Error> {
    let mut rng = test_rng();

    // Trusted-dealer key generation.
    let (shares, pubkey_package) = frost::keys::generate_with_dealer(
        max_signers,
        min_signers,
        frost::keys::IdentifierList::Default,
        &mut rng,
    )?;

    // Verify each secret share and store the resulting key packages keyed by
    // participant identifier.
    let mut key_packages: BTreeMap<_, _> = BTreeMap::new();
    for (identifier, secret_share) in shares {
        let key_package = frost::keys::KeyPackage::try_from(secret_share)?;
        key_packages.insert(identifier, key_package);
    }

    // Round 1: each selected signer commits to a fresh nonce.
    let mut nonces_map = BTreeMap::new();
    let mut commitments_map = BTreeMap::new();
    for &i in signers_indices {
        let identifier: frost::Identifier = i.try_into().expect("identifier must be nonzero");
        let key_package = &key_packages[&identifier];
        let (nonces, commitments) = frost::round1::commit(key_package.signing_share(), &mut rng);
        nonces_map.insert(identifier, nonces);
        commitments_map.insert(identifier, commitments);
    }

    // The coordinator assembles the SigningPackage with the message and the
    // round-1 commitments. The message is the public data the threshold
    // signers agree to sign; in the v0 protocol it is the canonicalised
    // bulletin entry plus its prior-hash chain link.
    let signing_package = frost::SigningPackage::new(commitments_map, message);

    // Round 2: each signer produces their signature share.
    let mut signature_shares = BTreeMap::new();
    for identifier in nonces_map.keys() {
        let key_package = &key_packages[identifier];
        let nonces = &nonces_map[identifier];
        let signature_share = frost::round2::sign(&signing_package, nonces, key_package)?;
        signature_shares.insert(*identifier, signature_share);
    }

    // Aggregate. This also verifies each share against the public group
    // material; an invalid share fails here, not at the final verify step.
    let group_signature = frost::aggregate(&signing_package, &signature_shares, &pubkey_package)?;
    Ok((group_signature, pubkey_package))
}

#[test]
fn two_of_three_quorum_signs_and_verifies() {
    let message = b"ZKAC_v0_bulletin_entry_2026_05_18_test_vector";
    let (signature, pubkey_package) = frost_quorum_sign(3, 2, &[1, 2], message)
        .expect("FROST 2-of-3 trusted-dealer flow must succeed");
    assert!(
        pubkey_package
            .verifying_key()
            .verify(message, &signature)
            .is_ok(),
        "aggregate FROST signature must verify under the group public key"
    );
}

#[test]
fn two_of_three_alternate_quorum_signs_and_verifies() {
    let message = b"ZKAC_v0_bulletin_entry_2026_05_18_quorum_2_3";
    let (signature, pubkey_package) = frost_quorum_sign(3, 2, &[2, 3], message)
        .expect("FROST 2-of-3 trusted-dealer flow must succeed");
    assert!(
        pubkey_package
            .verifying_key()
            .verify(message, &signature)
            .is_ok(),
        "any 2-of-3 quorum must produce a valid signature, not just {{1,2}}"
    );
}

#[test]
fn three_of_three_quorum_signs_and_verifies() {
    let message = b"ZKAC_v0_bulletin_entry_2026_05_18_full_quorum";
    let (signature, pubkey_package) = frost_quorum_sign(3, 2, &[1, 2, 3], message)
        .expect("FROST 3-of-3 (over a 2-threshold) flow must succeed");
    assert!(
        pubkey_package
            .verifying_key()
            .verify(message, &signature)
            .is_ok(),
        "a full {{1,2,3}} quorum over a 2-threshold key must verify"
    );
}

#[test]
fn bit_flipped_message_fails_verification() {
    let message = b"ZKAC_v0_bulletin_entry_2026_05_18_tamper_test";
    let (signature, pubkey_package) = frost_quorum_sign(3, 2, &[1, 2], message)
        .expect("FROST 2-of-3 trusted-dealer flow must succeed");

    let mut tampered = message.to_vec();
    tampered[0] ^= 0x01;

    assert!(
        pubkey_package
            .verifying_key()
            .verify(&tampered, &signature)
            .is_err(),
        "a one-bit message tamper must invalidate the signature"
    );
}

#[test]
fn below_threshold_quorum_cannot_complete() {
    // A single signer cannot complete the FROST protocol over a 2-threshold
    // key. The signing-package construction and round-1 commitment step
    // succeed for a single signer, but aggregate must reject the result
    // because FROST requires at least `min_signers` signature shares.
    let message = b"ZKAC_v0_bulletin_entry_2026_05_18_singleton";
    let result = frost_quorum_sign(3, 2, &[1], message);
    assert!(
        result.is_err(),
        "a singleton quorum must not produce a valid FROST aggregate"
    );
}
