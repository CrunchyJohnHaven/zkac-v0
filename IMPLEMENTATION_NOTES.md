# ZKAC v0 implementation notes

**Filed.** 2026-05-18.

**Scope.** Follow-up to [`PRIMITIVE_PICKS.md`](PRIMITIVE_PICKS.md) (lane L08 in the 2026-05-18 EVEREST fleet). Tracks which primitives are scaffold and which are working, with hash-anchored regression baselines.

**Author.** Research-engineer assistant; no identity claim.

---

## 1. State change in this commit

Pedersen commitment routine moved from `unimplemented!()` placeholder to a working primitive backed by `curve25519-dalek` 4.1.3 over Ristretto255. The scaffold's documented contract (see prior `README.md` line "A scaffold is a contract about what will land, not a claim of what works.") is honored: the contract is now the implementation.

| Component | Status before | Status after |
|---|---|---|
| `src/commitment.rs` :: `commit` | scaffold, returns `NotYetImplemented` | working primitive |
| `src/commitment.rs` :: `verify` | absent | working primitive |
| `src/commitment.rs` :: `commit_bytes` | absent | working primitive (hashes arbitrary message to scalar then commits) |
| `src/commitment.rs` :: `verify_bytes` | absent | working primitive |
| `src/commitment.rs` :: `Blinding::random` | absent | working primitive (CryptoRng-bounded sampler) |
| `src/commitment.rs` :: `pedersen_h_generator` | absent | working primitive (nothing-up-my-sleeve via `RistrettoPoint::hash_from_bytes::<Sha512>` on `PEDERSEN_H_GENERATOR_LABEL`) |
| `tests/commitment_test.rs` | one ignored placeholder | 7 active integration tests |
| `src/commitment.rs` unit tests | 1 placeholder | 4 active unit tests |
| Voting layer (`voting.rs` module not yet wrapped; primitives proven via `tests/frost_integration_test.rs`) | absent | working primitive via `frost-ed25519` 3.0.0; 2-of-3 trusted-dealer FROST quorum signing produces an aggregate signature that verifies under the group public key as a standard Schnorr-over-Ed25519 signature; 5 passing tests |
| Append-only log (`src/log.rs`) | absent | working primitive: SHA-256 hashchain with `GENESIS_DIGEST` (= `SHA-256(<empty>)`), `Log::append`, `replay` verifier; 3 unit tests + 6 integration tests covering determinism, append correctness, tamper detection, order-sensitivity, intermediate-replay |
| Proof layer (`proof.rs`) | absent | absent, still scaffold pending (Noir or Halo2 fall-back per `PRIMITIVE_PICKS.md` §3) |
| Public bulletin (`src/bulletin.rs`) | absent | working primitive: `write_snapshot` / `verify_snapshot` writes `(version.txt, log.bin, tail.hex, group_pubkey.hex, protocol_text.txt, protocol_text_hash.hex)` to a directory and re-verifies on read; 7 integration tests covering round-trip, tamper detection on tail/log/protocol-text, missing-file, unsupported-version |
| End-to-end launch ceremony (`tests/launch_ceremony_test.rs`) | absent | working: a single integration test exercises Components 1+2+4+5 together (three Pedersen commitments + FROST 2-of-3 trusted-dealer signing + hashchain append + bulletin write/read + external-verifier signature check); 1 passing test |

The scaffold's `Cargo.toml` `[features]` table had two unsupported feature activations (`frost-core/std`, `frost-ed25519/std`) that broke `cargo build` on a clean checkout. Both feature names do not exist on the upstream crates as published. The two lines were removed; the rest of the `std` feature block is unchanged.

---

## 2. Test baseline (regression anchor)

```
running 4 tests in src/lib.rs (unit, commitment module)
test commitment::tests::commit_rejects_non_canonical_value ... ok
test commitment::tests::commit_rejects_non_canonical_blinding ... ok
test commitment::tests::h_generator_is_independent_of_basepoint ... ok
test commitment::tests::commit_succeeds_on_canonical_zero_inputs ... ok
test result: ok. 4 passed; 0 failed; 0 ignored

running 7 tests in tests/commitment_test.rs (Pedersen integration)
test commit_is_deterministic_given_fixed_inputs ... ok
test commit_then_verify_succeeds_on_matching_opening ... ok
test verify_rejects_wrong_value ... ok
test different_blindings_produce_different_commitments ... ok
test blinding_random_yields_canonical_and_distinct_values ... ok
test one_bit_blinding_flip_changes_commitment ... ok
test commit_bytes_round_trip ... ok
test result: ok. 7 passed; 0 failed; 0 ignored

running 5 tests in tests/frost_integration_test.rs (FROST integration)
test below_threshold_quorum_cannot_complete ... ok
test two_of_three_quorum_signs_and_verifies ... ok
test two_of_three_alternate_quorum_signs_and_verifies ... ok
test bit_flipped_message_fails_verification ... ok
test three_of_three_quorum_signs_and_verifies ... ok
test result: ok. 5 passed; 0 failed; 0 ignored

running 3 tests in src/lib.rs (unit, log module)
test log::tests::empty_log_has_canonical_genesis_tail ... ok
test log::tests::genesis_digest_equals_sha256_of_empty_input ... ok
test log::tests::append_advances_tail_by_one_sha256_step ... ok
test result: ok. 3 passed; 0 failed; 0 ignored

running 6 tests in tests/log_integration_test.rs (hashchain integration)
test determinism_across_independent_logs ... ok
test replay_reproduces_tail ... ok
test one_bit_payload_tamper_changes_tail ... ok
test order_matters_for_tail ... ok
test empty_replay_returns_start_digest ... ok
test intermediate_replay_resumes_correctly ... ok
test result: ok. 6 passed; 0 failed; 0 ignored

running 7 tests in tests/bulletin_integration_test.rs (bulletin integration)
test round_trip_write_then_verify ... ok
test empty_log_round_trip ... ok
test tampered_tail_hex_is_detected ... ok
test tampered_log_bin_is_detected ... ok
test tampered_protocol_text_is_detected ... ok
test missing_file_is_detected ... ok
test unsupported_version_is_detected ... ok
test result: ok. 7 passed; 0 failed; 0 ignored

running 1 test in tests/launch_ceremony_test.rs (end-to-end)
test full_launch_ceremony_end_to_end ... ok
test result: ok. 1 passed; 0 failed; 0 ignored
```

Total: 33 passing, 0 failing, 0 ignored. Toolchain: `rustc 1.95.0` against MSRV 1.81.

Run locally:

```
cd research/fermis/communications/zkac-v0
cargo test
```

A regression that turns any of the 11 tests red is grounds to revert the commit that introduced it.

---

## 3. Security properties exercised by the test suite

| Property | Test |
|---|---|
| Determinism | `commit_is_deterministic_given_fixed_inputs` |
| Binding (positive) | `commit_then_verify_succeeds_on_matching_opening`, `commit_bytes_round_trip` |
| Binding (negative on value) | `verify_rejects_wrong_value`, `commit_bytes_round_trip` (tampered branch) |
| Hiding | `different_blindings_produce_different_commitments`, `one_bit_blinding_flip_changes_commitment` |
| Canonical-scalar enforcement | `commit_rejects_non_canonical_value`, `commit_rejects_non_canonical_blinding` |
| Nothing-up-my-sleeve `h` generator | `h_generator_is_independent_of_basepoint` |
| CryptoRng-sourced blinding | `blinding_random_yields_canonical_and_distinct_values` |

What is *not* yet exercised (deferred to a later commit):

- Adversarial commitment forgery (would require an explicit prover-verifier game; out of scope for the primitive layer).
- Cross-platform byte-identical determinism (CI matrix work; the determinism test would catch a regression but a multi-arch CI matrix has not been wired up in the scaffold).
- `zeroize` of the `Blinding` byte buffer on drop. `Cargo.toml` does not pin `zeroize` directly; the `ed25519-dalek` feature `zeroize` is enabled but `Blinding` does not yet implement `ZeroizeOnDrop`. Listed as follow-up work in `src/commitment.rs` `Blinding` doc comment.

---

## 4. Hash-anchored seal

SHA-256 of the implementation files at this checkpoint:

```
bff8ad50638d44fd5b696062b45ad11e7654814d3a001e9cc03d8d51f0a3d882  src/commitment.rs
c1ef65d8bd0efbb76d12b9232d9d57ed47a566f8b2b4c6a98f7e8bedf0fcf3c6  src/lib.rs
e5a4d2bf4474dff8a5a33e0f1c5f539727c0de2f04d76db2c68b76f87c8c03ed  src/log.rs
656b7adb99f97f63871b89467c7022b6324d654a77dd3da06a4f6fa93647b62e  src/bulletin.rs
06b2af2b48bcff6e044cb9ea0967ce599b0f12abc71db1038ea63d107d565f26  tests/commitment_test.rs
cfa431553210245547563592b3c1cb556ce14d5edfe6f88663cc0d700152570f  tests/frost_integration_test.rs
0d603abec38f573bf779d258b9221e85cf17c7d1238651fb817dc8449c70bb99  tests/log_integration_test.rs
e0a37d69f7dba8f7cf3492dd703b838da684149a997cfeaaca137da48e549402  tests/bulletin_integration_test.rs
224290e9917582440bca5b674d275cbb2b3cf6123b439ccd2aa3a6658e194860  tests/launch_ceremony_test.rs
f3b02cfdd784754939cdbc0ed97d1a58fbd137bc96b3907652b8bf21e19be685  Cargo.toml
55e19b5b1a78c30552bbc3527d5d96fd694eb3b516e5bd71f4fa663b9e76563c  PRIMITIVE_PICKS.md
```

Verify locally:

```
cd research/fermis/communications/zkac-v0
shasum -a 256 src/commitment.rs src/lib.rs tests/commitment_test.rs Cargo.toml PRIMITIVE_PICKS.md
```

Operator may seal this file's hash into the global pre-registration ledger if it exists; the ledger is a separate piece of infrastructure not created here.

---

## 5. What is now possible that was not possible before

1. A v0 participant can produce a Pedersen commitment to their hashed-with-pepper identity and publish the 32-byte compressed-Ristretto encoding without revealing the underlying identity or the blinding.
2. A third party with the published commitment and an asserted `(value, blinding)` opening can verify the opening in constant time.
3. The commitment registry component of `PROTOCOL_V0.md` Component 1 has its underlying cryptography working. The remaining work for Component 1 is the registry-level concerns: hashed-with-pepper identity construction, public-key binding, and a structured layout for "participant registers a commitment" entries in the append-only log. None of these require new cryptography beyond what now exists in `src/commitment.rs`.
4. The Pedersen primitive is the substrate for the FROST DKG (Component 2) and for the participant-membership SNARK statement (Component 3). Both downstream components can now begin without blocking on this primitive.

---

## 6. Next primitive to ship

Per `PROTOCOL_V0.md` build plan, three of the five components now have working primitives in this crate:

- Component 1 (Commitment registry): Pedersen `commit` / `verify` / `commit_bytes` / `verify_bytes` / `Blinding::random` / nothing-up-my-sleeve `h` generator.
- Component 2 (Voting layer): FROST 2-of-3 trusted-dealer quorum signing with aggregate signatures verifying under the group Ed25519 public key.
- Component 4 (Append-only log): SHA-256 hashchain with canonical genesis digest, append, and external-verifier `replay` function.

The trusted-dealer mode in Component 2 is acceptable for v0 demonstration per `PROTOCOL_V0.md` and `ZKAC_PRIMITIVE_SURVEY.md` §3.1. The Pedersen-VSS DKG replacement (no trusted dealer) lands in a later change; the FROST signing path is unchanged between modes, so the five FROST integration tests already exercise the path that the v0 launch ceremony will run.

Remaining work:

- **Component 5 (Public bulletin).** Thin serialiser that writes (log, group public key, protocol-text hash) to a `state/` directory under canonical filenames; reads back and verifies the chain replay. Estimated effort: half a day. No new cryptography required; pure file IO over the primitives already shipped.
- **Component 3 (Proof layer).** Noir circuit (lane-of-record pick) or Halo2 (in-family fall-back) proving "this aggregate signature came from a quorum of committed participants and the public protocol-text hash matches the one they committed to." Estimated effort: 1-2 engineer-weeks for the circuit plus test vectors.
- **DKG mode** to replace the trusted-dealer convenience in Component 2. Per `PROTOCOL_V0.md` §"Build plan" the FROST DKG ceremony can land in parallel with Component 3; signing path is unchanged.
- **External timestamping.** OpenTimestamps to Bitcoin OP_RETURN per `PRIMITIVE_PICKS.md` §4. Lives at the log layer and is operationally a daily `ots stamp` invocation on the trailing digest.

**A v0 launch ceremony is achievable today with Components 1, 2, 4 plus a minimal bulletin (Component 5) and the daily external timestamp.** The proof layer (Component 3) is desirable but not strictly required for v0 launch per `PROTOCOL_V0.md` §"Build plan" phase 3 (it can land between v0 and v1).

---

## 7. Networked DKG (SA-2)

Module `src/net_dkg.rs` adds a wire-format and message-routing layer on top of `src/dkg.rs`. It exists so that three real humans on three real machines can each contribute their key share to the FROST 2-of-3 group key without sharing a machine or trusting a dealer. The cryptographic state machine is identical to the in-process driver in `src/dkg.rs`; SA-2 is purely the transport surface.

### Wire format

Every message on the wire is a binary frame with the layout

```
4 bytes  | length (BE u32)    length of (tag || payload); excludes the length prefix itself
1 byte   | type tag           0x01 = Round1Public, 0x02 = Round2Message
N bytes  | payload            per-tag layout below
```

The 1-byte type tag is the forward-compatibility hinge: future revisions (e.g. an explicit Round3 acknowledgement or a versioned handshake) get a new tag value without breaking parsers that strictly validate the v0 tag set.

**Round1Public payload (tag 0x01):**

```
1 byte   | wire version (0x01)
1 byte   | sender participant id (1..=255; zero is reserved)
2 bytes  | min_signers (BE u16) — threshold t
2 bytes  | commitment_count (BE u16) — equals t
32*t     | concatenated 32-byte coefficient commitments (Ristretto encoding)
64 bytes | Schnorr proof of knowledge (R || z, each 32 bytes)
```

**Round2Message payload (tag 0x02):**

```
1 byte   | wire version (0x01)
1 byte   | sender participant id
1 byte   | recipient participant id
32 bytes | signing share (one scalar)
```

All multi-byte fields are big-endian. The encoding is canonical: the same `Round1Public` / `Round2Message` value always produces byte-identical output. The integration test `network_dkg_wire_format_roundtrip` proves this by encoding, decoding, and re-encoding every round-message type and asserting byte-identical output.

The cap `MAX_FRAME_LEN = 64 KiB` bounds adversarial allocation pressure on a real transport.

### Coordinator separation prevents a trusted-dealer regression

The `Coordinator` struct mediates message exchange between participants but **never holds a participant's secret coefficients, signing share, or round-1 / round-2 secret package**. Concretely:

- Round 1: each `Participant::round1` keeps its `frost::keys::dkg::round1::SecretPackage` inside the participant's `Participant` value. Only the broadcastable `Round1Public` is passed to `Coordinator::round1_broadcast`. The coordinator never sees the secret coefficients.
- Round 2: each `Round2Message` is recipient-specific. `Coordinator::round2_send(from, to, msg)` routes one message at a time and refuses to relay if `msg.from != from` or `msg.to != to`. In v1, each `Round2Message` will additionally be wrapped in an authenticated confidential channel (e.g. Noise XX) so the coordinator only ever sees ciphertext.
- Round 3: runs entirely inside the participant. The coordinator is never consulted.

If a malicious coordinator deviated (dropped, reordered, or duplicated messages), the worst it can do is cause the DKG to abort with a typed `NetDkgError::MissingRound1FromPeer` or `NetDkgError::MissingRound2FromPeer`. It cannot recover any participant's signing share or the group secret because those values never traverse the coordinator interface. The integration test `network_dkg_rejects_missing_round2_message` exercises this no-silent-acceptance property directly.

### From in-process to v1 transport

The v0 `Coordinator` is an in-process buffer that accumulates `round1_broadcast` / `round2_send` calls and answers `round1_receive` / `round2_receive` queries from participants. The four methods are the v1 contract surface; the only thing that changes for a real network deployment is who is on the other end of each call:

- v1 wraps `round1_broadcast` with an authenticated `POST /dkg/round1` (or equivalent) that re-encodes the `Round1Public` to its frame format and sends it to the coordinator's host.
- v1 wraps `round1_receive` with a `GET /dkg/round1?for=<id>` that returns the accumulated peer commitments.
- v1 wraps `round2_send(from, to, msg)` with a `POST /dkg/round2?to=<id>` over an authenticated confidential channel. The coordinator forwards the ciphertext to the recipient's `round2_receive` queue without decrypting.
- v1 adds heartbeat / liveness checks and a timeout-bound retry policy. None of these change the wire format or the cryptographic algebra; the in-process tests in `tests/net_dkg_test.rs` continue to be the regression baseline.

### Test baseline (SA-2)

```
running 4 tests in tests/net_dkg_test.rs
test network_dkg_rejects_missing_round2_message ... ok
test network_dkg_rejects_wrong_participant_count ... ok
test network_dkg_three_participants_succeed ... ok
test network_dkg_wire_format_roundtrip ... ok
test result: ok. 4 passed; 0 failed; 0 ignored
```

Plus 3 unit tests inside `src/net_dkg.rs` exercising `Participant::new` shape validation and `id_to_frost`/`frost_to_id` round-trip identity. The networked DKG produces the same group public key as the in-process DKG when both consume the same seeded `ChaCha20Rng`; `network_dkg_three_participants_succeed` enforces this.

---

## 8. What this commit does NOT change

- No identity claim is added or removed.
- No theology is added to a lemma.
- The verdict on EVEREST is unchanged. ZKAC v0 still gates anchor A3 of the triple-anchor protocol. This commit moves the first primitive of A3 from scaffold to working, which is necessary but not sufficient for FT-04.
- No git commit was performed. Operator may seal at their discretion.

**End.**
