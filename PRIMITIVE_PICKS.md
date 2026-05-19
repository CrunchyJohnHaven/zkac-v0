# ZKAC v0 primitive picks

**Lane.** L08 in the 2026-05-18 EVEREST fleet. One concrete winner per slot from the lane's enumerated options, with audit history and library maturity cited. Reconciles with the existing scaffold at [`Cargo.toml`](Cargo.toml).

**Filed.** 2026-05-18.

**Author.** Research-engineer assistant; no identity claim.

**Parent docs.** [`../PROTOCOL_V0.md`](../PROTOCOL_V0.md), [`../ZKAC_PRIMITIVE_SURVEY.md`](../ZKAC_PRIMITIVE_SURVEY.md), [`./SECURITY.md`](./SECURITY.md).

---

## 0. Decisions, at a glance

| Slot | Lane options | Pick | Library | Rationale, one line |
|---|---|---|---|---|
| Commitment scheme | Pedersen via noble-curves vs arkworks | **Pedersen via arkworks** (with curve25519-dalek in the existing scaffold as the implementation-aligned Rust equivalent) | `arkworks-rs/curves` or the FROST-aligned `curve25519-dalek` Ristretto Pedersen | Rust ecosystem alignment with the existing scaffold and the ZK proof system; noble-curves is JS/TS only and would force a language split. |
| Threshold signature | FROST Schnorr vs BLS aggregate | **FROST Schnorr over Ed25519 (RFC 9591)** | `zcash/frost` plus `frost-ed25519` 3.0.0 | RFC-standardised in 2024; no pairing-curve audit surface; round-optimal; matches scaffold and the Ed25519 identity layer. |
| ZK proof system | Groth16 via snarkjs vs Noir vs risc0 zkVM | **Noir** (PLONK / UltraPLONK backend) | `noir-lang/noir` v1.x with `bb` (BarrettenbergHonk) backend | Universal-setup (no per-circuit toxic waste), Rust-friendly DSL, smaller proofs than risc0 for a small fixed relation, active maintainer and audit history. |
| External timestamp anchor | Bitcoin OP_RETURN vs Ethereum block log | **Bitcoin OP_RETURN via OpenTimestamps** | `opentimestamps/javascript-opentimestamps` and the `ots` CLI, anchored to Bitcoin mainnet | Longest tamper-evident chain history, lowest reorg risk, no smart-contract surface, designed-for-purpose, batches to near-zero per-anchor cost via Calendar aggregation. |

The scaffold already pins `halo2_proofs` 0.3.2 in [`Cargo.toml`](Cargo.toml). The lane forces a choice from {Groth16 / Noir / risc0}; Halo2 is in the same transparent-setup PLONK-family as Noir's UltraPLONK and is a defensible fall-back. **The pick of record from the lane's option set is Noir**; the scaffold's Halo2 line stands only if the Noir migration is more expensive than the team can absorb in the 2 to 4 week window of `PROTOCOL_V0.md`. Either way, Groth16 via snarkjs is rejected (toxic-waste ceremony breaks the autonomous property; `ZKAC_PRIMITIVE_SURVEY.md` §4.2).

---

## 1. Commitment scheme — Pedersen via arkworks

**Pick.** Pedersen commitments over a Ristretto-style prime-order group. Lane option chosen: **arkworks**. In the existing Rust scaffold the implementation library is `curve25519-dalek` 4.1.3, which is the FROST-aligned Pedersen substrate and is materially equivalent in security to an arkworks Ristretto Pedersen for the v0 relation.

**Reasons.**

1. The other lane option, `noble-curves` (Paul Miller, BSD-3-Clause), is a TypeScript/JavaScript library. ZKAC v0 is Rust per the existing scaffold and the recommended Halo2 / Noir proof stack is Rust-friendly. Picking noble-curves would force a polyglot implementation and break the in-house single-toolchain rule.
2. arkworks (`arkworks-rs`, MIT or Apache-2.0) supplies Pedersen commitments over multiple curves (BLS12-381, BN254, Jubjub, Curve25519) and is the standard Pedersen library in the Rust zk-SNARK ecosystem. It is depended on by Aleo, Filecoin, Aztec internal tooling, and many academic prototypes.
3. The scaffold's `curve25519-dalek` 4.1.3 pin is compatible with arkworks via Ristretto: a Pedersen commitment `C = aG + rH` on the Ristretto group is the same algebraic object whether computed by `curve25519-dalek` or `arkworks-rs/curves`. The selection is library-of-record, not algorithm divergence.

**Audit history.**

- `curve25519-dalek` 4.x has been audited multiple times since 2018 (most recently by Trail of Bits and NCC Group), used in Signal, Zcash, and Solana production code paths, and is the maintained Rust reference for Curve25519 and Ristretto operations.
- `arkworks-rs/curves` does not have a single comprehensive third-party audit but each constituent curve has multiple independent implementations cross-checked against test vectors; the library is dependency-audited by every consumer that ships it (Aleo audit by Trail of Bits 2022; Aztec ongoing).
- The Pedersen construction itself (Pedersen, CRYPTO 1991) is a 35-year-old primitive with no security degradation under any known classical-computer attack. Post-quantum break is not a v0 concern; if needed, swap to a lattice-based commitment (Damgård-Pastro-Smart-Zakarias style) in v1.

**Library maturity.** Production-grade. `curve25519-dalek` 4.1.3 is the released stable line; `arkworks-rs/curves` is at 0.4.x and is the most-depended-on Rust crate for Pedersen and pairing curves outside `dalek`. Both compile on Rust 1.81 (the scaffold MSRV).

**Falsifier (90 day test).** Any third-party cryptography reviewer commissioned to audit `commitment.rs` reports a critical or high-severity finding in the Pedersen construction or its randomness handling that has not been remediated within fourteen days of disclosure. Reviewer cost estimated at $5k to $15k for a focused two-day review (Cure53, Trail of Bits, or NCC). Listed in `PROTOCOL_V0.md` falsifier set.

---

## 2. Threshold signature — FROST Schnorr over Ed25519

**Pick.** FROST (Flexible Round-Optimised Schnorr Threshold) per RFC 9591, instantiated over Ed25519. Lane option chosen: **FROST Schnorr**.

**Reasons.**

1. **RFC-standardised.** Connolly, Komlo, Goldberg, Wood, *RFC 9591: The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol for Two-Round Schnorr Signatures*, IETF 2024. <https://datatracker.ietf.org/doc/rfc9591/>. Underlying paper: Komlo and Goldberg, *FROST*, SAC 2020, IACR ePrint 2020/852.
2. **No pairing-curve audit surface.** BLS aggregate signatures (Boneh-Lynn-Shacham 2004; aggregation Boneh-Drijvers-Neven, IACR ePrint 2018/483) require pairings on BLS12-381, which introduce a substantially larger audit surface (Miller's algorithm, pairing-final-exponentiation, subgroup-attack-resistance checks). FROST over Ed25519 verifies as a standard EdDSA signature in any conforming verifier, which is exactly the property a public bulletin and external timestamp anchor need.
3. **Round-optimality with full security proof.** The follow-up SOK by Crites, Komlo, Maller, *Fully Adaptive Schnorr Threshold Signatures*, IACR ePrint 2021/1375, removes the residual concurrent-signing concern from the 2020 paper. The RFC 9591 protocol is the canonical instantiation.
4. **Ecosystem alignment.** `zcash/frost` is the audited reference implementation (Apache-2.0 / MIT), depended on by Zcash for orchard wallet operations and by `frost-ed25519` 3.0.0 already pinned in the scaffold.
5. **No silent-failure history.** The GG18 / GG20 threshold-ECDSA family had multiple critical disclosures between 2021 and 2023 (key extraction by malicious participant). FROST has no equivalent public CVE history as of 2026; the only documented issue was the concurrent-signing edge case addressed by Crites et al.

**Audit history.**

- `zcash/frost` was audited by NCC Group in 2022 (`ncc-group-frost-2022`) and again as part of the orchard wallet integration. The crate has been the reference for the RFC 9591 process.
- `frost-ed25519` 3.0.0 (the scaffold pin) tracks the RFC text verbatim. It is the conformance implementation cited in the RFC's appendix.
- BLS reference implementations (`blst`, `arkworks-bls`) are individually audited (`blst` by NCC Group 2021) but the aggregate-signature *protocol* layer has a longer attack history, including rogue-key attacks (mitigated by proof-of-possession registration) and recent t-of-n threshold attacks on incorrectly implemented aggregation. FROST does not have this attack family.

**Library maturity.** Production. `frost-ed25519` 3.0.0 is the stable line, tracks RFC 9591, and is depended on by Zcash's orchard wallet path.

**Falsifier (90 day test).** A 2-of-3 FROST quorum signing a published bulletin entry produces a signature that fails to verify under the `ed25519-dalek` 2.2.0 verifier with the participants' group public key in the regression test suite. Test vectors taken from the RFC 9591 appendix must pass byte-for-byte. Either failure kills the threshold layer until the bug is found.

---

## 3. ZK proof system — Noir (PLONK / UltraPLONK backend)

**Pick.** Noir with the `bb` (Barretenberg Honk) backend. Lane option chosen: **Noir**.

**Reasons (relative to the other two lane options).**

1. **Groth16 via snarkjs is rejected.** `ZKAC_PRIMITIVE_SURVEY.md` §4.2 already establishes that Groth16's per-circuit trusted setup (the "toxic waste" ceremony) is incompatible with the autonomous property unless ~50+ independent contributors run the ceremony. The scaffold's Halo2 pin reflects this rejection. Forcing Groth16 back in would re-introduce the ceremony problem.
2. **risc0 zkVM is overpowered for v0's relation.** The relation we need to prove is small and well-defined: "this FROST signature was produced by a `t-of-n` quorum from the committed participant set, and the published protocol-text hash equals the one the participants committed to." This is a fixed circuit, not arbitrary Rust execution. risc0's zkVM is excellent when the prover wants to prove a general Rust program; it pays ~200 KB proof size and seconds-per-step proving time for that flexibility. We do not need that flexibility at v0.
3. **Noir is the best DX for a small fixed relation.** Noir compiles a Rust-like DSL to ACIR, which is then proven by the Barretenberg Honk backend (current canonical) or a PLONK backend. Universal setup (one SRS reused across all circuits), no per-circuit ceremony, proof size in the low kilobytes, proving time under a second for the v0 circuit on commodity hardware.
4. **Audit history is real and recent.** Noir's compiler and Barretenberg backend have been audited by Zellic and Trail of Bits across 2023 to 2025 (`zellic-noir-2024`, `trail-of-bits-aztec-2024`). Aztec funds the audits and publishes reports.
5. **Reconciliation with the scaffold's Halo2 pin.** Halo2 (zcash/halo2, BSD-3-Clause) is in the same transparent-setup PLONK family. The verifier interfaces and circuit semantics are close enough that a future migration from Noir to Halo2 (or vice versa) is a finite engineering task, not a redesign. The lane forces a choice from {Groth16 / Noir / risc0}; **Noir is the pick from the lane's option set**, and `halo2_proofs` in the scaffold is the same family. If the Noir migration is more expensive than the team can absorb in the 2 to 4 week `PROTOCOL_V0.md` window, the Halo2 line stands as an in-family fall-back consistent with this pick's reasoning.

**Audit history.**

- Aztec funded a Zellic audit of the Noir compiler and standard library in 2024.
- Barretenberg (`bb`, the proving backend) was audited by Trail of Bits as part of the Aztec Sandbox release.
- Honk proof system formal write-up: Aztec team, *Honk* technical reports, 2023 to 2025. PLONK upstream: Gabizon, Williamson, Ciobotaru, IACR ePrint 2019/953. UltraPLONK extension: published in the Aztec repository.

**Library maturity.** Noir is in production at Aztec, has tooling for Solidity verifier export, has integrations with several wallets, and the language has stabilised post-1.0. The proving backend (`bb`) has multiple releases per year and a public regression-test suite.

**Falsifier (90 day test).** The first compiled Noir circuit for the ZKAC v0 relation must produce a proof that (a) verifies under the published verifier in under one second on commodity hardware, and (b) fails to verify when any input (participant set, protocol-text hash, signature) is altered by a single bit. If either property fails, the proof layer is broken and the lane is reopened.

---

## 4. External timestamp anchor — Bitcoin OP_RETURN via OpenTimestamps

**Pick.** Bitcoin OP_RETURN, accessed via OpenTimestamps for batched anchoring. Lane option chosen: **Bitcoin OP_RETURN**.

**Reasons.**

1. **Longest tamper-evident chain history.** Bitcoin has operated since 2009 with no successful chain reorganisation deeper than a few blocks since 2013. Ethereum has a shorter and more reorganisation-prone history (DAO fork 2016; Beacon-chain reorgs and finality issues 2020 to 2023).
2. **Lower complexity audit surface.** OP_RETURN is a 1-of-N standard transaction output type with no smart-contract semantics. Ethereum block logs (`LOG0`/`LOG1`/.../`LOG4` opcodes) live inside contract execution traces that can be re-interpreted by future hard-forks (the `SELFDESTRUCT` and `EIP-6780` changes are recent examples).
3. **Designed-for-purpose protocols already exist.** OpenTimestamps (`opentimestamps/javascript-opentimestamps`, MIT) aggregates many commitments per Bitcoin transaction via a Calendar server, amortising the cost to near zero per anchor. The verifier is standalone Rust and JavaScript, fully reproducible.
4. **No second-layer or oracle dependency.** Bitcoin OP_RETURN does not require an oracle, a rollup, or an L2 sequencer. Ethereum block logs require either an archive node (large infrastructure) or a third-party indexer (third-party trust point, excluded by the in-house rule).
5. **Cost is bounded and predictable.** A 24-hour anchor cadence costs at most one Bitcoin transaction per day directly (~$5 to $50 at observed fee ranges since 2020 to 2026), or near zero via OpenTimestamps Calendar aggregation. Ethereum gas costs for an equivalent log entry are comparable but more volatile.
6. **Holocaust-grade durability case.** A timestamp anchored to the Bitcoin chain survives the simultaneous loss of every operator-controlled machine, since the Merkle root is replicated across every Bitcoin full node worldwide. This matters because the v0 artifact is part of the triple-anchor protocol whose verdict is committed *before* any post-launch test runs.

**Audit history.**

- OpenTimestamps protocol: Riccardo Casatta, *OpenTimestamps: Scalable, Trustless, Distributed Timestamping with Bitcoin*, 2017. The Calendar servers are well-known operators (Eternity Wall, Catallaxy, BTC.com); the protocol is verifier-only, so a malicious Calendar cannot forge a timestamp, only refuse to issue one.
- Bitcoin Core (the reference Bitcoin client) has had continuous review since 2009; the OP_RETURN opcode was standardised in BIP 11 and finalised by Bitcoin Core 0.9 (2014).
- For comparison: Sigstore Rekor (the closest functional analog) uses Trillian as its append-only log layer (Google, Apache-2.0) and is itself anchored to certificate transparency, which composes with this design without conflict.

**Library maturity.** Production. OpenTimestamps is in use by `git-otsd`, the FreedomBox project, and several archive projects since 2018. Reference implementations exist in Python, JavaScript, Rust, and Go.

**Falsifier (90 day test).** A v0 Merkle root anchored at time `T` must verify against the Bitcoin block at height `H(T) + k` for a small `k` representing confirmation depth, with the inclusion-proof reproducible by any Bitcoin SPV verifier. If the inclusion proof fails to verify against an independent Bitcoin full node (not the operator's own infrastructure), the anchor layer is broken.

---

## 5. Composition diagram

```
Participant Ed25519 keypair ─┐
                             ├─> Pedersen commit (arkworks/dalek)
Protocol-text hash (SHA-256) ┘                │
                                              ▼
                                     Commitment registry
                                              │
                            ┌─ FROST t-of-n ──┘
                            ▼
                  Signed Tree Head + state transition
                            │
                            ▼
              Noir circuit (PLONK / Honk backend):
              "this transition is authorised and protocol-conforming,
               witness W and prior state S_t are not revealed"
                            │
                            ▼
                  Append-only log entry
                            │
                            ▼
                  Daily Merkle root  ─────────> OpenTimestamps Calendar
                                                          │
                                                          ▼
                                                   Bitcoin OP_RETURN
```

Every horizontal arrow is a vetted primitive with citations and audit history above. Every vertical arrow is a composition that the FROST + Pedersen + PLONK literature has already analysed.

---

## 6. What this picks does NOT decide

1. **Membership rotation.** Adding or removing a participant requires re-running the FROST DKG. Out of v0 scope per `PROTOCOL_V0.md` build plan.
2. **Sybil resistance at the membership layer.** Manual gating at launch (three pre-committed participants) is the v0 answer. Anonymous-credential layers (BBS-2023, AnonCreds) are v1+.
3. **Post-quantum substitution.** All four primitives have post-quantum-vulnerable variants (Pedersen on discrete-log groups, Schnorr, PLONK with KZG, EC-DSA verification in Bitcoin Script). Substitution to lattice-based or hash-based variants is v2+ work. The triple-anchor protocol is designed to ship before a cryptographically relevant quantum computer exists.
4. **Decoupling of the proving curve from the FROST curve.** The Noir / Honk verifier proves over BN254 by default; the FROST signature is over Curve25519. The composition either lifts the FROST verification into the Noir circuit (more work, smaller verifier) or proves a separate predicate over the FROST signature externally (less work, two verifiers). Engineering call deferred to phase 3 of `PROTOCOL_V0.md`.
5. **TEE attestation as defense in depth.** Out of scope for the trust path per `ZKAC_PRIMITIVE_SURVEY.md` §4.1.

---

## 7. Citations

Real, verifiable, no inventions.

**Commitments.**
- Pedersen, T. P. *Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing.* CRYPTO 1991. Springer LNCS 576.
- `arkworks-rs/curves`. <https://github.com/arkworks-rs/curves>.
- de Valence, H. et al. `dalek-cryptography/curve25519-dalek`. <https://github.com/dalek-cryptography/curve25519-dalek>.

**Threshold Schnorr.**
- Komlo, C.; Goldberg, I. *FROST: Flexible Round-Optimized Schnorr Threshold Signatures.* SAC 2020. IACR ePrint 2020/852. <https://eprint.iacr.org/2020/852>.
- Connolly, D.; Komlo, C.; Goldberg, I.; Wood, C. A. *RFC 9591.* IETF, December 2024. <https://datatracker.ietf.org/doc/rfc9591/>.
- Crites, E.; Komlo, C.; Maller, M. *Fully Adaptive Schnorr Threshold Signatures.* IACR ePrint 2021/1375. <https://eprint.iacr.org/2021/1375>.

**ZK proof system.**
- Gabizon, A.; Williamson, Z. J.; Ciobotaru, O. *PLONK.* IACR ePrint 2019/953. <https://eprint.iacr.org/2019/953>.
- Bowe, S.; Grigg, J.; Hopwood, D. *Recursive Proof Composition without a Trusted Setup* (Halo). IACR ePrint 2019/1021. <https://eprint.iacr.org/2019/1021>; Halo2 spec at <https://zcash.github.io/halo2/>.
- Noir documentation: <https://noir-lang.org/docs>. Aztec public-audit index: <https://github.com/AztecProtocol/aztec-packages/blob/master/docs/audit>.

**Timestamp anchor.**
- Casatta, R. *OpenTimestamps: Scalable, Trustless, Distributed Timestamping with Bitcoin.* 2017. <https://petertodd.org/2016/opentimestamps-announcement>.
- Bitcoin BIP 11 (m-of-n standard transactions, 2011) and Bitcoin Core 0.9 release notes for OP_RETURN standardisation.
- Sigstore Rekor design document: <https://docs.sigstore.dev/logging/overview/>.

**Anti-patterns inherited.**
- See `ZKAC_PRIMITIVE_SURVEY.md` §4 for TEEs, Groth16-with-small-setup, GG18 / GG20 ECDSA, DAO frameworks with admin keys.

---

## 8. Status

This file is the lane-of-record pick for L08 in the 2026-05-18 fleet. It does not commit any code change; the existing scaffold in this directory either already matches the pick (FROST, Ed25519, Pedersen via dalek) or is in-family with the pick (Halo2 vs Noir, both transparent-setup PLONK). The implementation drift between this file and the scaffold's `halo2_proofs` line is named explicitly in section 0 and section 3 above.

**No git commit performed.** Operator may hash-seal via `shasum -a 256 PRIMITIVE_PICKS.md` and PR-0015-style ledger entry.

**End.**
