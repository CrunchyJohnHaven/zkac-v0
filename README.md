# ZKAC v0 — Zero-Knowledge Autonomous Collective, reference scaffold

Working source code for ZKAC v0, the threshold-cryptographic cooperative-collective primitive launched 2026-05-19T03:32:59 UTC.

The first launch bulletin (publicly verifiable, OpenTimestamps-anchored to Bitcoin) is at:
  https://github.com/CrunchyJohnHaven/zkac-v0-launch-2026-05-18

## What you get

- `zkac-v0/` — the main crate. Pedersen commits + Pedersen-VSS DKG + FROST 2-of-3 Schnorr threshold signatures + SHA-256 hashchain + public bulletin + OpenTimestamps anchor + standalone `genesis` ceremony binary.
- `zkac-v0-verify/` — sibling crate, zero dependency on the main crate. Reads a bulletin produced by the genesis binary and returns deterministic VERIFIED-or-error output. Third-party-audit-grade verifier.

## Build & verify

```bash
cd zkac-v0 && cargo build --release --bin genesis
cd ../zkac-v0-verify && cargo build --release --bin zkac-v0-verify

git clone https://github.com/CrunchyJohnHaven/zkac-v0-launch-2026-05-18 /tmp/zkac-launch
./zkac-v0-verify/target/release/zkac-v0-verify /tmp/zkac-launch
# expect: VERIFIED: f6c78f475ae06bb760f89fcf5b1e411a09444d7745b320e21b695e58566403e5
```

## Discipline

- 76 tests, 0 failed across 14 test targets at v0.0.1.
- `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`.
- Pinned exact crypto-crate versions; no surprise upgrades.
- Real-cryptography substrate, not a simulator.

License: MIT OR Apache-2.0.
