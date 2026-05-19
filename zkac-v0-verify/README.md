# zkac-v0-verify

Standalone external verifier for a ZKAC v0 launch bulletin.

## What this is

A small, independent Rust crate that an external auditor can clone, build,
and run against a ZKAC v0 bulletin directory to confirm the recorded
state is internally consistent and authorised by the published threshold
quorum, **without trusting any code from the main `zkac-v0` crate**.

This crate does not link to `zkac-v0`. It depends only on widely-audited
public Rust cryptography crates pinned to the exact versions used by the
main crate:

- `sha2` 0.10.9 — hashchain replay and protocol-text hash.
- `ed25519-dalek` 2.2.0 — aggregate-signature verification. FROST
  aggregate signatures over Ed25519 are syntactically RFC 8032 Ed25519
  signatures, so any conforming verifier accepts them.
- `curve25519-dalek` 4.1.3 — pulled in by `ed25519-dalek`, pinned here
  for reproducibility.
- `hex` 0.4.3 — decoding of hex-encoded files.

## The four checks

Given a bulletin directory containing the six canonical files
(`version.txt`, `log.bin`, `tail.hex`, `group_pubkey.hex`,
`protocol_text.txt`, `protocol_text_hash.hex`), the verifier confirms:

1. `version.txt` (trimmed of one trailing newline) equals `ZKAC-v0`.
2. The SHA-256 hashchain replays from `GENESIS_DIGEST` over the parsed
   log entries and yields exactly the bytes in `tail.hex`. The genesis
   digest is `SHA-256(<empty>)` and is recomputable by any third party.
3. SHA-256 of `protocol_text.txt` equals `protocol_text_hash.hex`.
4. For each log entry, the trailing 64 bytes are an Ed25519 / FROST
   aggregate signature over the preceding bytes, verifying under the
   group public key in `group_pubkey.hex`.

## Build

```
cargo build --release --bin zkac-v0-verify
```

## Use

```
./target/release/zkac-v0-verify /path/to/bulletin-directory
```

On success: exit 0, stdout prints `VERIFIED: <tail_hex>`.
On failure: non-zero exit, stderr prints one line naming the failed check.

## Relationship to `zkac-v0`

The main `zkac-v0` crate **writes** bulletins via `bulletin::write_snapshot`
and provides its own internal verifier via `bulletin::verify_snapshot`.
This crate provides an **independent second implementation** of the
read-and-verify path for external auditors. The independence is the
guarantee: a bulletin that verifies under `zkac-v0-verify` is not just
self-consistent under `zkac-v0`'s own code, but under a different code
path that an auditor can read top-to-bottom in roughly 300 lines.
