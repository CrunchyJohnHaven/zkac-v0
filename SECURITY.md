# ZKAC v0 security ground rules

Parent specification: [`../PROTOCOL_V0.md`](../PROTOCOL_V0.md). Primitive
justification: [`../ZKAC_PRIMITIVE_SURVEY.md`](../ZKAC_PRIMITIVE_SURVEY.md).

This file is the standing security contract for anything that lands in
`zkac-v0/`. It is binding on every contribution.

## Standing constraints (verbatim from `.cursor/rules/secure-development.mdc`)

Security is the first priority. Prefer safer defaults over speed or
convenience. When security conflicts with another goal, resolve in favor of
security unless an explicit, documented risk acceptance exists.

Treat security mistakes as unacceptable in new or changed code. Align with the
project threat model in `infra/SECURITY.md` where it applies.

### Secrets and configuration

- Never commit secrets, API keys, passwords, private keys, or session
  material. Use env or Secret Manager patterns already in the repo.
- Never log secrets, tokens, full session cookies, or raw PII in application
  logs or client-visible errors.
- Never put secrets in client-side bundles, public repos, or Terraform
  `tfvars` that get committed.

### Input, output, and trust

- SQL: use parameterized queries or ORM bindings; do not concatenate user
  input into SQL.
- Shell or commands: avoid `exec` with unsanitized user strings; prefer fixed
  commands and validated args.
- HTML and URLs: sanitize or encode for context; avoid
  `dangerouslySetInnerHTML` with untrusted content.
- Auth: enforce authorization on sensitive routes and server actions; do not
  rely on client-only checks for security.
- Redirects and open URLs: validate targets; block open redirects to arbitrary
  domains.

### Crypto and sessions

- Use vetted libraries for hashing, tokens, and crypto; do not invent custom
  crypto.
- Session cookies: `HttpOnly`, `Secure`, `SameSite` as appropriate for the
  app.

### Dependencies and supply chain

- Before merging work that adds or upgrades dependencies, check for known
  issues (`cargo audit`; review CI or Dependabot output when present).
- Do not add dependencies with known critical vulnerabilities without a plan
  to fix or replace.
- Prefer minimal dependency surface for security-sensitive paths.

### When unsure

- Prefer the safer default (deny, validate, least privilege).
- For auth, crypto, or infra changes that widen exposure, call out risks
  explicitly in the PR and match existing patterns in this codebase.

## Primitive-to-library map (binding for v0)

Every cryptographic primitive used in this crate must come from one of the
libraries listed below, at the exact pinned version in
[`Cargo.toml`](Cargo.toml). If a future change needs a primitive that is not
on this list, that change must extend this file first, then ship.

| Primitive | Library | Version | License | Source citation |
|---|---|---|---|---|
| Pedersen commitments over Ristretto255 | `curve25519-dalek` | 4.1.3 | BSD-3-Clause | Pedersen, CRYPTO 1991; library at `github.com/dalek-cryptography/curve25519-dalek` |
| Ristretto255 group operations | `curve25519-dalek` | 4.1.3 | BSD-3-Clause | de Valence et al., `ristretto.group` |
| Ed25519 signatures (per-participant identity) | `ed25519-dalek` | 2.2.0 | BSD-3-Clause | RFC 8032 |
| Threshold Schnorr signatures (collective voting) | `frost-ed25519` over `frost-core` | 3.0.0 | MIT OR Apache-2.0 | Komlo and Goldberg, IACR ePrint 2020/852; standardised in RFC 9591 (2024) |
| Pedersen-VSS distributed key generation | `frost-core` (built-in DKG) | 3.0.0 | MIT OR Apache-2.0 | Pedersen, CRYPTO 1991; Gennaro et al., J. Cryptology 2007 |
| SHA-256 (hashchain, hash-with-pepper identity, Merkle leaves) | `sha2` | 0.10.9 | MIT OR Apache-2.0 | RustCrypto |
| Zero-knowledge proof system (no trusted setup) | `halo2_proofs` | 0.3.2 | MIT OR Apache-2.0 | Bowe, Grigg, Hopwood, IACR ePrint 2019/1021 |
| Constant-time comparison primitives | `subtle` | 2.6.1 | BSD-3-Clause | dalek cryptography |
| RNG trait (pinned to dalek's expected major) | `rand_core` | 0.6.4 | MIT OR Apache-2.0 | rust-random project |

There is intentionally no entry for:

- Groth16 (per-circuit toxic-waste ceremony; breaks the autonomous property
  per [`../ZKAC_PRIMITIVE_SURVEY.md`](../ZKAC_PRIMITIVE_SURVEY.md) section
  4.2).
- GG18 or GG20 threshold ECDSA (silent failure modes documented in survey
  section 4.3).
- Any TEE-backed primitive as a root of trust (survey section 4.1).
- Any hosted SaaS oracle (survey section 4.6; also forbidden by
  `.cursor/rules/in-house.mdc`).

## Threat model deltas specific to ZKAC v0

The repository-wide threat model lives in `infra/SECURITY.md`. The following
deltas apply only to this crate.

1. Private state. Per-participant signing shares, Pedersen openings, and DKG
   transcripts are private. They must never leave the participant's local
   process and must never enter any log, error message, or test fixture
   committed to git.
2. Public state. The committed protocol text, the participant commitment set,
   the transparency log Signed Tree Heads, and the SNARK proofs are public.
   They are expected to be verifiable by a non-participant who only has a
   clone of the repository.
3. Hash-with-pepper identities. Participant identities are committed under
   SHA-256 with a per-deployment pepper. The pepper is configuration, not a
   secret in the cryptographic sense, but it must not be committed to a
   public repo before the participant set is fixed; rotation invalidates
   prior identity hashes.
4. Quorum invariants. v0 fixes `N = 3` participants and threshold `t = 2`.
   Any change to these constants is a protocol change, not a configuration
   change, and requires the same threshold-signed protocol amendment as any
   other protocol change.
5. External timestamping. The Merkle roots of the transparency log are the
   only data that ever leave the operator-controlled environment. They
   contain no PII and no commitment material. External timestamping
   destinations must be append-only and not under operator control (the
   point of the publication).
6. Test vectors. Any deterministic randomness used in tests must come from a
   seeded `rand_chacha::ChaCha20Rng` declared in the test file. Never use a
   real-randomness-source-seeded RNG in tests committed to git.

## Disclosure

Security issues in this crate should be reported per the parent repository's
security policy (`infra/SECURITY.md`). Until v0 has been independently
reviewed, do not announce production use.
