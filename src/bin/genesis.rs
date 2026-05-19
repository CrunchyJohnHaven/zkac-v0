//! `genesis` — operator-facing launch-ceremony binary for ZKAC v0.
//!
//! Parent spec: `PROTOCOL_V0.md` §"Build plan" phase 5 (Launch). This
//! binary is the engineering critical path described by
//! `tests/launch_ceremony_test.rs`, packaged as a single CLI that an
//! operator can run on the day of the launch ceremony. It performs:
//!
//!   1. Read three participant identity strings.
//!   2. Read the agreed protocol text from a file.
//!   3. Each participant produces a Pedersen commitment over a
//!      hashed-with-pepper identity together with the SHA-256 hash of the
//!      protocol text. (For v0 the per-participant signing public key is
//!      modelled by the identity string; the binding to the FROST group
//!      verifying key is global, written into the bulletin once.)
//!   4. FROST 2-of-3 key generation via the Pedersen-VSS DKG in
//!      `src/dkg.rs` (B-L01). No trusted dealer; no single participant
//!      ever holds the full signing key. See `PRIMITIVE_PICKS.md` §2.
//!   5. Canonicalise the launch entry: three commitments || protocol-text
//!      hash. This is byte-identical to the canonicalisation in
//!      `tests/launch_ceremony_test.rs`, so the bulletin written here
//!      replays under the same external verifier.
//!   6. 2-of-3 FROST signature over the launch entry.
//!   7. Append `(launch_entry || group_signature_bytes)` to a SHA-256
//!      hashchain.
//!   8. Write the bulletin to `--bulletin-dir`.
//!   9. Optionally invoke the OpenTimestamps anchor on the bulletin tail
//!      digest (`--anchor`), via `src/anchor.rs` (B-L03). The receipt is
//!      stored next to the anchored file inside the bulletin directory.
//!
//! On success the binary prints a single-screen summary and exits 0. On
//! any failure it prints a one-line error to stderr and exits non-zero.

#![forbid(unsafe_code)]
#![deny(unused_must_use)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use frost_ed25519 as frost;
use rand_core::OsRng;
use sha2::{Digest, Sha256};

use zkac_v0::anchor::{anchor_bulletin_tail, AnchorError};
use zkac_v0::bulletin::write_snapshot;
use zkac_v0::commitment::{commit_bytes, Blinding};
use zkac_v0::dkg::{run_local_dkg, DkgError, V0_MAX_SIGNERS, V0_MIN_SIGNERS};
use zkac_v0::log::{Entry, Log};

/// Domain-separation pepper for the launch ceremony identity hash. Public
/// constant in this v0 binary; in production each participant derives a
/// per-launch pepper from local entropy and the protocol-text hash and
/// never publishes it. The binding to the operator's identity string is
/// the same either way.
const GENESIS_IDENTITY_PEPPER: &[u8] = b"ZKAC_v0_GENESIS_BINARY_IDENTITY_PEPPER_v1";

/// Errors returned by the ceremony path.
///
/// Each variant maps to a one-line, non-panic error written to stderr by
/// `main`. All fallible primitives (file IO, FROST, commitment, bulletin)
/// are converted into this enum; no `unwrap` is used in the happy path.
#[derive(Debug)]
enum GenesisError {
    /// CLI usage error: bad flag, missing value, wrong participant count.
    Usage(String),
    /// File IO failure (read protocol text, write bulletin file).
    Io { context: &'static str, source: io::Error },
    /// Pedersen commitment routine rejected a blinding or value.
    Commitment(zkac_v0::commitment::CommitmentError),
    /// FROST keygen, signing, or aggregation failed.
    Frost(frost::Error),
    /// Bulletin write rejected the snapshot.
    Bulletin(zkac_v0::bulletin::BulletinError),
    /// Pedersen-VSS DKG failed (`run_local_dkg`).
    Dkg(DkgError),
    /// OpenTimestamps anchor failed (`anchor_bulletin_tail`).
    Anchor(AnchorError),
}

impl fmt::Display for GenesisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "usage: {msg}"),
            Self::Io { context, source } => write!(f, "io ({context}): {source}"),
            Self::Commitment(err) => write!(f, "commitment: {err}"),
            Self::Frost(err) => write!(f, "frost: {err}"),
            Self::Bulletin(err) => write!(f, "bulletin: {err:?}"),
            Self::Dkg(err) => write!(f, "dkg: {err}"),
            Self::Anchor(err) => write!(f, "anchor: {err}"),
        }
    }
}

impl From<zkac_v0::commitment::CommitmentError> for GenesisError {
    fn from(err: zkac_v0::commitment::CommitmentError) -> Self {
        Self::Commitment(err)
    }
}

impl From<frost::Error> for GenesisError {
    fn from(err: frost::Error) -> Self {
        Self::Frost(err)
    }
}

impl From<zkac_v0::bulletin::BulletinError> for GenesisError {
    fn from(err: zkac_v0::bulletin::BulletinError) -> Self {
        Self::Bulletin(err)
    }
}

impl From<DkgError> for GenesisError {
    fn from(err: DkgError) -> Self {
        Self::Dkg(err)
    }
}

impl From<AnchorError> for GenesisError {
    fn from(err: AnchorError) -> Self {
        Self::Anchor(err)
    }
}

/// Parsed CLI configuration.
struct Config {
    /// Three participant identity strings. Length always exactly 3 after
    /// parsing; `parse_args` enforces it.
    participants: Vec<String>,
    /// Path to the agreed protocol-text file.
    protocol_text_path: PathBuf,
    /// Bulletin output directory.
    bulletin_dir: PathBuf,
    /// `true` if `--anchor` was passed.
    anchor: bool,
    /// Path to the `ots` binary, used when `anchor` is true. The CLI
    /// requires the operator to choose which `ots` binary is trusted
    /// rather than relying on PATH resolution; the anchor primitive in
    /// `src/anchor.rs` enforces the same.
    ots_binary: PathBuf,
}

/// The required exact participant count for v0.
const PARTICIPANT_COUNT: usize = 3;

const USAGE: &str = "\
genesis — ZKAC v0 launch ceremony binary

USAGE:
    genesis [OPTIONS]

OPTIONS:
    --participants <P1,P2,P3>    Exactly three comma-separated identity
                                  strings. If omitted, reads three
                                  whitespace-separated tokens from stdin;
                                  if stdin is empty, defaults to
                                  \"alice,bob,carol\".
    --protocol-text <PATH>       Path to the agreed protocol text file.
                                  Default: ./protocol.txt
    --bulletin-dir <DIR>         Directory to write the bulletin into.
                                  Default: ./bulletin/
    --anchor                     Invoke OpenTimestamps on the bulletin tail
                                  via src/anchor.rs (B-L03). Requires the
                                  `ots` CLI to be installed; pass the
                                  binary path with --ots-binary or rely
                                  on the default `/usr/local/bin/ots`.
    --ots-binary <PATH>          Path to the `ots` executable. Only used
                                  when --anchor is set. Default:
                                  /usr/local/bin/ots.
    -h, --help                   Print this help message and exit 0.

EXIT STATUS:
    0  Bulletin written successfully.
    !0 Any failure (parse, ceremony, IO). One-line message on stderr.
";

fn parse_args(args: &[String]) -> Result<Option<Config>, GenesisError> {
    let mut participants: Option<Vec<String>> = None;
    let mut protocol_text_path: Option<PathBuf> = None;
    let mut bulletin_dir: Option<PathBuf> = None;
    let mut anchor = false;
    let mut ots_binary: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => return Ok(None),
            "--participants" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| GenesisError::Usage("--participants requires a value".into()))?;
                let parts: Vec<String> = value
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                participants = Some(parts);
                i += 2;
            }
            "--protocol-text" => {
                let value = args.get(i + 1).ok_or_else(|| {
                    GenesisError::Usage("--protocol-text requires a path".into())
                })?;
                protocol_text_path = Some(PathBuf::from(value));
                i += 2;
            }
            "--bulletin-dir" => {
                let value = args.get(i + 1).ok_or_else(|| {
                    GenesisError::Usage("--bulletin-dir requires a path".into())
                })?;
                bulletin_dir = Some(PathBuf::from(value));
                i += 2;
            }
            "--anchor" => {
                anchor = true;
                i += 1;
            }
            "--ots-binary" => {
                let value = args.get(i + 1).ok_or_else(|| {
                    GenesisError::Usage("--ots-binary requires a path".into())
                })?;
                ots_binary = Some(PathBuf::from(value));
                i += 2;
            }
            other => {
                return Err(GenesisError::Usage(format!(
                    "unknown argument `{other}` (try --help)"
                )))
            }
        }
    }

    // If --participants was not provided, fall back to stdin or defaults.
    let participants = match participants {
        Some(p) => p,
        None => read_participants_from_stdin_or_default()?,
    };

    if participants.len() != PARTICIPANT_COUNT {
        return Err(GenesisError::Usage(format!(
            "exactly {PARTICIPANT_COUNT} participants required, got {}: {}",
            participants.len(),
            participants.join(",")
        )));
    }

    Ok(Some(Config {
        participants,
        protocol_text_path: protocol_text_path.unwrap_or_else(|| PathBuf::from("./protocol.txt")),
        bulletin_dir: bulletin_dir.unwrap_or_else(|| PathBuf::from("./bulletin")),
        anchor,
        ots_binary: ots_binary.unwrap_or_else(|| PathBuf::from("/usr/local/bin/ots")),
    }))
}

/// Read whitespace-separated participant tokens from stdin. If stdin is a
/// terminal or empty, return the v0 default `[alice, bob, carol]` so the
/// binary is runnable without arguments for smoke testing.
fn read_participants_from_stdin_or_default() -> Result<Vec<String>, GenesisError> {
    let mut buf = String::new();
    // Reading from stdin can block forever in a TTY; for the operator's
    // CLI flow that is acceptable because they will type three names and
    // press ctrl-D. For non-interactive callers (the integration test)
    // stdin is piped or closed, so `read_to_string` returns promptly.
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|source| GenesisError::Io {
            context: "stdin",
            source,
        })?;
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        return Ok(vec!["alice".into(), "bob".into(), "carol".into()]);
    }
    Ok(trimmed.split_whitespace().map(|s| s.to_string()).collect())
}

/// Top-level ceremony driver. Takes a parsed `Config` and executes the
/// full launch flow. Returns a `Summary` for the success-path printer.
fn run_ceremony(config: &Config) -> Result<Summary, GenesisError> {
    // --- Read protocol text. ---
    let protocol_text =
        fs::read_to_string(&config.protocol_text_path).map_err(|source| GenesisError::Io {
            context: "protocol_text",
            source,
        })?;
    let mut hasher = Sha256::new();
    hasher.update(protocol_text.as_bytes());
    let protocol_text_hash: [u8; 32] = hasher.finalize().into();

    // --- Step 1: three Pedersen commitments. ---
    // RNG seed: the operator gets OS entropy via `getrandom`. The
    // `rand_core` 0.6 trait surface is what `curve25519-dalek`,
    // `ed25519-dalek`, and `frost-ed25519` all consume, so one `OsRng`
    // value threads through all primitives below.
    let mut rng = OsRng;

    let mut commitments = Vec::with_capacity(PARTICIPANT_COUNT);
    for identity in &config.participants {
        let mut id_hasher = Sha256::new();
        id_hasher.update(GENESIS_IDENTITY_PEPPER);
        id_hasher.update(identity.as_bytes());
        let identity_digest: [u8; 32] = id_hasher.finalize().into();

        // Commit to (identity_digest || protocol_text_hash). This matches
        // the canonical message in `tests/launch_ceremony_test.rs` so the
        // external verifier path is unchanged.
        let mut message = Vec::with_capacity(64);
        message.extend_from_slice(&identity_digest);
        message.extend_from_slice(&protocol_text_hash);

        let blinding = Blinding::random(&mut rng);
        let commitment = commit_bytes(&message, &blinding)?;
        commitments.push(commitment);
    }

    // --- Step 2: Pedersen-VSS FROST DKG (B-L01). ---
    // No trusted dealer: each of the three participants runs the
    // three-round FROST DKG locally and the binary collects the
    // resulting key packages. The output `KeyPackage` and
    // `PublicKeyPackage` values are bit-compatible with the signing
    // path; the trusted-dealer-to-DKG swap-in is transparent. The DKG
    // module also cross-checks that all participants compute the same
    // group verifying key.
    let dkg_output = run_local_dkg(V0_MAX_SIGNERS, V0_MIN_SIGNERS, &mut rng)?;
    let key_packages = &dkg_output.key_packages;
    let pubkey_package = dkg_output.canonical_pubkey_package();

    // --- Step 3: canonicalise the launch entry. ---
    // Layout: commitment_1 (32) || commitment_2 (32) || commitment_3 (32)
    //         || protocol_text_hash (32). 128 bytes total.
    let mut launch_entry = Vec::with_capacity(32 * PARTICIPANT_COUNT + 32);
    for commitment in &commitments {
        launch_entry.extend_from_slice(commitment.as_bytes());
    }
    launch_entry.extend_from_slice(&protocol_text_hash);

    // --- Step 4: 2-of-3 FROST signature. ---
    // The signers are identifiers 1 and 2 (any two of the three would
    // verify under the group public key; for the unattended binary path
    // we always pick the lexicographically first two for reproducibility).
    let signer_ids: Vec<frost::Identifier> = [1u16, 2u16]
        .into_iter()
        .map(|i| {
            frost::Identifier::try_from(i)
                .map_err(GenesisError::Frost)
        })
        .collect::<Result<_, _>>()?;

    let mut nonces_map = BTreeMap::new();
    let mut commitments_map = BTreeMap::new();
    for id in &signer_ids {
        let kp = key_packages
            .get(id)
            .ok_or_else(|| GenesisError::Usage(format!("internal: signer {id:?} missing")))?;
        let (n, c) = frost::round1::commit(kp.signing_share(), &mut rng);
        nonces_map.insert(*id, n);
        commitments_map.insert(*id, c);
    }
    let signing_package = frost::SigningPackage::new(commitments_map, &launch_entry);

    let mut sig_shares = BTreeMap::new();
    for id in &signer_ids {
        let kp = key_packages
            .get(id)
            .ok_or_else(|| GenesisError::Usage(format!("internal: signer {id:?} missing")))?;
        let nonces = nonces_map
            .get(id)
            .ok_or_else(|| GenesisError::Usage(format!("internal: nonces for {id:?} missing")))?;
        let share = frost::round2::sign(&signing_package, nonces, kp)?;
        sig_shares.insert(*id, share);
    }
    let group_signature = frost::aggregate(&signing_package, &sig_shares, &pubkey_package)?;

    // Sanity: the aggregate must verify under the group public key as a
    // standard EdDSA signature. Failure here means the FROST primitives
    // disagree with the verifier; treat as a hard ceremony failure.
    if pubkey_package
        .verifying_key()
        .verify(&launch_entry, &group_signature)
        .is_err()
    {
        return Err(GenesisError::Frost(frost::Error::InvalidSignature));
    }

    // --- Step 5: append entry+signature to the hashchain. ---
    let signature_bytes = group_signature.serialize()?;
    let mut bulletin_entry_bytes = launch_entry.clone();
    bulletin_entry_bytes.extend_from_slice(&signature_bytes);

    let mut log = Log::new();
    let tail = log.append(Entry::new(bulletin_entry_bytes));

    // --- Step 6: write the bulletin directory. ---
    let group_pubkey_bytes = pubkey_package.verifying_key().serialize()?;
    write_snapshot(
        &config.bulletin_dir,
        &log,
        &group_pubkey_bytes,
        &protocol_text,
    )?;

    // --- Step 7 (optional): anchor the bulletin tail. ---
    // `anchor_bulletin_tail` shells out to the `ots` CLI which writes
    // `<bulletin_dir>/tail.hex.ots`. The receipt struct itself is also
    // serialised to `<bulletin_dir>/anchor_receipt.bin` so a verifier
    // that only has the bulletin (not the user's PATH-resolved `ots`
    // install) can still inspect the operator's timestamp claim.
    let anchor_receipt_path = if config.anchor {
        let receipt = anchor_bulletin_tail(&config.bulletin_dir, &config.ots_binary)?;
        let receipt_path = config.bulletin_dir.join("anchor_receipt.bin");
        fs::write(&receipt_path, receipt.to_bytes()).map_err(|source| GenesisError::Io {
            context: "anchor_receipt",
            source,
        })?;
        Some(receipt_path)
    } else {
        None
    };

    Ok(Summary {
        bulletin_dir: config.bulletin_dir.clone(),
        group_pubkey_hex: hex::encode(&group_pubkey_bytes),
        tail_hex: hex::encode(tail),
        participants: config.participants.clone(),
        anchor_receipt_path,
    })
}

/// Human-readable summary printed to stdout on success.
struct Summary {
    bulletin_dir: PathBuf,
    group_pubkey_hex: String,
    tail_hex: String,
    participants: Vec<String>,
    anchor_receipt_path: Option<PathBuf>,
}

impl Summary {
    fn print(&self) {
        println!("zkac-v0 launch ceremony complete");
        println!("--------------------------------");
        println!("bulletin_dir:       {}", self.bulletin_dir.display());
        println!("group_pubkey_hex:   {}", self.group_pubkey_hex);
        println!("tail_digest_hex:    {}", self.tail_hex);
        println!("participants:       {}", self.participants.join(", "));
        match &self.anchor_receipt_path {
            Some(path) => println!("anchor_receipt:     {}", path.display()),
            None => println!("anchor_receipt:     (--anchor not requested)"),
        }
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&raw_args) {
        Ok(Some(config)) => match run_ceremony(&config) {
            Ok(summary) => {
                summary.print();
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("genesis: {err}");
                ExitCode::from(1)
            }
        },
        Ok(None) => {
            // --help: print usage to stdout and exit 0.
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("genesis: {err}");
            eprintln!();
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
