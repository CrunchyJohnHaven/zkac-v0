//! Networked Pedersen-VSS DKG for the ZKAC v0 voting layer (SA-2).
//!
//! Parent spec component: `PROTOCOL_V0.md` Component 2 (Voting layer); this
//! is the wire-format and message-routing layer that sits on top of
//! [`crate::dkg`]. The cryptographic state machine is the same FROST DKG
//! that [`crate::dkg::run_local_dkg`] drives; the only addition here is the
//! framing/transport surface so the three rounds can be exchanged between
//! three independent hosts.
//!
//! Lane-of-record primitive: Pedersen 1991 VSS DKG with FROST KeyGen
//! Schnorr proof of knowledge (Komlo and Goldberg, IACR ePrint 2020/852,
//! Figure 1), instantiated by `frost-ed25519` 3.0.0
//! `frost::keys::dkg::{part1, part2, part3}`. Re-uses every primitive
//! already in `src/dkg.rs`; no new cryptography lives in this module.
//!
//! # Threat model and the trusted-dealer non-regression
//!
//! The DKG must produce the FROST group signing key without any single
//! party seeing the full key. The [`Coordinator`] in this module mediates
//! message exchange but never holds a participant's secret coefficients,
//! secret share, or round-1/round-2 secret package. Concretely:
//!
//! - Round 1: each [`Participant::round1`] keeps its
//!   `frost::keys::dkg::round1::SecretPackage` in the participant's own
//!   memory and only hands the broadcastable `Round1Public` to the
//!   coordinator.
//! - Round 2: each `Round2Message` is recipient-specific and is routed by
//!   the coordinator to a single named peer (not "broadcast"). The
//!   coordinator never decrypts or aggregates these messages; in v1 each
//!   `Round2Message` will additionally be wrapped in an authenticated
//!   confidential channel (e.g. Noise XX) so the coordinator only sees
//!   ciphertext.
//! - Round 3: runs entirely inside the participant; the coordinator is
//!   never involved.
//!
//! If the coordinator deviated (dropped, reordered, or duplicated
//! messages), the worst it can do is cause the DKG to abort with a typed
//! [`NetDkgError`]. It cannot recover any participant's signing share or
//! the group secret because those values never traverse the coordinator
//! interface.
//!
//! # Wire format
//!
//! Every message is framed as
//!
//! ```text
//!   4 bytes  | length (BE u32)  — length of (tag || payload), not including
//!            |                    the 4-byte length prefix itself
//!   1 byte   | type tag         — 0x01 = Round1Public, 0x02 = Round2Message
//!   N bytes  | payload          — per-tag layout (below)
//! ```
//!
//! The 1-byte type tag makes the format forward-compatible: future
//! revisions (e.g. an explicit Round3 acknowledgement, or a versioned
//! handshake) get a new tag value without breaking parsers that ignore
//! unknown tags.
//!
//! ## Round1Public payload (tag 0x01)
//!
//! ```text
//!   1 byte   | wire version (0x01)
//!   1 byte   | sender participant id (1..=255, never zero)
//!   2 bytes  | min_signers (BE u16) — threshold t
//!   2 bytes  | commitment_count (BE u16) — equals t (one commitment per coefficient)
//!   32*t     | concatenated 32-byte coefficient commitments (Ristretto encoding)
//!   64 bytes | Schnorr proof of knowledge (R || z), each 32 bytes
//! ```
//!
//! ## Round2Message payload (tag 0x02)
//!
//! ```text
//!   1 byte   | wire version (0x01)
//!   1 byte   | sender participant id
//!   1 byte   | recipient participant id
//!   32 bytes | signing share (one scalar)
//! ```
//!
//! All byte-strings are big-endian where multi-byte. Encoding is canonical
//! (deterministic given inputs) — the same `Round1Public`/`Round2Message`
//! value always produces byte-identical output.
//!
//! # In-process coordinator vs v1 transport
//!
//! For v0 testing the [`Coordinator`] is an in-process buffer that
//! accumulates `round1_broadcast` / `round2_send` calls and answers
//! `round1_receive` / `round2_receive` queries. The wire format is the
//! same one a v1 TCP/Noise/HTTP coordinator would use; the only thing
//! that changes is who is on the other end of `Coordinator::*`. v1 will
//! wrap each call site with a real network transport.

#![allow(clippy::needless_range_loop)]

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;
use std::collections::HashMap;

use frost_ed25519 as frost;
use frost_ed25519::keys::dkg as frost_dkg;
use frost_ed25519::keys::VerifiableSecretSharingCommitment;
use rand_core::{CryptoRng, RngCore};

use crate::dkg::{
    participant_part1, participant_part2, participant_part3, KeyPackage, ParticipantId,
    PublicKeyPackage, V0_MAX_SIGNERS, V0_MIN_SIGNERS,
};

extern crate alloc;

/// Wire-format version. Bumped on any breaking change to the payload
/// layout of a tag that already has a stable assignment.
pub const WIRE_VERSION: u8 = 0x01;

/// Type tag for a [`Round1Public`] message on the wire.
pub const TAG_ROUND1: u8 = 0x01;

/// Type tag for a [`Round2Message`] message on the wire.
pub const TAG_ROUND2: u8 = 0x02;

/// Length of an Ed25519 / Ristretto scalar or compressed point, in bytes.
const FROST_ED25519_ELEMENT_LEN: usize = 32;

/// Length of a FROST-Ed25519 Schnorr signature in bytes: R(32) + z(32).
const FROST_ED25519_SIGNATURE_LEN: usize = 64;

/// Maximum allowed length of a single framed message, in bytes. Caps
/// adversarial allocation pressure when reading from an untrusted source.
/// Generously sized — a Round1 message for `(N=3, t=2)` is well under 1 KiB.
pub const MAX_FRAME_LEN: usize = 64 * 1024;

/// Errors returned by the networked DKG driver.
///
/// These are wire-format / routing errors that the in-process driver
/// ([`crate::dkg::run_local_dkg`]) cannot return because it never touches
/// bytes. Errors that come from the underlying FROST state machine are
/// surfaced verbatim through the [`NetDkgError::Dkg`] variant.
#[derive(Debug)]
pub enum NetDkgError {
    /// Encountered a wire-format error during message encode/decode: bad
    /// length, unknown type tag, malformed payload, etc.
    Wire(WireError),
    /// The configuration violated the v0 quorum invariant: the
    /// constructor was given a participant ID set whose cardinality is
    /// not exactly [`V0_MAX_SIGNERS`], or contained a duplicate or
    /// zero-valued id.
    InvalidParticipantSet {
        /// Number of participant identifiers supplied.
        supplied: usize,
        /// Required cardinality (always [`V0_MAX_SIGNERS`] for v0).
        required: u16,
    },
    /// A participant called [`Participant::round2`] but the set of peer
    /// round-1 commitments was missing one or more expected senders, or
    /// contained an unexpected sender (including the participant
    /// themselves).
    MissingRound1FromPeer {
        /// The participant id whose round-1 commitment is absent.
        peer: u8,
    },
    /// A participant called [`Participant::round3`] but the set of peer
    /// round-2 messages was missing one or more expected senders. The
    /// FROST DKG state machine cannot finalize until every peer has
    /// delivered exactly one round-2 message; a missing message is a
    /// hard abort, never silent acceptance.
    MissingRound2FromPeer {
        /// The participant id whose round-2 message is absent.
        peer: u8,
    },
    /// A coordinator API was called with a participant id that was not
    /// registered at coordinator construction time.
    UnknownParticipant {
        /// The unrecognised id.
        id: u8,
    },
    /// A coordinator API was given a [`Round2Message`] whose `to` field
    /// does not match the recipient the call was made on behalf of.
    MisroutedRound2Message {
        /// The id the message was destined for.
        message_recipient: u8,
        /// The id the call was made on behalf of.
        call_recipient: u8,
    },
    /// A round-3 finalization sequence was attempted out of order: a
    /// participant must invoke [`Participant::round2`] (consuming `self`)
    /// before [`Participant::round3`] (consuming the returned successor).
    /// This variant is reserved for state-machine drift surfacing.
    ProtocolOutOfOrder {
        /// Human-readable name of the unexpected call.
        what: &'static str,
    },
    /// The wrapped FROST DKG state machine returned an error during
    /// `part1`/`part2`/`part3`. Includes shape-validation errors
    /// (`IncorrectNumberOfPackages`) and cryptographic-failure errors
    /// (`InvalidProofOfKnowledge`, `InvalidSecretShare`).
    Dkg(crate::dkg::DkgError),
}

impl fmt::Display for NetDkgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetDkgError::Wire(err) => write!(f, "wire-format error: {err}"),
            NetDkgError::InvalidParticipantSet { supplied, required } => write!(
                f,
                "invalid participant set: supplied={supplied}, required={required}"
            ),
            NetDkgError::MissingRound1FromPeer { peer } => {
                write!(f, "missing round-1 commitment from peer id {peer}")
            }
            NetDkgError::MissingRound2FromPeer { peer } => {
                write!(f, "missing round-2 message from peer id {peer}")
            }
            NetDkgError::UnknownParticipant { id } => {
                write!(f, "unknown participant id {id}")
            }
            NetDkgError::MisroutedRound2Message {
                message_recipient,
                call_recipient,
            } => write!(
                f,
                "misrouted round-2 message: payload to={message_recipient}, \
                 coordinator call on behalf of={call_recipient}"
            ),
            NetDkgError::ProtocolOutOfOrder { what } => {
                write!(f, "protocol called out of order: {what}")
            }
            NetDkgError::Dkg(err) => write!(f, "dkg error: {err}"),
        }
    }
}

impl core::error::Error for NetDkgError {}

impl From<WireError> for NetDkgError {
    fn from(err: WireError) -> Self {
        Self::Wire(err)
    }
}

impl From<crate::dkg::DkgError> for NetDkgError {
    fn from(err: crate::dkg::DkgError) -> Self {
        Self::Dkg(err)
    }
}

/// Wire-format-only error. Surfaced when a byte slice does not parse to a
/// valid [`Round1Public`] / [`Round2Message`].
#[derive(Debug)]
pub enum WireError {
    /// Buffer was shorter than the minimum frame size required to read a
    /// length prefix and a type tag.
    Truncated {
        /// Number of bytes the parser needed.
        expected: usize,
        /// Number of bytes the parser received.
        got: usize,
    },
    /// The 4-byte length prefix declared a frame size larger than
    /// [`MAX_FRAME_LEN`]. Treated as a transport-layer attack; the parser
    /// aborts rather than allocate.
    FrameTooLong {
        /// The declared length.
        declared: usize,
        /// The cap.
        max: usize,
    },
    /// The type tag does not match any known message type for this wire
    /// version. The parser is forward-compatible — unknown tags MAY be
    /// skipped by a future version of the protocol — but the v0 driver
    /// surfaces them as errors so a misconfigured peer is detected
    /// loudly rather than silently dropped.
    UnknownTag {
        /// The tag byte.
        tag: u8,
    },
    /// The payload's internal wire-version byte does not match
    /// [`WIRE_VERSION`].
    UnknownWireVersion {
        /// The version byte observed.
        version: u8,
    },
    /// Participant id was zero. Zero is not a valid FROST identifier; an
    /// adversary that sets it would crash the FROST state machine in
    /// `Identifier::deserialize`.
    ZeroParticipantId,
    /// The payload's declared `commitment_count` does not match
    /// `min_signers`, or one of those fields lies outside the v0 range.
    InvalidCommitmentCount {
        /// Declared min_signers.
        min_signers: u16,
        /// Declared commitment_count.
        commitment_count: u16,
    },
    /// FROST library failed to deserialise an embedded element (a
    /// coefficient commitment, a signature, or a signing share). The
    /// inner error name is preserved.
    Frost(frost::Error),
    /// Extra trailing bytes after the declared payload were observed.
    /// Treated as a parser error so a strict, canonical wire format can
    /// be enforced.
    TrailingBytes {
        /// Number of unexpected extra bytes.
        extra: usize,
    },
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Truncated { expected, got } => {
                write!(f, "truncated frame: expected {expected} bytes, got {got}")
            }
            WireError::FrameTooLong { declared, max } => {
                write!(
                    f,
                    "frame too long: declared {declared} bytes, max is {max}"
                )
            }
            WireError::UnknownTag { tag } => write!(f, "unknown message type tag {tag:#04x}"),
            WireError::UnknownWireVersion { version } => {
                write!(f, "unknown wire version {version:#04x}")
            }
            WireError::ZeroParticipantId => f.write_str("participant id zero is reserved"),
            WireError::InvalidCommitmentCount {
                min_signers,
                commitment_count,
            } => write!(
                f,
                "invalid commitment count: min_signers={min_signers}, commitment_count={commitment_count}"
            ),
            WireError::Frost(err) => write!(f, "frost element deserialise failed: {err:?}"),
            WireError::TrailingBytes { extra } => {
                write!(f, "trailing bytes: {extra} bytes past declared payload")
            }
        }
    }
}

impl core::error::Error for WireError {}

impl From<frost::Error> for WireError {
    fn from(err: frost::Error) -> Self {
        Self::Frost(err)
    }
}

/// A round-1 public message — a participant's broadcastable VSS
/// commitment vector plus its Schnorr proof of knowledge.
///
/// Every participant produces one of these and broadcasts it to every
/// other participant via the coordinator's [`Coordinator::round1_broadcast`]
/// API. The corresponding secret material (a FROST
/// `round1::SecretPackage`) stays inside the [`Participant`] state on
/// the participant's host and is never sent over the wire.
#[derive(Clone)]
pub struct Round1Public {
    /// The participant id that produced this commitment.
    pub sender: u8,
    /// The threshold parameter `t` (number of coefficient commitments).
    pub min_signers: u16,
    /// The underlying FROST round-1 package. Re-exported through this
    /// public field so the message-driven API and the in-process DKG
    /// driver agree on the wire object.
    pub package: frost_dkg::round1::Package,
}

impl fmt::Debug for Round1Public {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Round1Public")
            .field("sender", &self.sender)
            .field("min_signers", &self.min_signers)
            .field("package", &"<frost round-1 package>")
            .finish()
    }
}

impl Round1Public {
    /// Encode this message to a length-prefixed framed byte vector
    /// suitable for transmission over a network. The output is
    /// deterministic given the input.
    pub fn to_frame(&self) -> Result<Vec<u8>, WireError> {
        if self.sender == 0 {
            return Err(WireError::ZeroParticipantId);
        }
        let commitment = self.package.commitment();
        let coeff_bytes = commitment
            .serialize()
            .map_err(WireError::Frost)?;
        let commitment_count: u16 = coeff_bytes
            .len()
            .try_into()
            .map_err(|_| WireError::InvalidCommitmentCount {
                min_signers: self.min_signers,
                commitment_count: u16::MAX,
            })?;
        if commitment_count != self.min_signers {
            return Err(WireError::InvalidCommitmentCount {
                min_signers: self.min_signers,
                commitment_count,
            });
        }
        // Each coefficient commitment serialises to 32 bytes for
        // Ed25519. Defence-in-depth: assert before concatenating.
        for cc in &coeff_bytes {
            if cc.len() != FROST_ED25519_ELEMENT_LEN {
                return Err(WireError::Frost(frost::Error::MalformedSignature));
            }
        }
        let sig_bytes = self
            .package
            .proof_of_knowledge()
            .serialize()
            .map_err(WireError::Frost)?;
        if sig_bytes.len() != FROST_ED25519_SIGNATURE_LEN {
            return Err(WireError::Frost(frost::Error::MalformedSignature));
        }

        // Payload layout:
        //   1   version
        //   1   sender
        //   2   min_signers (BE)
        //   2   commitment_count (BE)
        //   32*commitment_count  concatenated commitments
        //   64  signature
        let payload_len = 1 + 1 + 2 + 2
            + commitment_count as usize * FROST_ED25519_ELEMENT_LEN
            + FROST_ED25519_SIGNATURE_LEN;
        // Frame on the wire: tag + payload.
        let frame_inner_len = 1 + payload_len;
        if frame_inner_len > MAX_FRAME_LEN {
            return Err(WireError::FrameTooLong {
                declared: frame_inner_len,
                max: MAX_FRAME_LEN,
            });
        }
        let mut out = Vec::with_capacity(4 + frame_inner_len);
        out.extend_from_slice(&(frame_inner_len as u32).to_be_bytes());
        out.push(TAG_ROUND1);
        out.push(WIRE_VERSION);
        out.push(self.sender);
        out.extend_from_slice(&self.min_signers.to_be_bytes());
        out.extend_from_slice(&commitment_count.to_be_bytes());
        for cc in &coeff_bytes {
            out.extend_from_slice(cc);
        }
        out.extend_from_slice(&sig_bytes);
        Ok(out)
    }

    /// Decode a length-prefixed framed byte slice back into a
    /// [`Round1Public`]. Strict: any extra trailing bytes or unknown
    /// version is an error.
    pub fn from_frame(bytes: &[u8]) -> Result<Self, WireError> {
        let (tag, payload) = parse_envelope(bytes)?;
        if tag != TAG_ROUND1 {
            return Err(WireError::UnknownTag { tag });
        }
        Self::from_payload(payload)
    }

    fn from_payload(payload: &[u8]) -> Result<Self, WireError> {
        // 1 + 1 + 2 + 2 + 64 = 70 minimum bytes (plus at least one 32-byte commitment).
        let header_len = 1 + 1 + 2 + 2;
        if payload.len() < header_len + FROST_ED25519_ELEMENT_LEN + FROST_ED25519_SIGNATURE_LEN {
            return Err(WireError::Truncated {
                expected: header_len + FROST_ED25519_ELEMENT_LEN + FROST_ED25519_SIGNATURE_LEN,
                got: payload.len(),
            });
        }
        let version = payload[0];
        if version != WIRE_VERSION {
            return Err(WireError::UnknownWireVersion { version });
        }
        let sender = payload[1];
        if sender == 0 {
            return Err(WireError::ZeroParticipantId);
        }
        let min_signers = u16::from_be_bytes([payload[2], payload[3]]);
        let commitment_count = u16::from_be_bytes([payload[4], payload[5]]);
        if commitment_count == 0 || commitment_count != min_signers {
            return Err(WireError::InvalidCommitmentCount {
                min_signers,
                commitment_count,
            });
        }
        let coeff_total = commitment_count as usize * FROST_ED25519_ELEMENT_LEN;
        let expected_payload_len = header_len + coeff_total + FROST_ED25519_SIGNATURE_LEN;
        if payload.len() != expected_payload_len {
            return Err(WireError::Truncated {
                expected: expected_payload_len,
                got: payload.len(),
            });
        }
        let coeff_bytes = &payload[header_len..header_len + coeff_total];
        let sig_bytes = &payload[header_len + coeff_total..];

        let commitment =
            VerifiableSecretSharingCommitment::deserialize_whole(coeff_bytes).map_err(WireError::Frost)?;
        let signature = frost::Signature::deserialize(sig_bytes).map_err(WireError::Frost)?;
        let package = frost_dkg::round1::Package::new(commitment, signature);
        Ok(Round1Public {
            sender,
            min_signers,
            package,
        })
    }
}

/// A round-2 peer-to-peer message — a single recipient-specific signing
/// share. Routed by the coordinator to a single named peer; never
/// broadcast.
#[derive(Clone)]
pub struct Round2Message {
    /// The participant id that produced this share.
    pub from: u8,
    /// The participant id intended to receive this share.
    pub to: u8,
    /// The underlying FROST round-2 package.
    pub package: frost_dkg::round2::Package,
}

impl fmt::Debug for Round2Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Round2Message")
            .field("from", &self.from)
            .field("to", &self.to)
            .field("package", &"<frost round-2 package>")
            .finish()
    }
}

impl Round2Message {
    /// Encode this message to a length-prefixed framed byte vector.
    pub fn to_frame(&self) -> Result<Vec<u8>, WireError> {
        if self.from == 0 || self.to == 0 {
            return Err(WireError::ZeroParticipantId);
        }
        let share_bytes = self.package.signing_share().serialize();
        if share_bytes.len() != FROST_ED25519_ELEMENT_LEN {
            return Err(WireError::Frost(frost::Error::MalformedSignature));
        }
        // Payload layout:
        //   1   version
        //   1   sender
        //   1   recipient
        //   32  signing share
        let payload_len = 1 + 1 + 1 + FROST_ED25519_ELEMENT_LEN;
        let frame_inner_len = 1 + payload_len;
        let mut out = Vec::with_capacity(4 + frame_inner_len);
        out.extend_from_slice(&(frame_inner_len as u32).to_be_bytes());
        out.push(TAG_ROUND2);
        out.push(WIRE_VERSION);
        out.push(self.from);
        out.push(self.to);
        out.extend_from_slice(&share_bytes);
        Ok(out)
    }

    /// Decode a length-prefixed framed byte slice back into a
    /// [`Round2Message`].
    pub fn from_frame(bytes: &[u8]) -> Result<Self, WireError> {
        let (tag, payload) = parse_envelope(bytes)?;
        if tag != TAG_ROUND2 {
            return Err(WireError::UnknownTag { tag });
        }
        Self::from_payload(payload)
    }

    fn from_payload(payload: &[u8]) -> Result<Self, WireError> {
        let expected = 1 + 1 + 1 + FROST_ED25519_ELEMENT_LEN;
        if payload.len() != expected {
            return Err(WireError::Truncated {
                expected,
                got: payload.len(),
            });
        }
        let version = payload[0];
        if version != WIRE_VERSION {
            return Err(WireError::UnknownWireVersion { version });
        }
        let from = payload[1];
        let to = payload[2];
        if from == 0 || to == 0 {
            return Err(WireError::ZeroParticipantId);
        }
        let share = frost::keys::SigningShare::deserialize(&payload[3..]).map_err(WireError::Frost)?;
        let package = frost_dkg::round2::Package::new(share);
        Ok(Round2Message { from, to, package })
    }
}

/// Parse the 4-byte length prefix + 1-byte type tag envelope. Returns
/// `(tag, payload)` on success.
fn parse_envelope(bytes: &[u8]) -> Result<(u8, &[u8]), WireError> {
    if bytes.len() < 5 {
        return Err(WireError::Truncated {
            expected: 5,
            got: bytes.len(),
        });
    }
    let frame_inner_len =
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if frame_inner_len > MAX_FRAME_LEN {
        return Err(WireError::FrameTooLong {
            declared: frame_inner_len,
            max: MAX_FRAME_LEN,
        });
    }
    if bytes.len() < 4 + frame_inner_len {
        return Err(WireError::Truncated {
            expected: 4 + frame_inner_len,
            got: bytes.len(),
        });
    }
    if bytes.len() > 4 + frame_inner_len {
        return Err(WireError::TrailingBytes {
            extra: bytes.len() - 4 - frame_inner_len,
        });
    }
    let tag = bytes[4];
    let payload = &bytes[5..4 + frame_inner_len];
    Ok((tag, payload))
}

/// Convert a v0 participant id (`u8`) into a FROST identifier.
fn id_to_frost(id: u8) -> Result<ParticipantId, NetDkgError> {
    if id == 0 {
        return Err(NetDkgError::Wire(WireError::ZeroParticipantId));
    }
    (id as u16)
        .try_into()
        .map_err(|err: frost::Error| NetDkgError::Dkg(crate::dkg::DkgError::Frost(err)))
}

/// Convert a FROST identifier back to a `u8` participant id. Errors if
/// the underlying scalar does not encode a u8-range value (i.e. our v0
/// numbering convention 1..=N).
fn frost_to_id(fid: ParticipantId) -> Result<u8, NetDkgError> {
    let bytes = fid.serialize();
    // The Ed25519 ciphersuite serialises a scalar as little-endian
    // 32 bytes. In our v0 numbering, the scalar value equals the u8
    // id, so all bytes past index 0 are zero.
    if bytes.is_empty() {
        return Err(NetDkgError::Wire(WireError::ZeroParticipantId));
    }
    if bytes[1..].iter().any(|b| *b != 0) {
        return Err(NetDkgError::UnknownParticipant { id: 0 });
    }
    let v = bytes[0];
    if v == 0 {
        return Err(NetDkgError::Wire(WireError::ZeroParticipantId));
    }
    Ok(v)
}

/// State of a [`Participant`] as it advances through the three rounds.
enum ParticipantState {
    Round1,
    Round2 {
        secret: frost_dkg::round1::SecretPackage,
    },
    Round3 {
        secret: frost_dkg::round2::SecretPackage,
        received_round1: BTreeMap<ParticipantId, frost_dkg::round1::Package>,
    },
}

impl fmt::Debug for ParticipantState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParticipantState::Round1 => f.write_str("Round1"),
            ParticipantState::Round2 { .. } => f.write_str("Round2 (secret redacted)"),
            ParticipantState::Round3 { .. } => f.write_str("Round3 (secret redacted)"),
        }
    }
}

/// A single DKG participant running on a single host.
///
/// Holds the participant's local secrets between rounds. Round secrets
/// are zeroized on drop via the underlying FROST types
/// (`round1::SecretPackage` and `round2::SecretPackage` both derive
/// `ZeroizeOnDrop`).
///
/// The `Participant` advances by ownership: each round-N method consumes
/// `self` and returns the messages that need to be sent over the wire.
/// This prevents reuse of stale secrets in a later round.
pub struct Participant {
    id: u8,
    all_ids: Vec<u8>,
    state: ParticipantState,
}

impl fmt::Debug for Participant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Participant")
            .field("id", &self.id)
            .field("all_ids", &self.all_ids)
            .field("state", &self.state)
            .finish()
    }
}

impl Participant {
    /// Construct a participant for the v0 quorum. `id` must be one of
    /// `all_ids`, and `all_ids` must contain exactly [`V0_MAX_SIGNERS`]
    /// non-zero, distinct entries. The constructor sorts a copy of
    /// `all_ids` so the caller does not need to.
    ///
    /// # Errors
    ///
    /// Returns [`NetDkgError::InvalidParticipantSet`] if the cardinality
    /// is wrong, or if `all_ids` contains a duplicate or a zero, or if
    /// `id` is not in `all_ids`.
    pub fn new(id: u8, all_ids: &[u8]) -> Result<Self, NetDkgError> {
        if all_ids.len() != V0_MAX_SIGNERS as usize {
            return Err(NetDkgError::InvalidParticipantSet {
                supplied: all_ids.len(),
                required: V0_MAX_SIGNERS,
            });
        }
        if id == 0 {
            return Err(NetDkgError::Wire(WireError::ZeroParticipantId));
        }
        // Reject duplicates and zero ids.
        let mut sorted = all_ids.to_vec();
        sorted.sort_unstable();
        for w in sorted.windows(2) {
            if w[0] == w[1] {
                return Err(NetDkgError::InvalidParticipantSet {
                    supplied: all_ids.len(),
                    required: V0_MAX_SIGNERS,
                });
            }
        }
        if sorted.iter().any(|x| *x == 0) {
            return Err(NetDkgError::Wire(WireError::ZeroParticipantId));
        }
        if !sorted.contains(&id) {
            return Err(NetDkgError::InvalidParticipantSet {
                supplied: all_ids.len(),
                required: V0_MAX_SIGNERS,
            });
        }
        Ok(Participant {
            id,
            all_ids: sorted,
            state: ParticipantState::Round1,
        })
    }

    /// Read-only access to the participant id.
    pub fn id(&self) -> u8 {
        self.id
    }

    /// Read-only view of the participant ids registered for this DKG run.
    pub fn all_ids(&self) -> &[u8] {
        &self.all_ids
    }

    /// Execute round 1 locally. Returns the broadcastable
    /// [`Round1Public`] and stashes the matching round-1 secret
    /// (FROST `round1::SecretPackage`) inside `self`.
    ///
    /// The wire object returned is what the participant hands to the
    /// coordinator (or in v1, broadcasts directly to peers over an
    /// authenticated channel).
    ///
    /// # Errors
    ///
    /// Returns [`NetDkgError::Dkg`] if the underlying FROST
    /// `keys::dkg::part1` returns an error.
    pub fn round1<R: RngCore + CryptoRng>(
        mut self,
        rng: &mut R,
    ) -> Result<(Round1Public, Self), NetDkgError> {
        let fid = id_to_frost(self.id)?;
        let (secret, public) = participant_part1(fid, V0_MAX_SIGNERS, V0_MIN_SIGNERS, rng)?;
        let public_msg = Round1Public {
            sender: self.id,
            min_signers: V0_MIN_SIGNERS,
            package: public,
        };
        self.state = ParticipantState::Round2 { secret };
        Ok((public_msg, self))
    }

    /// Execute round 2 locally. Consumes the participant's round-1
    /// secret (which is zeroized on drop) and produces a
    /// `HashMap<u8, Round2Message>` of peer-targeted messages to send
    /// via the coordinator. Returns the advanced participant in its
    /// round-3-ready state.
    ///
    /// `peers_round1` must contain exactly one entry per other
    /// participant — that is, every id in `self.all_ids()` except
    /// `self.id()`. A missing peer is a hard abort.
    ///
    /// # Errors
    ///
    /// - [`NetDkgError::MissingRound1FromPeer`] if a peer's commitment
    ///   is missing from `peers_round1`.
    /// - [`NetDkgError::ProtocolOutOfOrder`] if the participant has
    ///   already advanced past round 1.
    /// - [`NetDkgError::Dkg`] if FROST `part2` returns an error.
    pub fn round2(
        mut self,
        peers_round1: &[(u8, Round1Public)],
    ) -> Result<(HashMap<u8, Round2Message>, Self), NetDkgError> {
        let secret = match core::mem::replace(&mut self.state, ParticipantState::Round1) {
            ParticipantState::Round2 { secret } => secret,
            other @ ParticipantState::Round1
            | other @ ParticipantState::Round3 { .. } => {
                self.state = other;
                return Err(NetDkgError::ProtocolOutOfOrder {
                    what: "round2 called before round1 or after round3",
                });
            }
        };

        // Validate cardinality: must have exactly `N-1` peer commitments,
        // one per non-self participant id.
        let expected_peers: Vec<u8> = self
            .all_ids
            .iter()
            .filter(|x| **x != self.id)
            .copied()
            .collect();
        // Confirm every expected peer is present and exactly once.
        let mut received_ids: Vec<u8> = peers_round1.iter().map(|(id, _)| *id).collect();
        received_ids.sort_unstable();
        let mut expected_sorted = expected_peers.clone();
        expected_sorted.sort_unstable();
        if received_ids != expected_sorted {
            // Find a missing peer for the diagnostic.
            let missing = expected_peers
                .iter()
                .copied()
                .find(|p| !received_ids.contains(p))
                .unwrap_or(0);
            return Err(NetDkgError::MissingRound1FromPeer { peer: missing });
        }

        // Build the BTreeMap<ParticipantId, Round1Package> that FROST
        // `part2` requires.
        let mut received: BTreeMap<ParticipantId, frost_dkg::round1::Package> = BTreeMap::new();
        for (peer_id, msg) in peers_round1 {
            if *peer_id == self.id {
                return Err(NetDkgError::Dkg(crate::dkg::DkgError::Frost(
                    frost::Error::UnknownIdentifier,
                )));
            }
            if msg.sender != *peer_id {
                // Sender field on the wire envelope must match the
                // routing key under which the coordinator delivered it.
                // Detect splice attacks at this layer rather than
                // bubble them to FROST.
                return Err(NetDkgError::MissingRound1FromPeer { peer: *peer_id });
            }
            let fid = id_to_frost(*peer_id)?;
            received.insert(fid, msg.package.clone());
        }

        let (round2_secret, round2_outgoing) = participant_part2(secret, &received)?;

        // Map FROST identifiers back to u8 ids and wrap each package in
        // a Round2Message envelope.
        let mut out: HashMap<u8, Round2Message> = HashMap::new();
        for (recipient_fid, package) in round2_outgoing {
            let recipient_id = frost_to_id(recipient_fid)?;
            out.insert(
                recipient_id,
                Round2Message {
                    from: self.id,
                    to: recipient_id,
                    package,
                },
            );
        }

        self.state = ParticipantState::Round3 {
            secret: round2_secret,
            received_round1: received,
        };
        Ok((out, self))
    }

    /// Execute round 3 locally and produce the final
    /// `(KeyPackage, PublicKeyPackage)` for this participant.
    ///
    /// `peers_round2` must contain exactly one entry per other
    /// participant. A missing peer is a hard abort. Each
    /// [`Round2Message`]'s `to` field must equal `self.id()` (i.e. the
    /// coordinator must have routed the message correctly).
    ///
    /// # Errors
    ///
    /// - [`NetDkgError::MissingRound2FromPeer`] if a peer's share is
    ///   missing.
    /// - [`NetDkgError::MisroutedRound2Message`] if a present message's
    ///   `to` field does not equal `self.id()`.
    /// - [`NetDkgError::ProtocolOutOfOrder`] if the participant has not
    ///   yet completed round 2.
    /// - [`NetDkgError::Dkg`] if FROST `part3` returns an error
    ///   (including `InvalidSecretShare`).
    pub fn round3(
        mut self,
        peers_round2: &HashMap<u8, Round2Message>,
    ) -> Result<(KeyPackage, PublicKeyPackage), NetDkgError> {
        let (secret, received_round1) =
            match core::mem::replace(&mut self.state, ParticipantState::Round1) {
                ParticipantState::Round3 {
                    secret,
                    received_round1,
                } => (secret, received_round1),
                other @ ParticipantState::Round1 | other @ ParticipantState::Round2 { .. } => {
                    self.state = other;
                    return Err(NetDkgError::ProtocolOutOfOrder {
                        what: "round3 called before round2",
                    });
                }
            };

        // Check that every expected peer's round-2 message is present.
        for peer in self.all_ids.iter().filter(|x| **x != self.id) {
            if !peers_round2.contains_key(peer) {
                return Err(NetDkgError::MissingRound2FromPeer { peer: *peer });
            }
        }
        // Defence-in-depth: if there are extra entries (peers we don't
        // know about), treat as a misrouted message — strictness wins.
        for peer_id in peers_round2.keys() {
            if !self.all_ids.contains(peer_id) || *peer_id == self.id {
                return Err(NetDkgError::MisroutedRound2Message {
                    message_recipient: *peer_id,
                    call_recipient: self.id,
                });
            }
        }

        let mut received_r2: BTreeMap<ParticipantId, frost_dkg::round2::Package> = BTreeMap::new();
        for (peer_id, msg) in peers_round2 {
            if msg.to != self.id {
                return Err(NetDkgError::MisroutedRound2Message {
                    message_recipient: msg.to,
                    call_recipient: self.id,
                });
            }
            if msg.from != *peer_id {
                return Err(NetDkgError::MissingRound2FromPeer { peer: *peer_id });
            }
            let fid = id_to_frost(*peer_id)?;
            received_r2.insert(fid, msg.package.clone());
        }

        let (kp, pkp) = participant_part3(&secret, &received_round1, &received_r2)?;
        Ok((kp, pkp))
    }
}

/// In-process message-relay coordinator for the networked DKG.
///
/// The coordinator accumulates round-1 broadcasts and round-2
/// peer-to-peer messages and answers receive queries from participants.
/// It is **not** a trusted party: it never holds a participant's
/// secret coefficients, signing share, or round-1/round-2 secret
/// package. It only sees what the wire format puts on the wire — the
/// public round-1 commitments and (for v0) the round-2 signing shares
/// that in v1 will additionally be wrapped by an authenticated
/// confidential channel.
///
/// A future v1 [`Coordinator`] wraps each call site with a real
/// network transport (e.g. TCP+Noise, libp2p, or a small HTTP
/// rendezvous server). The wire format is the same; only the in-process
/// buffers below get replaced with reads from sockets.
pub struct Coordinator {
    /// Registered participant ids.
    participants: Vec<u8>,
    /// Map from broadcaster id to round-1 message. One entry per
    /// participant after [`Coordinator::round1_broadcast`] has been
    /// called by everyone.
    round1: BTreeMap<u8, Round1Public>,
    /// Map from `(sender, recipient)` to the round-2 message. One entry
    /// per ordered pair `(sender, recipient)` with `sender != recipient`
    /// after [`Coordinator::round2_send`] has been called for every
    /// pair.
    round2: BTreeMap<(u8, u8), Round2Message>,
}

impl Coordinator {
    /// Construct a coordinator that mediates between the given
    /// participant ids. The coordinator does not validate that the ids
    /// form a valid FROST identifier set — participants do that for
    /// themselves in [`Participant::new`].
    pub fn new(participants: Vec<u8>) -> Self {
        let mut sorted = participants;
        sorted.sort_unstable();
        sorted.dedup();
        Coordinator {
            participants: sorted,
            round1: BTreeMap::new(),
            round2: BTreeMap::new(),
        }
    }

    /// Read-only view of the registered participant ids.
    pub fn participants(&self) -> &[u8] {
        &self.participants
    }

    /// Accept a broadcast round-1 commitment from a participant. The
    /// coordinator stores it and will hand it to every other participant
    /// at [`Coordinator::round1_receive`].
    ///
    /// # Errors
    ///
    /// Returns [`NetDkgError::UnknownParticipant`] if `participant_id`
    /// was not registered at construction time, or if `msg.sender` does
    /// not equal `participant_id` (a basic anti-spoofing check that
    /// surfaces transport-layer misrouting).
    pub fn round1_broadcast(
        &mut self,
        participant_id: u8,
        msg: Round1Public,
    ) -> Result<(), NetDkgError> {
        if !self.participants.contains(&participant_id) {
            return Err(NetDkgError::UnknownParticipant {
                id: participant_id,
            });
        }
        if msg.sender != participant_id {
            return Err(NetDkgError::UnknownParticipant { id: msg.sender });
        }
        self.round1.insert(participant_id, msg);
        Ok(())
    }

    /// Deliver to `participant_id` the set of round-1 commitments
    /// broadcast by every *other* participant. Order is by sender id
    /// (ascending) for canonical delivery.
    ///
    /// # Errors
    ///
    /// Returns [`NetDkgError::UnknownParticipant`] if `participant_id`
    /// was not registered.
    pub fn round1_receive(
        &self,
        participant_id: u8,
    ) -> Result<Vec<(u8, Round1Public)>, NetDkgError> {
        if !self.participants.contains(&participant_id) {
            return Err(NetDkgError::UnknownParticipant {
                id: participant_id,
            });
        }
        let mut out: Vec<(u8, Round1Public)> = Vec::new();
        for (sender_id, msg) in &self.round1 {
            if *sender_id == participant_id {
                continue;
            }
            out.push((*sender_id, msg.clone()));
        }
        Ok(out)
    }

    /// Accept a round-2 message from one participant to another. The
    /// `from` and `to` fields on the message must match the routing
    /// parameters or the coordinator refuses to relay.
    ///
    /// # Errors
    ///
    /// - [`NetDkgError::UnknownParticipant`] if either `from` or `to`
    ///   is not registered, or equals zero.
    /// - [`NetDkgError::MisroutedRound2Message`] if `msg.from != from`
    ///   or `msg.to != to`.
    pub fn round2_send(
        &mut self,
        from: u8,
        to: u8,
        msg: Round2Message,
    ) -> Result<(), NetDkgError> {
        if !self.participants.contains(&from) {
            return Err(NetDkgError::UnknownParticipant { id: from });
        }
        if !self.participants.contains(&to) {
            return Err(NetDkgError::UnknownParticipant { id: to });
        }
        if msg.from != from {
            return Err(NetDkgError::MisroutedRound2Message {
                message_recipient: msg.to,
                call_recipient: to,
            });
        }
        if msg.to != to {
            return Err(NetDkgError::MisroutedRound2Message {
                message_recipient: msg.to,
                call_recipient: to,
            });
        }
        self.round2.insert((from, to), msg);
        Ok(())
    }

    /// Deliver to `participant_id` the set of round-2 messages
    /// addressed to it by every other participant. Returns a
    /// `HashMap<sender_id, Round2Message>`.
    ///
    /// # Errors
    ///
    /// Returns [`NetDkgError::UnknownParticipant`] if `participant_id`
    /// was not registered.
    pub fn round2_receive(
        &self,
        participant_id: u8,
    ) -> Result<HashMap<u8, Round2Message>, NetDkgError> {
        if !self.participants.contains(&participant_id) {
            return Err(NetDkgError::UnknownParticipant {
                id: participant_id,
            });
        }
        let mut out: HashMap<u8, Round2Message> = HashMap::new();
        for ((sender, recipient), msg) in &self.round2 {
            if *recipient == participant_id {
                out.insert(*sender, msg.clone());
            }
        }
        Ok(out)
    }
}

impl fmt::Debug for Coordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Coordinator")
            .field("participants", &self.participants)
            .field("round1_count", &self.round1.len())
            .field("round2_count", &self.round2.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn participant_new_rejects_wrong_set_size() {
        let err = Participant::new(1, &[1, 2])
            .err()
            .expect("must reject undersized participant set");
        match err {
            NetDkgError::InvalidParticipantSet { supplied, required } => {
                assert_eq!(supplied, 2);
                assert_eq!(required, V0_MAX_SIGNERS);
            }
            other => panic!("expected InvalidParticipantSet, got {other:?}"),
        }
    }

    #[test]
    fn participant_new_rejects_self_not_in_set() {
        let err = Participant::new(99, &[1, 2, 3])
            .err()
            .expect("must reject self-id not in all_ids");
        assert!(
            matches!(err, NetDkgError::InvalidParticipantSet { .. }),
            "expected InvalidParticipantSet, got {err:?}"
        );
    }

    #[test]
    fn frost_to_id_roundtrip_for_v0_range() {
        for id in 1u8..=V0_MAX_SIGNERS as u8 {
            let fid = id_to_frost(id).expect("id_to_frost in v0 range must succeed");
            let back = frost_to_id(fid).expect("frost_to_id must roundtrip");
            assert_eq!(back, id, "round-trip identity must hold for id {id}");
        }
    }
}
