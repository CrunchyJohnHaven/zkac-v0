//! Append-only hashchain log for the ZKAC v0 bulletin.
//!
//! Parent spec component: `PROTOCOL_V0.md` Component 4 (Append-only log).
//! Style: RFC 6962 Certificate Transparency lineage; the simplest tamper-
//! evident structure is a SHA-256 hashchain. Each entry's digest is
//! `SHA-256(prev_digest || entry_bytes)`. A daily Merkle root over the new
//! entries is published externally; for v0 a single trailing hash is
//! sufficient because the publication cadence is daily and the chain
//! itself is the integrity guarantee.
//!
//! Properties exercised by the test suite:
//!   1. Determinism: the same sequence of entries produces the same tail
//!      digest across runs and platforms.
//!   2. Append correctness: appending one more entry advances the tail by
//!      exactly one SHA-256 step.
//!   3. Replay verification: a third party with the genesis digest and the
//!      sequence of entries can reproduce the tail and verify any prefix.
//!   4. Tamper detection: a one-bit flip anywhere in the recorded entries
//!      changes the tail digest with overwhelming probability.
//!   5. Empty-chain canonicality: the genesis digest is fixed
//!      `GENESIS_DIGEST` for any new chain, independent of the entries
//!      that will be appended.
//!
//! What this module does NOT do.
//!   - It does not implement a Merkle tree. The daily Merkle-root
//!     publication described in `PROTOCOL_V0.md` Component 4 is a separate
//!     primitive landed in a later commit; for v0 the hashchain plus daily
//!     external OpenTimestamps anchor on the tail is the integrity story.
//!   - It does not perform IO. The log is an in-memory data structure with
//!     deterministic serialisation. Persistence and replication are the
//!     bulletin module's concern.
//!   - It does not authorize appends. Authorization comes from a FROST
//!     signature on the entry bytes by the threshold quorum
//!     (`tests/frost_integration_test.rs`); this module is the integrity
//!     primitive underneath that signing layer.

use core::fmt;

use sha2::{Digest, Sha256};

/// Length of a SHA-256 digest in bytes.
pub const DIGEST_LEN: usize = 32;

/// Genesis digest for a new hashchain. Equal to the SHA-256 of the empty
/// byte string, which is the standard convention and recoverable by any
/// third party without any secret.
pub const GENESIS_DIGEST: [u8; DIGEST_LEN] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// A single entry in the hashchain log.
///
/// Owns its payload bytes for v0 simplicity. The payload is the
/// canonicalised bulletin entry that the FROST quorum signed; this module
/// is concerned with the integrity chain, not the payload semantics.
#[derive(Clone)]
pub struct Entry {
    pub(crate) payload: Vec<u8>,
}

impl Entry {
    /// Wrap a payload as a log entry.
    pub fn new<P: Into<Vec<u8>>>(payload: P) -> Self {
        Self {
            payload: payload.into(),
        }
    }

    /// Borrow the payload bytes.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("len", &self.payload.len())
            .finish()
    }
}

/// Append-only hashchain log.
///
/// Each appended entry advances the trailing digest to
/// `SHA-256(prev_digest || entry.payload)`. The chain stores the trailing
/// digest plus the ordered list of entries. The genesis digest is
/// `GENESIS_DIGEST`; the first appended entry's digest is therefore
/// `SHA-256(GENESIS_DIGEST || entry.payload)`.
#[derive(Clone)]
pub struct Log {
    tail: [u8; DIGEST_LEN],
    entries: Vec<Entry>,
}

impl Log {
    /// Create a new empty log with the canonical genesis digest.
    pub fn new() -> Self {
        Self {
            tail: GENESIS_DIGEST,
            entries: Vec::new(),
        }
    }

    /// Append an entry and return the new tail digest.
    pub fn append(&mut self, entry: Entry) -> [u8; DIGEST_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(self.tail);
        hasher.update(entry.payload());
        self.tail = hasher.finalize().into();
        self.entries.push(entry);
        self.tail
    }

    /// Borrow the current trailing digest. For an empty log this equals
    /// `GENESIS_DIGEST`.
    pub fn tail(&self) -> &[u8; DIGEST_LEN] {
        &self.tail
    }

    /// Borrow the ordered list of entries.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Number of entries appended.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True iff no entries have been appended.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for Log {
    fn default() -> Self {
        Self::new()
    }
}

/// Replay a chain from `start_digest` over `entries` and return the
/// resulting tail digest.
///
/// This is the verifier's primitive: given the genesis digest (or any
/// previously-published intermediate digest), the ordered list of
/// subsequent entries, and the published trailing digest, an external
/// observer can confirm that the published tail matches by calling this
/// function and comparing.
pub fn replay(start_digest: &[u8; DIGEST_LEN], entries: &[Entry]) -> [u8; DIGEST_LEN] {
    let mut current = *start_digest;
    for entry in entries {
        let mut hasher = Sha256::new();
        hasher.update(current);
        hasher.update(entry.payload());
        current = hasher.finalize().into();
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_log_has_canonical_genesis_tail() {
        let log = Log::new();
        assert_eq!(log.tail(), &GENESIS_DIGEST);
        assert!(log.is_empty());
        assert_eq!(log.len(), 0);
    }

    #[test]
    fn genesis_digest_equals_sha256_of_empty_input() {
        let computed: [u8; 32] = Sha256::new().finalize().into();
        assert_eq!(
            computed, GENESIS_DIGEST,
            "GENESIS_DIGEST must equal SHA-256(<empty>) so any third party can recover it"
        );
    }

    #[test]
    fn append_advances_tail_by_one_sha256_step() {
        let mut log = Log::new();
        let entry = Entry::new(b"ZKAC_v0_first_bulletin_entry".to_vec());

        let mut expected = Sha256::new();
        expected.update(GENESIS_DIGEST);
        expected.update(entry.payload());
        let expected_tail: [u8; 32] = expected.finalize().into();

        let tail = log.append(entry);
        assert_eq!(tail, expected_tail);
        assert_eq!(*log.tail(), expected_tail);
        assert_eq!(log.len(), 1);
    }
}
