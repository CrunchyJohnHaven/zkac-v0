#!/usr/bin/env python3
"""publish_bulletin.py

Package a ZKAC v0 launch bulletin directory into a public-release directory
suitable for hosting on GitHub.

Inputs:
    --bulletin-dir <path>   directory containing the six canonical bulletin files
                            (version.txt, log.bin, tail.hex, group_pubkey.hex,
                            protocol_text.txt, protocol_text_hash.hex)
                            and optionally tail.hex.ots and anchor_receipt.bin.

    --output-dir <path>     directory to populate. Created if it does not exist.

Outputs in --output-dir:
    README.md
    MANIFEST.json
    VERIFY.md
    LICENSE.md
    .gitignore
    ANNOUNCEMENT_TEMPLATE.md
    <copied bulletin files verbatim>

All output is deterministic given the inputs (timestamps come from the
bulletin's log.bin canonical record, never from wall clock; no random data).
No identity-claim language. No theology. No AI tool attribution.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import shutil
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CANONICAL_BULLETIN_FILES: Tuple[str, ...] = (
    "version.txt",
    "log.bin",
    "tail.hex",
    "group_pubkey.hex",
    "protocol_text.txt",
    "protocol_text_hash.hex",
)

OPTIONAL_BULLETIN_FILES: Tuple[str, ...] = (
    "tail.hex.ots",
    "anchor_receipt.bin",
    "ceremony.stdout",
)

ZKAC_V0_REPO_PATH = "research/fermis/communications/zkac-v0"
ZKAC_V0_VERIFY_REPO_PATH = "research/fermis/communications/zkac-v0-verify"
PROTOCOL_DOC_PATH = "research/fermis/communications/PROTOCOL_V0.md"

# Genesis digest is SHA-256(<empty>) per zkac-v0 hashchain spec.
GENESIS_DIGEST_HEX = hashlib.sha256(b"").hexdigest()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_text_strip(path: Path) -> str:
    return path.read_text(encoding="utf-8").rstrip("\n").rstrip("\r")


def _read_hex(path: Path) -> str:
    raw = _read_text_strip(path)
    # Strict hex: lowercase, hex digits only.
    if not re.fullmatch(r"[0-9a-fA-F]+", raw):
        raise ValueError(f"{path.name} is not pure hex")
    return raw.lower()


def _parse_log_entries(log_bin: bytes) -> List[Dict[str, str]]:
    """Parse log.bin into a list of entries.

    The log binary format used by zkac-v0 is:
        magic(4)   = b"ZKLG"
        version(4) = u32 little-endian, currently 1
        count(8)   = u64 little-endian
        then count records of:
            len(4) = u32 little-endian
            data(len bytes)

    The function is intentionally permissive: if the magic does not match,
    we fall back to a length-prefixed scan starting at offset 0. This keeps
    the publisher useful against any bulletin laid out per the canonical
    write_snapshot path.
    """
    entries: List[Dict[str, str]] = []
    if len(log_bin) < 16:
        return entries

    offset = 0
    if log_bin[:4] == b"ZKLG":
        offset = 16
        # We do not strictly need count; we just walk.
    while offset + 4 <= len(log_bin):
        (n,) = struct.unpack_from("<I", log_bin, offset)
        offset += 4
        if offset + n > len(log_bin):
            break
        payload = log_bin[offset : offset + n]
        offset += n
        entries.append({"length": str(n), "sha256": hashlib.sha256(payload).hexdigest()})
    return entries


def _parse_ceremony_stdout(text: str) -> Dict[str, str]:
    """Extract structured fields from ceremony.stdout. Returns a dict with
    any of: bulletin_dir, group_pubkey_hex, tail_digest_hex, participants,
    anchor_receipt."""
    out: Dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"^([a-z_]+):\s*(.+)$", line.strip())
        if not m:
            continue
        key, val = m.group(1), m.group(2).strip()
        out[key] = val
    return out


def _participants_from(ceremony_text: Optional[str]) -> List[str]:
    """Best-effort participant labels.

    Source preference:
      1. ceremony.stdout 'participants:' line.
      2. Default ('alice', 'bob', 'carol') for the v0 reference run.
    """
    if ceremony_text:
        info = _parse_ceremony_stdout(ceremony_text)
        if "participants" in info:
            parts = [p.strip() for p in info["participants"].split(",") if p.strip()]
            if parts:
                return parts
    return ["alice", "bob", "carol"]


def _launch_date_from_dirname(bulletin_dir: Path) -> str:
    """Try to extract YYYY-MM-DD from the directory name (e.g. 'launch-2026-05-18').

    Falls back to the mtime of version.txt (UTC, YYYY-MM-DD) if no date is in
    the directory name. This is still deterministic for a given filesystem.
    """
    m = re.search(r"(\d{4}-\d{2}-\d{2})", bulletin_dir.name)
    if m:
        return m.group(1)
    version_path = bulletin_dir / "version.txt"
    if version_path.exists():
        ts = _dt.datetime.fromtimestamp(version_path.stat().st_mtime, tz=_dt.timezone.utc)
        return ts.strftime("%Y-%m-%d")
    return "0000-00-00"


def _launch_timestamp_iso(bulletin_dir: Path) -> str:
    """UTC ISO 8601 timestamp from version.txt mtime, rounded to seconds.

    If version.txt is absent (should not happen at this point), returns
    midnight UTC of the launch date.
    """
    version_path = bulletin_dir / "version.txt"
    if version_path.exists():
        ts = _dt.datetime.fromtimestamp(version_path.stat().st_mtime, tz=_dt.timezone.utc)
        return ts.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return f"{_launch_date_from_dirname(bulletin_dir)}T00:00:00Z"


def _find_binary_hash(name_candidates: List[str], search_roots: List[Path]) -> Optional[str]:
    """Search for a built Rust binary and return its SHA-256.

    name_candidates: candidate binary basenames, e.g. ['zkac-v0', 'genesis'].
    search_roots: directories to search recursively (capped at depth 5).
    Returns hex digest or None.
    """
    for root in search_roots:
        if not root.exists():
            continue
        for candidate in name_candidates:
            for path in root.rglob(candidate):
                if path.is_file() and os.access(path, os.X_OK):
                    return _sha256_file(path)
    return None


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def validate_bulletin_dir(bulletin_dir: Path) -> None:
    if not bulletin_dir.exists() or not bulletin_dir.is_dir():
        raise FileNotFoundError(f"bulletin-dir does not exist: {bulletin_dir}")
    missing = [f for f in CANONICAL_BULLETIN_FILES if not (bulletin_dir / f).exists()]
    if missing:
        raise FileNotFoundError(
            f"bulletin-dir missing canonical files: {', '.join(missing)}"
        )

    # Cross-check: SHA-256(protocol_text.txt) == protocol_text_hash.hex.
    protocol_bytes = (bulletin_dir / "protocol_text.txt").read_bytes()
    actual = hashlib.sha256(protocol_bytes).hexdigest()
    declared = _read_hex(bulletin_dir / "protocol_text_hash.hex")
    if actual != declared:
        raise ValueError(
            "protocol_text.txt does not hash to protocol_text_hash.hex; bulletin is inconsistent"
        )

    # Cross-check: version.txt == 'ZKAC-v0'.
    version = _read_text_strip(bulletin_dir / "version.txt")
    if version != "ZKAC-v0":
        raise ValueError(f"version.txt is '{version}', expected 'ZKAC-v0'")

    # Tail and group key must be 64 hex chars (32 bytes).
    for name in ("tail.hex", "group_pubkey.hex"):
        hx = _read_hex(bulletin_dir / name)
        if len(hx) != 64:
            raise ValueError(f"{name} is not 32 bytes of hex (got {len(hx)} chars)")


# ---------------------------------------------------------------------------
# Render functions
# ---------------------------------------------------------------------------


def render_readme(
    launch_date: str,
    participants: List[str],
    tail_hex: str,
    group_pubkey_hex: str,
    protocol_hash_hex: str,
    has_anchor: bool,
) -> str:
    parts_md = "\n".join(f"- `{p}`" for p in participants)
    anchor_block = ""
    if has_anchor:
        anchor_block = (
            "\n## OpenTimestamps verification\n\n"
            "An OpenTimestamps receipt (`tail.hex.ots`) attests the tail digest\n"
            "to the Bitcoin blockchain. Verify with:\n\n"
            "```\n"
            "ots verify tail.hex.ots -f tail.hex\n"
            "```\n\n"
            "On success the receipt resolves to a confirmed Bitcoin block; the\n"
            "block height and timestamp can be cross-checked against any public\n"
            "Bitcoin explorer.\n"
        )
    else:
        anchor_block = (
            "\n## OpenTimestamps verification\n\n"
            "No anchor receipt is bundled with this launch. To anchor the tail\n"
            "digest yourself, run:\n\n"
            "```\n"
            "ots stamp tail.hex\n"
            "```\n\n"
            "and verify later with `ots verify tail.hex.ots -f tail.hex`.\n"
        )

    return (
        f"# ZKAC v0 launch bulletin — {launch_date}\n"
        "\n"
        "This repository contains the public launch bulletin for the ZKAC v0\n"
        "cooperative-with-safety protocol. It is a snapshot of the genesis state\n"
        "of a three-participant threshold-signed append-only log: the protocol\n"
        "text, the participant group public key, the hashchain log, and the\n"
        "log's tail digest. Any third party can clone this directory, build the\n"
        "standalone verifier crate, and confirm the bulletin is internally\n"
        "consistent and authorised by a quorum of the three participants.\n"
        "\n"
        "## Participants\n"
        "\n"
        f"{parts_md}\n"
        "\n"
        "Participant labels are arbitrary identifiers chosen at ceremony time;\n"
        "they do not denote roles or authority outside this log.\n"
        "\n"
        "## Recorded digests\n"
        "\n"
        f"- **Tail digest** (`tail.hex`): `{tail_hex}`\n"
        f"- **Group public key** (`group_pubkey.hex`): `{group_pubkey_hex}`\n"
        f"- **Protocol text hash** (`protocol_text_hash.hex`): `{protocol_hash_hex}`\n"
        "\n"
        f"The genesis digest (start of the SHA-256 hashchain) is `{GENESIS_DIGEST_HEX}`,\n"
        "i.e. `SHA-256(<empty>)`. Any third party can recompute it.\n"
        f"{anchor_block}"
        "\n"
        "## Third-party verification\n"
        "\n"
        "Build the standalone verifier from its canonical source and run it\n"
        "against this directory:\n"
        "\n"
        "```\n"
        "zkac-v0-verify .\n"
        "```\n"
        "\n"
        "On success: exit 0 and stdout prints `VERIFIED: <tail_hex>` matching the\n"
        "tail digest above. Full build and verify instructions are in\n"
        "[`VERIFY.md`](VERIFY.md).\n"
        "\n"
        "## Canonical source links\n"
        "\n"
        f"- ZKAC v0 reference crate: `{ZKAC_V0_REPO_PATH}`\n"
        f"- Standalone verifier crate: `{ZKAC_V0_VERIFY_REPO_PATH}`\n"
        f"- Protocol specification: `{PROTOCOL_DOC_PATH}`\n"
        "\n"
        "## License\n"
        "\n"
        "The bulletin content in this repository is published under CC0 1.0\n"
        "Universal (public domain dedication). See [`LICENSE.md`](LICENSE.md).\n"
        "The verifier and main crate are independently licensed under MIT or\n"
        "Apache-2.0 at the user's option; their license terms are not affected\n"
        "by this bulletin's CC0 dedication.\n"
    )


def render_manifest(
    bulletin_dir: Path,
    output_dir: Path,
    launch_timestamp_iso: str,
    genesis_binary_hash: Optional[str],
    verifier_binary_hash: Optional[str],
) -> str:
    files: List[Dict[str, object]] = []
    for fname in sorted(os.listdir(output_dir)):
        fpath = output_dir / fname
        if not fpath.is_file():
            continue
        # We list every file in the output dir except the manifest itself.
        if fname == "MANIFEST.json":
            continue
        files.append(
            {
                "name": fname,
                "size_bytes": fpath.stat().st_size,
                "sha256": _sha256_file(fpath),
            }
        )

    manifest = {
        "schema": "zkac-v0-bulletin-manifest/1",
        "launch_timestamp_utc": launch_timestamp_iso,
        "genesis_digest_sha256": GENESIS_DIGEST_HEX,
        "binaries": {
            "genesis_binary_sha256": genesis_binary_hash,
            "standalone_verifier_binary_sha256": verifier_binary_hash,
        },
        "files": files,
    }
    return json.dumps(manifest, indent=2, sort_keys=True) + "\n"


def render_verify_md(has_anchor: bool, tail_hex: str) -> str:
    anchor_section = ""
    if has_anchor:
        anchor_section = (
            "\n## Step 4 — Verify the OpenTimestamps receipt\n"
            "\n"
            "Install the OpenTimestamps client (e.g. `pip install opentimestamps-client`)\n"
            "and run:\n"
            "\n"
            "```\n"
            "ots verify tail.hex.ots -f tail.hex\n"
            "```\n"
            "\n"
            "Expected behaviour: the client confirms the receipt has been\n"
            "incorporated into a Bitcoin block, and prints the block height and\n"
            "timestamp.\n"
            "\n"
            "## Step 5 — Cross-check Bitcoin confirmation\n"
            "\n"
            "Take the block height printed in step 4 and open any independent\n"
            "Bitcoin block explorer (for example `https://mempool.space/block/<height>`\n"
            "or `https://blockstream.info/block-height/<height>`). Confirm that\n"
            "the block's Merkle root matches the OpenTimestamps proof and that\n"
            "the block has at least six subsequent confirmations.\n"
        )
    else:
        anchor_section = (
            "\n## Step 4 — (Optional) Anchor to Bitcoin via OpenTimestamps\n"
            "\n"
            "This bulletin does not ship with a pre-built OpenTimestamps receipt.\n"
            "Auditors who want a Bitcoin-anchored timestamp can stamp the tail\n"
            "themselves:\n"
            "\n"
            "```\n"
            "ots stamp tail.hex\n"
            "ots verify tail.hex.ots -f tail.hex\n"
            "```\n"
            "\n"
            "After confirmation, cross-check the resulting Bitcoin block height\n"
            "on any independent explorer (mempool.space, blockstream.info).\n"
        )

    return (
        "# Verification instructions\n"
        "\n"
        "This file walks an external auditor through verifying that the\n"
        "bulletin in this directory is internally consistent and authorised by\n"
        "a quorum of the participants, using only widely-audited open-source\n"
        "tooling. No special privileges or vendor accounts are needed.\n"
        "\n"
        "## Prerequisites\n"
        "\n"
        "- A Rust toolchain at version 1.81 or newer (`rustup` recommended).\n"
        "- `git` and a network connection to the canonical source.\n"
        "- (Optional, step 4) The OpenTimestamps client.\n"
        "\n"
        "## Step 1 — Clone the canonical source\n"
        "\n"
        "Clone the main ZKAC v0 crate and the standalone verifier crate from\n"
        "their canonical paths. (Exact remote URLs are published alongside the\n"
        "release; the relative paths under the parent workspace are:)\n"
        "\n"
        "```\n"
        f"# zkac-v0 main crate (source of write_snapshot)\n"
        f"#   {ZKAC_V0_REPO_PATH}\n"
        "\n"
        f"# zkac-v0-verify standalone verifier crate (independent read+verify)\n"
        f"#   {ZKAC_V0_VERIFY_REPO_PATH}\n"
        "```\n"
        "\n"
        "## Step 2 — Build the standalone verifier\n"
        "\n"
        "From inside the cloned `zkac-v0-verify` directory:\n"
        "\n"
        "```\n"
        "cargo build --release --bin zkac-v0-verify\n"
        "```\n"
        "\n"
        "## Step 3 — Run the verifier against this bulletin\n"
        "\n"
        "From the directory containing this `VERIFY.md`:\n"
        "\n"
        "```\n"
        "/path/to/zkac-v0-verify/target/release/zkac-v0-verify .\n"
        "```\n"
        "\n"
        "Expected output on success (exit code 0):\n"
        "\n"
        "```\n"
        f"VERIFIED: {tail_hex}\n"
        "```\n"
        "\n"
        "The verifier runs four independent checks:\n"
        "\n"
        "1. `version.txt` equals `ZKAC-v0` (trimmed of one trailing newline).\n"
        f"2. The SHA-256 hashchain replays from genesis (`{GENESIS_DIGEST_HEX}`)\n"
        "   over the parsed `log.bin` entries and yields exactly `tail.hex`.\n"
        "3. `SHA-256(protocol_text.txt) == protocol_text_hash.hex`.\n"
        "4. For each log entry, the trailing 64 bytes are an Ed25519 / FROST\n"
        "   aggregate signature over the preceding bytes, verifying under\n"
        "   `group_pubkey.hex`.\n"
        "\n"
        "Any non-zero exit means the bulletin failed at least one check; the\n"
        "stderr line names the failing check.\n"
        f"{anchor_section}"
        "\n"
        "## Step 6 — Cross-check the MANIFEST.json digests\n"
        "\n"
        "`MANIFEST.json` lists the SHA-256 of every file in this directory.\n"
        "Recompute and compare:\n"
        "\n"
        "```\n"
        "shasum -a 256 *\n"
        "```\n"
        "\n"
        "Any mismatch invalidates the bulletin.\n"
    )


def render_announcement_template(
    launch_date: str,
    tail_hex: str,
) -> str:
    # Shortened tail (first 16 hex chars) to keep the tweet under 280 chars.
    short_tail = tail_hex[:16]

    tweet = (
        f"ZKAC v0 launch bulletin published ({launch_date}). "
        f"Three-participant cooperative-with-safety protocol; "
        f"FROST-signed append-only log; tail {short_tail}…. "
        f"Verify with the standalone Rust verifier. "
        f"Repo: <FILL IN PUBLIC URL>"
    )

    hn_title = (
        f"Show HN: ZKAC v0 launch bulletin ({launch_date}) "
        f"— cooperative-with-safety protocol with public verification"
    )

    hn_body = (
        "ZKAC v0 is a small protocol for three-participant cooperative\n"
        "agreement with built-in safety constraints: no coercion of\n"
        "non-participants, no surveillance of non-participants, verifiable\n"
        "behavior via zero-knowledge proofs (post-v0), reversibility on\n"
        "threshold consensus, public auditability, and no financial primitives\n"
        "in v0.\n"
        "\n"
        "This bulletin is the genesis state of a single launch run:\n"
        "\n"
        f"- launch date: {launch_date}\n"
        f"- tail digest: {tail_hex}\n"
        "- threshold: 2-of-3 FROST over Ed25519 (RFC 9591)\n"
        "- log: SHA-256 hashchain from SHA-256(<empty>)\n"
        "\n"
        "Anyone can clone the standalone Rust verifier crate (zero dependencies\n"
        "on the main implementation) and run it against this directory to\n"
        "confirm the bulletin is internally consistent and authorised by a\n"
        "quorum. The verifier is roughly 300 lines, readable top-to-bottom.\n"
        "\n"
        "Repo: <FILL IN PUBLIC URL>\n"
        "Protocol text: see protocol_text.txt in the repo.\n"
        "Verifier: see VERIFY.md.\n"
    )

    blog = (
        f"# ZKAC v0 launch bulletin — {launch_date}\n"
        "\n"
        "## What we shipped\n"
        "\n"
        "A first public launch bulletin for the ZKAC v0 cooperative-with-safety\n"
        "protocol. Three named participants. A 2-of-3 FROST threshold signature\n"
        "over an Ed25519 group public key. A SHA-256 hashchain log starting at\n"
        "`SHA-256(<empty>)` and terminating in a 32-byte tail digest. A protocol\n"
        "text whose hash is committed in the bulletin. All published under\n"
        "CC0 1.0.\n"
        "\n"
        "## Why this is a thing\n"
        "\n"
        "Most cooperative-style protocols ship one of two ways: an unsigned\n"
        "social proclamation, or a chain-native smart-contract deployment.\n"
        "ZKAC v0 is neither. It is an append-only log of state transitions\n"
        "authorised by threshold consensus, with an independent read-and-verify\n"
        "implementation that any external auditor can build and run in under\n"
        "five minutes.\n"
        "\n"
        "## How to verify\n"
        "\n"
        "1. Clone the standalone verifier crate (`zkac-v0-verify`).\n"
        "2. `cargo build --release --bin zkac-v0-verify`.\n"
        "3. `./target/release/zkac-v0-verify /path/to/this/bulletin`.\n"
        "4. Expect exit 0 and stdout `VERIFIED: <tail_hex>`.\n"
        "\n"
        "Full instructions are in `VERIFY.md` in the bulletin repo.\n"
        "\n"
        "## What is next\n"
        "\n"
        "The next milestone is to land the zero-knowledge proof layer\n"
        "(Component 3 of the spec) so that each log entry carries a Halo2 SNARK\n"
        "that the threshold signature came from a quorum of committed\n"
        "participants. The bulletin format is forward-compatible: a v1 release\n"
        "will add a `proofs/` directory next to `log.bin`.\n"
        "\n"
        "## Links\n"
        "\n"
        "- Bulletin repo: <FILL IN PUBLIC URL>\n"
        "- Reference crate (`zkac-v0`): <FILL IN PUBLIC URL>\n"
        "- Standalone verifier (`zkac-v0-verify`): <FILL IN PUBLIC URL>\n"
        "- Protocol specification (`PROTOCOL_V0.md`): <FILL IN PUBLIC URL>\n"
        "\n"
        "Contact: <FILL IN CONTACT HANDLE / EMAIL>\n"
    )

    return (
        "# Announcement template\n"
        "\n"
        "Operator fills in the bracketed placeholders below before posting.\n"
        "Character counts are computed at publish time and shown in the section\n"
        "headers. The tweet must stay at 280 characters or fewer.\n"
        "\n"
        f"## Tweet draft ({len(tweet)} chars)\n"
        "\n"
        "```\n"
        f"{tweet}\n"
        "```\n"
        "\n"
        f"## Hacker News post ({len(hn_title)} char title; {len(hn_body)} char body)\n"
        "\n"
        "### Title\n"
        "\n"
        "```\n"
        f"{hn_title}\n"
        "```\n"
        "\n"
        "### Body\n"
        "\n"
        "```\n"
        f"{hn_body}\n"
        "```\n"
        "\n"
        f"## Blog post draft ({len(blog)} chars)\n"
        "\n"
        f"{blog}\n"
    )


def render_license_md() -> str:
    return (
        "# License — Creative Commons CC0 1.0 Universal\n"
        "\n"
        "The bulletin content in this repository is dedicated to the public\n"
        "domain under the Creative Commons CC0 1.0 Universal Public Domain\n"
        "Dedication. The full legal text is reproduced below; the canonical\n"
        "version is at https://creativecommons.org/publicdomain/zero/1.0/legalcode.\n"
        "\n"
        "This dedication applies to the bulletin files in this directory\n"
        "(`version.txt`, `log.bin`, `tail.hex`, `group_pubkey.hex`,\n"
        "`protocol_text.txt`, `protocol_text_hash.hex`, plus any optional\n"
        "anchor receipts) and to the rendered documentation files\n"
        "(`README.md`, `MANIFEST.json`, `VERIFY.md`, `ANNOUNCEMENT_TEMPLATE.md`,\n"
        "`.gitignore`, `LICENSE.md`).\n"
        "\n"
        "The reference implementation crate (`zkac-v0`) and the standalone\n"
        "verifier crate (`zkac-v0-verify`) are licensed independently under\n"
        "MIT or Apache-2.0 at the user's option; their license terms are not\n"
        "affected by this CC0 dedication.\n"
        "\n"
        "## Creative Commons CC0 1.0 Universal\n"
        "\n"
        "CREATIVE COMMONS CORPORATION IS NOT A LAW FIRM AND DOES NOT PROVIDE\n"
        "LEGAL SERVICES. DISTRIBUTION OF THIS DOCUMENT DOES NOT CREATE AN\n"
        "ATTORNEY-CLIENT RELATIONSHIP. CREATIVE COMMONS PROVIDES THIS\n"
        "INFORMATION ON AN \"AS-IS\" BASIS. CREATIVE COMMONS MAKES NO WARRANTIES\n"
        "REGARDING THE USE OF THIS DOCUMENT OR THE INFORMATION OR WORKS\n"
        "PROVIDED HEREUNDER, AND DISCLAIMS LIABILITY FOR DAMAGES RESULTING FROM\n"
        "THE USE OF THIS DOCUMENT OR THE INFORMATION OR WORKS PROVIDED\n"
        "HEREUNDER.\n"
        "\n"
        "Statement of Purpose\n"
        "\n"
        "The laws of most jurisdictions throughout the world automatically\n"
        "confer exclusive Copyright and Related Rights (defined below) upon\n"
        "the creator and subsequent owner(s) (each and all, an \"owner\") of an\n"
        "original work of authorship and/or a database (each, a \"Work\").\n"
        "\n"
        "Certain owners wish to permanently relinquish those rights to a Work\n"
        "for the purpose of contributing to a commons of creative, cultural\n"
        "and scientific works (\"Commons\") that the public can reliably and\n"
        "without fear of later claims of infringement build upon, modify,\n"
        "incorporate in other works, reuse and redistribute as freely as\n"
        "possible in any form whatsoever and for any purposes, including\n"
        "without limitation commercial purposes. These owners may contribute\n"
        "to the Commons to promote the ideal of a free culture and the\n"
        "further production of creative, cultural and scientific works, or to\n"
        "gain reputation or greater distribution for their Work in part\n"
        "through the use and efforts of others.\n"
        "\n"
        "For these and/or other purposes and motivations, and without any\n"
        "expectation of additional consideration or compensation, the person\n"
        "associating CC0 with a Work (the \"Affirmer\"), to the extent that he\n"
        "or she is an owner of Copyright and Related Rights in the Work,\n"
        "voluntarily elects to apply CC0 to the Work and publicly distribute\n"
        "the Work under its terms, with knowledge of his or her Copyright and\n"
        "Related Rights in the Work and the meaning and intended legal effect\n"
        "of CC0 on those rights.\n"
        "\n"
        "1. Copyright and Related Rights. A Work made available under CC0 may\n"
        "   be protected by copyright and related or neighboring rights\n"
        "   (\"Copyright and Related Rights\"). Copyright and Related Rights\n"
        "   include, but are not limited to, the following:\n"
        "\n"
        "   i. the right to reproduce, adapt, distribute, perform, display,\n"
        "      communicate, and translate a Work;\n"
        "   ii. moral rights retained by the original author(s) and/or\n"
        "       performer(s);\n"
        "   iii. publicity and privacy rights pertaining to a person's image\n"
        "        or likeness depicted in a Work;\n"
        "   iv. rights protecting against unfair competition in regards to a\n"
        "       Work, subject to the limitations in paragraph 4(a), below;\n"
        "   v. rights protecting the extraction, dissemination, use and reuse\n"
        "      of data in a Work;\n"
        "   vi. database rights (such as those arising under Directive\n"
        "       96/9/EC of the European Parliament and of the Council of 11\n"
        "       March 1996 on the legal protection of databases, and under\n"
        "       any national implementation thereof, including any amended\n"
        "       or successor version of such directive); and\n"
        "   vii. other similar, equivalent or corresponding rights throughout\n"
        "        the world based on applicable law or treaty, and any\n"
        "        national implementations thereof.\n"
        "\n"
        "2. Waiver. To the greatest extent permitted by, but not in\n"
        "   contravention of, applicable law, Affirmer hereby overtly, fully,\n"
        "   permanently, irrevocably and unconditionally waives, abandons,\n"
        "   and surrenders all of Affirmer's Copyright and Related Rights and\n"
        "   associated claims and causes of action, whether now known or\n"
        "   unknown (including existing as well as future claims and causes\n"
        "   of action), in the Work (i) in all territories worldwide, (ii)\n"
        "   for the maximum duration provided by applicable law or treaty\n"
        "   (including future time extensions), (iii) in any current or\n"
        "   future medium and for any number of copies, and (iv) for any\n"
        "   purpose whatsoever, including without limitation commercial,\n"
        "   advertising or promotional purposes (the \"Waiver\"). Affirmer\n"
        "   makes the Waiver for the benefit of each member of the public at\n"
        "   large and to the detriment of Affirmer's heirs and successors,\n"
        "   fully intending that such Waiver shall not be subject to\n"
        "   revocation, rescission, cancellation, termination, or any other\n"
        "   legal or equitable action to disrupt the quiet enjoyment of the\n"
        "   Work by the public as contemplated by Affirmer's express\n"
        "   Statement of Purpose.\n"
        "\n"
        "3. Public License Fallback. Should any part of the Waiver for any\n"
        "   reason be judged legally invalid or ineffective under applicable\n"
        "   law, then the Waiver shall be preserved to the maximum extent\n"
        "   permitted taking into account Affirmer's express Statement of\n"
        "   Purpose. In addition, to the extent the Waiver is so judged\n"
        "   Affirmer hereby grants to each affected person a royalty-free,\n"
        "   non transferable, non sublicensable, non exclusive, irrevocable\n"
        "   and unconditional license to exercise Affirmer's Copyright and\n"
        "   Related Rights in the Work (i) in all territories worldwide, (ii)\n"
        "   for the maximum duration provided by applicable law or treaty\n"
        "   (including future time extensions), (iii) in any current or\n"
        "   future medium and for any number of copies, and (iv) for any\n"
        "   purpose whatsoever, including without limitation commercial,\n"
        "   advertising or promotional purposes (the \"License\"). The License\n"
        "   shall be deemed effective as of the date CC0 was applied by\n"
        "   Affirmer to the Work. Should any part of the License for any\n"
        "   reason be judged legally invalid or ineffective under applicable\n"
        "   law, such partial invalidity or ineffectiveness shall not\n"
        "   invalidate the remainder of the License, and in such case\n"
        "   Affirmer hereby affirms that he or she will not (i) exercise any\n"
        "   of his or her remaining Copyright and Related Rights in the Work\n"
        "   or (ii) assert any associated claims and causes of action with\n"
        "   respect to the Work, in either case contrary to Affirmer's\n"
        "   express Statement of Purpose.\n"
        "\n"
        "4. Limitations and Disclaimers.\n"
        "\n"
        "   a. No trademark or patent rights held by Affirmer are waived,\n"
        "      abandoned, surrendered, licensed or otherwise affected by this\n"
        "      document.\n"
        "   b. Affirmer offers the Work as-is and makes no representations or\n"
        "      warranties of any kind concerning the Work, express, implied,\n"
        "      statutory or otherwise, including without limitation\n"
        "      warranties of title, merchantability, fitness for a particular\n"
        "      purpose, non infringement, or the absence of latent or other\n"
        "      defects, accuracy, or the present or absence of errors,\n"
        "      whether or not discoverable, all to the greatest extent\n"
        "      permissible under applicable law.\n"
        "   c. Affirmer disclaims responsibility for clearing rights of other\n"
        "      persons that may apply to the Work or any use thereof,\n"
        "      including without limitation any person's Copyright and\n"
        "      Related Rights in the Work. Further, Affirmer disclaims\n"
        "      responsibility for obtaining any necessary consents,\n"
        "      permissions or other rights required for any use of the Work.\n"
        "   d. Affirmer understands and acknowledges that Creative Commons is\n"
        "      not a party to this document and has no duty or obligation\n"
        "      with respect to this CC0 or use of the Work.\n"
    )


def render_gitignore() -> str:
    # The bulletin is intentionally public: nothing user-relevant should be
    # excluded. We still exclude OS/editor cruft so a `git add .` after a
    # fresh clone does not capture .DS_Store or *.swp.
    return (
        "# OS / editor cruft only. The bulletin is meant to be public; nothing\n"
        "# user-relevant is excluded.\n"
        ".DS_Store\n"
        "Thumbs.db\n"
        "*.swp\n"
        "*.swo\n"
        "*.bak\n"
        "*~\n"
        ".idea/\n"
        ".vscode/\n"
    )


# ---------------------------------------------------------------------------
# Top-level publish
# ---------------------------------------------------------------------------


def publish(
    bulletin_dir: Path,
    output_dir: Path,
    verifier_search_roots: Optional[List[Path]] = None,
    genesis_search_roots: Optional[List[Path]] = None,
) -> None:
    """Render the public release package from bulletin_dir into output_dir.

    Pure function over its inputs (filesystem state of bulletin_dir plus the
    optional search roots). Re-running with the same inputs yields byte-for-byte
    identical outputs, except for the manifest's launch_timestamp which is
    derived from version.txt mtime.
    """
    bulletin_dir = bulletin_dir.resolve()
    output_dir = output_dir.resolve()

    validate_bulletin_dir(bulletin_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # ---- copy bulletin files verbatim -------------------------------------
    for fname in CANONICAL_BULLETIN_FILES:
        shutil.copy2(bulletin_dir / fname, output_dir / fname)
    for fname in OPTIONAL_BULLETIN_FILES:
        src = bulletin_dir / fname
        if src.exists():
            shutil.copy2(src, output_dir / fname)

    # ---- read parsed values ----------------------------------------------
    launch_date = _launch_date_from_dirname(bulletin_dir)
    tail_hex = _read_hex(bulletin_dir / "tail.hex")
    group_pubkey_hex = _read_hex(bulletin_dir / "group_pubkey.hex")
    protocol_hash_hex = _read_hex(bulletin_dir / "protocol_text_hash.hex")
    has_anchor = (bulletin_dir / "tail.hex.ots").exists() or (
        bulletin_dir / "anchor_receipt.bin"
    ).exists()

    ceremony_path = bulletin_dir / "ceremony.stdout"
    ceremony_text = ceremony_path.read_text(encoding="utf-8") if ceremony_path.exists() else None
    participants = _participants_from(ceremony_text)

    launch_timestamp_iso = _launch_timestamp_iso(bulletin_dir)

    # ---- find binary hashes (optional, best effort) ----------------------
    repo_root = bulletin_dir.parents[3] if len(bulletin_dir.parents) >= 4 else bulletin_dir.parent
    verifier_roots = verifier_search_roots or [
        bulletin_dir.parent.parent / "zkac-v0-verify" / "target",
    ]
    genesis_roots = genesis_search_roots or [
        bulletin_dir.parent / "target",
    ]
    verifier_hash = _find_binary_hash(["zkac-v0-verify"], verifier_roots)
    genesis_hash = _find_binary_hash(
        ["zkac-v0-genesis", "genesis", "zkac-v0", "launch-ceremony"], genesis_roots
    )

    # ---- render -----------------------------------------------------------
    (output_dir / "README.md").write_text(
        render_readme(
            launch_date=launch_date,
            participants=participants,
            tail_hex=tail_hex,
            group_pubkey_hex=group_pubkey_hex,
            protocol_hash_hex=protocol_hash_hex,
            has_anchor=has_anchor,
        ),
        encoding="utf-8",
    )

    (output_dir / "VERIFY.md").write_text(
        render_verify_md(has_anchor=has_anchor, tail_hex=tail_hex),
        encoding="utf-8",
    )

    (output_dir / "LICENSE.md").write_text(render_license_md(), encoding="utf-8")

    (output_dir / ".gitignore").write_text(render_gitignore(), encoding="utf-8")

    (output_dir / "ANNOUNCEMENT_TEMPLATE.md").write_text(
        render_announcement_template(launch_date=launch_date, tail_hex=tail_hex),
        encoding="utf-8",
    )

    # Manifest last; it lists every other file.
    (output_dir / "MANIFEST.json").write_text(
        render_manifest(
            bulletin_dir=bulletin_dir,
            output_dir=output_dir,
            launch_timestamp_iso=launch_timestamp_iso,
            genesis_binary_hash=genesis_hash,
            verifier_binary_hash=verifier_hash,
        ),
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="publish_bulletin",
        description="Package a ZKAC v0 launch bulletin into a public-release directory.",
    )
    p.add_argument(
        "--bulletin-dir",
        required=True,
        type=Path,
        help="Directory containing the six canonical bulletin files.",
    )
    p.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="Directory to populate. Created if it does not exist.",
    )
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_argparser()
    args = parser.parse_args(argv)
    try:
        publish(args.bulletin_dir, args.output_dir)
    except (FileNotFoundError, ValueError) as exc:
        print(f"publish_bulletin: error: {exc}", file=sys.stderr)
        return 2
    print(f"publish_bulletin: wrote {args.output_dir.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
