"""Tests for publish_bulletin.py.

Pytest discovers these by name (test_*.py). Run from the zkac-v0 directory:

    pytest tests/test_publish_bulletin.py -v

All three required tests are present plus a few invariant checks:
    1. publish_creates_all_files       — required
    2. manifest_hashes_match_bulletin_files  — required
    3. readme_includes_tail_digest     — required
    4. no_identity_claims_or_theology  — quality bar
    5. announcement_tweet_under_280    — quality bar
    6. deterministic_on_rerun          — quality bar
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import sys
from pathlib import Path

import pytest

# Make publish_bulletin importable when pytest is run from the package root.
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import publish_bulletin  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _make_sample_bulletin(target: Path) -> dict:
    """Build a self-consistent sample bulletin directory.

    Returns a dict with the key hex values so tests can refer to them
    without re-reading the files.
    """
    target.mkdir(parents=True, exist_ok=True)

    protocol_text = (
        "ZKAC v0 cooperative-with-safety protocol; "
        "no coercion of non-participants; "
        "verifiable behavior via accompanying zero-knowledge proofs; "
        "reversibility on threshold consensus; "
        "no financial primitives in v0.\n"
    ).encode("utf-8")

    (target / "version.txt").write_bytes(b"ZKAC-v0\n")
    (target / "protocol_text.txt").write_bytes(protocol_text)

    protocol_hash = hashlib.sha256(protocol_text).hexdigest()
    (target / "protocol_text_hash.hex").write_text(protocol_hash + "\n", encoding="utf-8")

    # Build a one-entry log.bin with a 16-byte header + one length-prefixed
    # payload. The publisher does not verify cryptographic correctness;
    # it only needs a well-formed bulletin.
    payload = b"sample-log-entry-payload-with-quorum-signature" + b"\x00" * 32
    header = b"ZKLG" + struct.pack("<I", 1) + struct.pack("<Q", 1)
    log_bin = header + struct.pack("<I", len(payload)) + payload
    (target / "log.bin").write_bytes(log_bin)

    # Tail digest: deterministic SHA-256 from genesis over our single payload.
    # The publisher does not check this matches a hashchain; it only requires
    # 64 hex chars.
    tail_hex = hashlib.sha256(hashlib.sha256(b"").digest() + payload).hexdigest()
    (target / "tail.hex").write_text(tail_hex + "\n", encoding="utf-8")

    # Group public key: any 32-byte hex string is structurally valid for the
    # publisher's purposes.
    group_pubkey_hex = ("ab" * 32)
    (target / "group_pubkey.hex").write_text(group_pubkey_hex + "\n", encoding="utf-8")

    # Ceremony stdout with declared participants.
    (target / "ceremony.stdout").write_text(
        "zkac-v0 launch ceremony complete\n"
        "--------------------------------\n"
        f"bulletin_dir:       {target}\n"
        f"group_pubkey_hex:   {group_pubkey_hex}\n"
        f"tail_digest_hex:    {tail_hex}\n"
        "participants:       alice, bob, carol\n"
        "anchor_receipt:     (--anchor not requested)\n",
        encoding="utf-8",
    )

    return {
        "tail_hex": tail_hex,
        "group_pubkey_hex": group_pubkey_hex,
        "protocol_text_hash_hex": protocol_hash,
    }


@pytest.fixture()
def sample_bulletin(tmp_path: Path):
    bdir = tmp_path / "launch-2026-05-18"
    info = _make_sample_bulletin(bdir)
    out = tmp_path / "publish-out"
    publish_bulletin.publish(bdir, out)
    return {
        "bulletin_dir": bdir,
        "output_dir": out,
        **info,
    }


# ---------------------------------------------------------------------------
# Required tests
# ---------------------------------------------------------------------------


def test_publish_creates_all_files(sample_bulletin):
    """All seven required output artefacts plus the copied bulletin files exist."""
    out = sample_bulletin["output_dir"]

    required_rendered = {
        "README.md",
        "MANIFEST.json",
        "VERIFY.md",
        "LICENSE.md",
        ".gitignore",
        "ANNOUNCEMENT_TEMPLATE.md",
    }
    for name in required_rendered:
        path = out / name
        assert path.exists(), f"missing rendered file: {name}"
        assert path.stat().st_size > 0, f"rendered file is empty: {name}"

    # Plus the six bulletin files copied verbatim.
    for name in publish_bulletin.CANONICAL_BULLETIN_FILES:
        path = out / name
        assert path.exists(), f"missing canonical bulletin file in output: {name}"

    # Bulletin files copied verbatim.
    bdir = sample_bulletin["bulletin_dir"]
    for name in publish_bulletin.CANONICAL_BULLETIN_FILES:
        assert (out / name).read_bytes() == (bdir / name).read_bytes(), (
            f"copy is not verbatim: {name}"
        )


def test_manifest_hashes_match_bulletin_files(sample_bulletin):
    """Every file listed in MANIFEST.json hashes to the recorded SHA-256."""
    out = sample_bulletin["output_dir"]
    manifest = json.loads((out / "MANIFEST.json").read_text(encoding="utf-8"))

    assert manifest["schema"] == "zkac-v0-bulletin-manifest/1"
    assert manifest["launch_timestamp_utc"].endswith("Z")
    assert (
        manifest["genesis_digest_sha256"]
        == hashlib.sha256(b"").hexdigest()
    )

    file_entries = manifest["files"]
    assert len(file_entries) > 0

    # MANIFEST.json itself should not list itself (circular reference).
    listed_names = {entry["name"] for entry in file_entries}
    assert "MANIFEST.json" not in listed_names

    # Every listed file must exist on disk with the recorded SHA-256.
    for entry in file_entries:
        path = out / entry["name"]
        assert path.exists(), f"manifest lists missing file: {entry['name']}"

        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        assert h.hexdigest() == entry["sha256"], (
            f"hash mismatch for {entry['name']}: "
            f"manifest={entry['sha256']} actual={h.hexdigest()}"
        )
        assert entry["size_bytes"] == path.stat().st_size

    # Every non-manifest file on disk should be listed.
    on_disk = {p.name for p in out.iterdir() if p.is_file() and p.name != "MANIFEST.json"}
    assert on_disk == listed_names, (
        f"manifest is not exhaustive; on disk only: {on_disk - listed_names}, "
        f"in manifest only: {listed_names - on_disk}"
    )


def test_readme_includes_tail_digest(sample_bulletin):
    """README.md contains the bulletin's tail.hex verbatim."""
    out = sample_bulletin["output_dir"]
    readme = (out / "README.md").read_text(encoding="utf-8")
    assert sample_bulletin["tail_hex"] in readme, (
        "tail digest missing from README.md"
    )
    # Group pubkey and protocol hash should also surface.
    assert sample_bulletin["group_pubkey_hex"] in readme
    assert sample_bulletin["protocol_text_hash_hex"] in readme


# ---------------------------------------------------------------------------
# Quality-bar tests
# ---------------------------------------------------------------------------


FORBIDDEN_PHRASES = [
    # Identity-claim language (multi-word so we do not false-positive on
    # ordinary English uses like "chosen at ceremony time").
    "i am the ",
    "we are the ",
    "messiah",
    "prophet",
    "chosen one",
    "the chosen",
    "anointed",
    "saviour of",
    "savior of",
    "divine ",
    "holy ",
    "sacred ",
    # AI attribution.
    "claude",
    "anthropic",
    "openai",
    "co-authored-by",
    "generated with",
    "with the help of ai",
    "ai-assisted",
    "ai assisted",
    "written by ai",
    "ai-generated",
    "ai generated",
]


def test_no_identity_claims_or_theology(sample_bulletin):
    """No rendered output contains identity claims, theology, or AI attribution."""
    out = sample_bulletin["output_dir"]
    rendered_files = [
        "README.md",
        "VERIFY.md",
        "LICENSE.md",
        "ANNOUNCEMENT_TEMPLATE.md",
        ".gitignore",
        "MANIFEST.json",
    ]
    for name in rendered_files:
        text = (out / name).read_text(encoding="utf-8").lower()
        for phrase in FORBIDDEN_PHRASES:
            assert phrase not in text, (
                f"{name} contains forbidden phrase: {phrase!r}"
            )


def test_announcement_tweet_under_280(sample_bulletin):
    """The tweet draft inside ANNOUNCEMENT_TEMPLATE.md is at most 280 chars."""
    out = sample_bulletin["output_dir"]
    text = (out / "ANNOUNCEMENT_TEMPLATE.md").read_text(encoding="utf-8")

    # The tweet is the code block immediately under "## Tweet draft (...".
    # We extract by scanning for the first '```' after the heading.
    idx = text.find("## Tweet draft")
    assert idx != -1, "tweet section missing"
    fence_start = text.find("```", idx)
    fence_end = text.find("```", fence_start + 3)
    assert fence_start != -1 and fence_end != -1
    tweet_body = text[fence_start + 3 : fence_end].strip("\n")
    assert len(tweet_body) <= 280, (
        f"tweet is {len(tweet_body)} chars (limit 280): {tweet_body!r}"
    )


def test_deterministic_on_rerun(tmp_path: Path):
    """Re-publishing the same bulletin into a fresh output dir yields the same
    rendered files (excluding MANIFEST.json which embeds launch_timestamp_utc
    derived from mtime, and excluding fields that depend on binary search)."""
    bdir = tmp_path / "launch-2026-05-18"
    _make_sample_bulletin(bdir)

    out_a = tmp_path / "out-a"
    out_b = tmp_path / "out-b"
    publish_bulletin.publish(bdir, out_a)
    publish_bulletin.publish(bdir, out_b)

    for name in ("README.md", "VERIFY.md", "LICENSE.md", ".gitignore", "ANNOUNCEMENT_TEMPLATE.md"):
        assert (out_a / name).read_bytes() == (out_b / name).read_bytes(), (
            f"non-deterministic output for {name}"
        )

    # MANIFEST should also be identical, since launch_timestamp comes from the
    # same version.txt mtime in both runs.
    assert (out_a / "MANIFEST.json").read_bytes() == (out_b / "MANIFEST.json").read_bytes()


def test_rejects_inconsistent_bulletin(tmp_path: Path):
    """A bulletin whose protocol_text_hash.hex does not match protocol_text.txt
    is rejected before any output is written."""
    bdir = tmp_path / "bad"
    _make_sample_bulletin(bdir)
    # Corrupt the hash.
    (bdir / "protocol_text_hash.hex").write_text(("00" * 32) + "\n", encoding="utf-8")

    out = tmp_path / "out"
    with pytest.raises(ValueError, match="protocol_text"):
        publish_bulletin.publish(bdir, out)


def test_rejects_missing_canonical_file(tmp_path: Path):
    bdir = tmp_path / "bad"
    _make_sample_bulletin(bdir)
    os.remove(bdir / "tail.hex")
    out = tmp_path / "out"
    with pytest.raises(FileNotFoundError, match="tail.hex"):
        publish_bulletin.publish(bdir, out)
