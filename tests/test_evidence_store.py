import json

import pytest

from cloudtrace.evidence_store import (
    ENTRY_FIELDS,
    build_store,
    generate_keypair,
    load_private_key,
    load_public_key,
    sign_body,
    verify_store,
)
from cloudtrace.generator import LogGenerator
from cloudtrace.schema import canonical_json, sha256_hex


@pytest.fixture
def store(tmp_path):
    events, _ = LogGenerator(seed=42).generate()
    key_dir = tmp_path / "keys"
    generate_keypair(key_dir)
    store_dir = tmp_path / "store"
    head = build_store(events, store_dir, load_private_key(key_dir))
    return store_dir, key_dir, head


def kinds(report):
    return {issue.kind for issue in report.issues}


def first_segment(store_dir):
    return sorted((store_dir / "segments").rglob("*.jsonl"))[0]


def read_manifest(store_dir):
    return json.loads((store_dir / "manifest.json").read_text(encoding="utf-8"))


def write_manifest(store_dir, manifest):
    (store_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


def rechain(manifest):
    """Recompute every link and the head, as an attacker without the key could."""
    prev = "0" * 64
    for entry in manifest["body"]["entries"]:
        entry["prev_hash"] = prev
        core = {k: entry[k] for k in ENTRY_FIELDS}
        entry["entry_hash"] = sha256_hex(canonical_json(core))
        prev = entry["entry_hash"]
    manifest["body"]["head"] = prev


def test_clean_store_verifies(store):
    store_dir, key_dir, head = store
    report = verify_store(store_dir, load_public_key(key_dir), expected_head=head)
    assert report.ok
    assert report.segments_checked > 0


def test_modified_segment_is_detected(store):
    store_dir, key_dir, _ = store
    seg = first_segment(store_dir)
    seg.write_bytes(seg.read_bytes() + b"tampered\n")
    report = verify_store(store_dir, load_public_key(key_dir))
    assert "SEGMENT_MODIFIED" in kinds(report)


def test_deleted_segment_is_detected(store):
    store_dir, key_dir, _ = store
    first_segment(store_dir).unlink()
    report = verify_store(store_dir, load_public_key(key_dir))
    assert "SEGMENT_MISSING" in kinds(report)


def test_unlisted_segment_is_detected(store):
    store_dir, key_dir, _ = store
    (store_dir / "segments" / "cloudtrail" / "rogue.jsonl").write_bytes(b"{}\n")
    report = verify_store(store_dir, load_public_key(key_dir))
    assert "SEGMENT_UNLISTED" in kinds(report)


def test_removed_manifest_entry_breaks_chain_and_signature(store):
    store_dir, key_dir, _ = store
    manifest = read_manifest(store_dir)
    manifest["body"]["entries"].pop(3)
    write_manifest(store_dir, manifest)
    report = verify_store(store_dir, load_public_key(key_dir))
    assert {"CHAIN_BROKEN", "SIGNATURE_INVALID"} <= kinds(report)


def test_rechained_forgery_is_caught_only_by_signature(store):
    store_dir, key_dir, _ = store
    seg = first_segment(store_dir)
    new_data = seg.read_bytes() + b"forged\n"
    seg.write_bytes(new_data)

    manifest = read_manifest(store_dir)
    rel = seg.relative_to(store_dir).as_posix()
    for entry in manifest["body"]["entries"]:
        if entry["path"] == rel:
            entry["sha256"] = sha256_hex(new_data)
    rechain(manifest)
    write_manifest(store_dir, manifest)

    report = verify_store(store_dir, load_public_key(key_dir))
    assert kinds(report) == {"SIGNATURE_INVALID"}


def test_tail_truncation_needs_external_head(store):
    """Documents a real limit: a re-signed, truncated chain looks internally valid."""
    store_dir, key_dir, head = store
    manifest = read_manifest(store_dir)
    manifest["body"]["entries"].pop()
    manifest["body"]["head"] = manifest["body"]["entries"][-1]["entry_hash"]
    manifest["signature"] = sign_body(load_private_key(key_dir), manifest["body"])
    write_manifest(store_dir, manifest)

    public_key = load_public_key(key_dir)
    assert "HEAD_MISMATCH" not in kinds(verify_store(store_dir, public_key))
    assert "HEAD_MISMATCH" in kinds(
        verify_store(store_dir, public_key, expected_head=head)
    )