"""Evidence store: segmented storage, hash-chained manifest, RSA-PSS signing.

Segments are written and hashed as raw bytes (binary mode) so the bytes on
disk are exactly the bytes that were hashed, on every operating system.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from cloudtrace.schema import NormalizedEvent, canonical_json, sha256_hex

GENESIS = "0" * 64
WINDOW_MINUTES = 15
ENTRY_FIELDS = (
    "index", "source", "window_start", "path", "sha256", "event_count", "prev_hash",
)


# ---------- keys and signatures ----------

def _pss() -> padding.PSS:
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH
    )


def generate_keypair(key_dir: Path) -> None:
    key_dir = Path(key_dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (key_dir / "private.pem").write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    (key_dir / "public.pem").write_bytes(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def load_private_key(key_dir: Path) -> rsa.RSAPrivateKey:
    data = (Path(key_dir) / "private.pem").read_bytes()
    return serialization.load_pem_private_key(data, password=None)


def load_public_key(key_dir: Path) -> rsa.RSAPublicKey:
    data = (Path(key_dir) / "public.pem").read_bytes()
    return serialization.load_pem_public_key(data)


def sign_body(private_key: rsa.RSAPrivateKey, body: dict) -> str:
    signature = private_key.sign(canonical_json(body), _pss(), hashes.SHA256())
    return base64.b64encode(signature).decode("ascii")


# ---------- building the store ----------

def _window_start(ts: datetime) -> datetime:
    minute = (ts.minute // WINDOW_MINUTES) * WINDOW_MINUTES
    return ts.replace(minute=minute, second=0, microsecond=0)


def build_store(
    events: list[NormalizedEvent],
    store_dir: Path,
    private_key: rsa.RSAPrivateKey,
) -> str:
    """Write segments and a signed, hash-chained manifest. Returns the head hash."""
    store_dir = Path(store_dir)
    groups: dict[tuple[str, datetime], list[NormalizedEvent]] = defaultdict(list)
    for event in events:
        groups[(event.source.value, _window_start(event.event_time))].append(event)

    entries: list[dict] = []
    prev = GENESIS
    ordered_keys = sorted(groups, key=lambda k: (k[1], k[0]))
    for index, (source, window) in enumerate(ordered_keys):
        rel = f"segments/{source}/{window.strftime('%Y%m%dT%H%MZ')}.jsonl"
        path = store_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)

        segment_events = sorted(
            groups[(source, window)], key=lambda e: (e.event_time, e.event_id)
        )
        data = b"".join(
            e.model_dump_json().encode("utf-8") + b"\n" for e in segment_events
        )
        path.write_bytes(data)

        core = {
            "index": index,
            "source": source,
            "window_start": window.isoformat(),
            "path": rel,
            "sha256": sha256_hex(data),
            "event_count": len(segment_events),
            "prev_hash": prev,
        }
        entry_hash = sha256_hex(canonical_json(core))
        entries.append({**core, "entry_hash": entry_hash})
        prev = entry_hash

    body = {"version": 1, "entries": entries, "head": prev}
    manifest = {"body": body, "signature": sign_body(private_key, body)}
    (store_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )
    return prev


# ---------- verification ----------

@dataclass
class Issue:
    kind: str
    detail: str


@dataclass
class VerificationReport:
    ok: bool
    issues: list[Issue]
    segments_checked: int


def verify_store(
    store_dir: Path,
    public_key: rsa.RSAPublicKey,
    expected_head: str | None = None,
) -> VerificationReport:
    store_dir = Path(store_dir)
    issues: list[Issue] = []
    manifest = json.loads((store_dir / "manifest.json").read_text(encoding="utf-8"))
    body = manifest["body"]

    # 1. Signature over the whole manifest body
    try:
        public_key.verify(
            base64.b64decode(manifest["signature"]),
            canonical_json(body),
            _pss(),
            hashes.SHA256(),
        )
    except InvalidSignature:
        issues.append(Issue("SIGNATURE_INVALID", "manifest signature does not verify"))

    # 2. Hash chain, then each segment against its recorded hash
    prev = GENESIS
    listed: set[str] = set()
    checked = 0
    for position, entry in enumerate(body["entries"]):
        core = {k: entry[k] for k in ENTRY_FIELDS}
        if entry["prev_hash"] != prev:
            issues.append(
                Issue("CHAIN_BROKEN", f"entry {position}: prev_hash does not link")
            )
        if sha256_hex(canonical_json(core)) != entry["entry_hash"]:
            issues.append(
                Issue("CHAIN_BROKEN", f"entry {position}: entry hash mismatch")
            )
        prev = entry["entry_hash"]

        listed.add(entry["path"])
        segment = store_dir / entry["path"]
        if not segment.exists():
            issues.append(Issue("SEGMENT_MISSING", entry["path"]))
            continue
        checked += 1
        if sha256_hex(segment.read_bytes()) != entry["sha256"]:
            issues.append(Issue("SEGMENT_MODIFIED", entry["path"]))

    if body["head"] != prev:
        issues.append(Issue("CHAIN_BROKEN", "head does not match last entry"))

    # 3. Files on disk that the manifest never mentions
    segments_root = store_dir / "segments"
    if segments_root.exists():
        for path in sorted(segments_root.rglob("*.jsonl")):
            rel = path.relative_to(store_dir).as_posix()
            if rel not in listed:
                issues.append(Issue("SEGMENT_UNLISTED", rel))

    # 4. Head compared to a copy stored somewhere the attacker cannot reach
    if expected_head is not None and body["head"] != expected_head:
        issues.append(
            Issue("HEAD_MISMATCH", "head differs from the externally stored head")
        )

    return VerificationReport(ok=not issues, issues=issues, segments_checked=checked)


# ---------- command line ----------

def main() -> None:
    parser = argparse.ArgumentParser(description="CloudTrace evidence store")
    sub = parser.add_subparsers(dest="cmd", required=True)

    build = sub.add_parser("build", help="build a signed store from events.jsonl")
    build.add_argument("--events", type=Path, required=True)
    build.add_argument("--store", type=Path, required=True)
    build.add_argument("--keys", type=Path, required=True)

    verify = sub.add_parser("verify", help="verify a store")
    verify.add_argument("--store", type=Path, required=True)
    verify.add_argument("--keys", type=Path, required=True)
    verify.add_argument("--expected-head", default=None)

    args = parser.parse_args()

    if args.cmd == "build":
        if not (args.keys / "private.pem").exists():
            generate_keypair(args.keys)
            print(f"Generated new keypair in {args.keys}")
        lines = args.events.read_text(encoding="utf-8").splitlines()
        events = [NormalizedEvent.model_validate_json(l) for l in lines if l.strip()]
        head = build_store(events, args.store, load_private_key(args.keys))
        print(f"Built store from {len(events)} events")
        print(f"Head hash (keep a copy somewhere separate): {head}")
        return

    report = verify_store(
        args.store, load_public_key(args.keys), expected_head=args.expected_head
    )
    print(f"Segments checked: {report.segments_checked}")
    if report.ok:
        print("VERIFIED: no integrity issues found")
        return
    print(f"FAILED: {len(report.issues)} issue(s)")
    for issue in report.issues:
        print(f"  [{issue.kind}] {issue.detail}")
    sys.exit(1)


if __name__ == "__main__":
    main()