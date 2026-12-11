"""Run the local CloudTrace collection-to-reconstruction pipeline."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from cloudtrace.evidence_store import (
    build_store,
    generate_keypair,
    load_private_key,
    load_public_key,
    verify_store,
)
from cloudtrace.gap_analysis import analyze_gaps, load_events
from cloudtrace.reconstruction import reconstruct


@dataclass
class PipelineResult:
    event_count: int
    evidence_store: str
    evidence_head: str
    integrity_ok: bool
    integrity_issues: list[dict]
    gap_count: int
    reconstructed_steps: int
    unresolved_count: int
    integrity_report: str
    gap_report: str
    reconstruction_report: str
    pipeline_manifest: str


def _write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, default=str), encoding="utf-8")


def run_pipeline(
    events_path: Path,
    run_dir: Path,
    keys_dir: Path,
    *,
    expected_head: str | None = None,
) -> PipelineResult:
    """Run all local analysis stages without using ground truth."""
    events_path = Path(events_path)
    run_dir = Path(run_dir)
    keys_dir = Path(keys_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    events = load_events(events_path)

    if not (keys_dir / "private.pem").exists():
        generate_keypair(keys_dir)
    private_key = load_private_key(keys_dir)
    public_key = load_public_key(keys_dir)

    store_dir = run_dir / "evidence_store"
    head = build_store(events, store_dir, private_key)
    integrity = verify_store(store_dir, public_key, expected_head=expected_head)
    integrity_data = {
        "ok": integrity.ok,
        "segments_checked": integrity.segments_checked,
        "issues": [asdict(issue) for issue in integrity.issues],
        "head": head,
    }
    integrity_path = run_dir / "integrity_report.json"
    _write_json(integrity_path, integrity_data)

    gap_report = analyze_gaps(events)
    gap_data = asdict(gap_report)
    gap_path = run_dir / "gap_report.json"
    _write_json(gap_path, gap_data)

    reconstruction = reconstruct(events, gap_report)
    reconstruction_path = run_dir / "reconstruction.json"
    _write_json(reconstruction_path, asdict(reconstruction))

    pipeline_data = {
        "events_path": str(events_path),
        "event_count": len(events),
        "evidence_store": str(store_dir),
        "evidence_head": head,
        "integrity_ok": integrity.ok,
        "gap_count": len(gap_report.findings),
        "reconstructed_steps": len(reconstruction.steps),
        "unresolved_count": len(reconstruction.unresolved),
    }
    pipeline_path = run_dir / "pipeline_manifest.json"
    _write_json(pipeline_path, pipeline_data)

    return PipelineResult(
        event_count=len(events),
        evidence_store=str(store_dir),
        evidence_head=head,
        integrity_ok=integrity.ok,
        integrity_issues=[asdict(issue) for issue in integrity.issues],
        gap_count=len(gap_report.findings),
        reconstructed_steps=len(reconstruction.steps),
        unresolved_count=len(reconstruction.unresolved),
        integrity_report=str(integrity_path),
        gap_report=str(gap_path),
        reconstruction_report=str(reconstruction_path),
        pipeline_manifest=str(pipeline_path),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the local CloudTrace pipeline")
    parser.add_argument("--events", type=Path, required=True)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--keys", type=Path, required=True)
    parser.add_argument("--expected-head", default=None)
    args = parser.parse_args()

    result = run_pipeline(
        args.events,
        args.run,
        args.keys,
        expected_head=args.expected_head,
    )
    print(f"Events: {result.event_count}")
    print(f"Evidence store: {result.evidence_store}")
    print(f"Integrity: {'VERIFIED' if result.integrity_ok else 'FAILED'}")
    print(f"Gaps: {result.gap_count}")
    print(f"Reconstructed steps: {result.reconstructed_steps}")
    print(f"Unresolved items: {result.unresolved_count}")
    print(f"Wrote {result.pipeline_manifest}")


if __name__ == "__main__":
    main()
