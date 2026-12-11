"""Evidence-loss injection: degrade a complete run in controlled, recorded ways.

Kept separate from the detector so the evaluation is not circular.
"""

from __future__ import annotations

import argparse
import json
import random
import shutil
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from cloudtrace.gap_analysis import load_events
from cloudtrace.schema import NormalizedEvent


@dataclass
class LossRecord:
    mode: str
    params: dict
    original_count: int
    removed_count: int
    removed_event_ids: list[str] = field(default_factory=list)


def silent_interval(
    events: list[NormalizedEvent],
    source: str,
    start: datetime,
    end: datetime,
) -> tuple[list[NormalizedEvent], LossRecord]:
    """Remove every event of `source` with start < event_time <= end.

    The event exactly at `start` is kept, so a StopLogging event at the start
    of the silence stays in the evidence, as it does in real CloudTrail.
    """
    kept: list[NormalizedEvent] = []
    removed: list[str] = []
    for e in events:
        if e.source.value == source and start < e.event_time <= end:
            removed.append(e.event_id)
        else:
            kept.append(e)
    record = LossRecord(
        mode="silent_interval",
        params={"source": source, "start": start.isoformat(), "end": end.isoformat()},
        original_count=len(events),
        removed_count=len(removed),
        removed_event_ids=removed,
    )
    return kept, record


def drop_fraction(
    events: list[NormalizedEvent],
    fraction: float,
    seed: int,
    source: str | None = None,
    protected_ids: set[str] | None = None,
) -> tuple[list[NormalizedEvent], LossRecord]:
    """Randomly remove a fraction of events (optionally only one source)."""
    if not 0.0 <= fraction <= 1.0:
        raise ValueError("fraction must be between 0 and 1")
    protected = protected_ids or set()
    candidates = sorted(
        e.event_id
        for e in events
        if (source is None or e.source.value == source)
        and e.event_id not in protected
    )
    count = round(fraction * len(candidates))
    removed_ids = set(random.Random(seed).sample(candidates, count))
    kept = [e for e in events if e.event_id not in removed_ids]
    record = LossRecord(
        mode="drop_fraction",
        params={
            "fraction": fraction,
            "seed": seed,
            "source": source,
            "protected": len(protected),
        },
        original_count=len(events),
        removed_count=len(removed_ids),
        removed_event_ids=sorted(removed_ids),
    )
    return kept, record


def write_degraded_run(
    out_dir: Path,
    events: list[NormalizedEvent],
    record: LossRecord,
    source_run: Path,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "events.jsonl", "w", encoding="utf-8") as f:
        for event in events:
            f.write(event.model_dump_json() + "\n")
    shutil.copy(source_run / "ground_truth.json", out_dir / "ground_truth.json")
    (out_dir / "loss_record.json").write_text(
        json.dumps(asdict(record), indent=2), encoding="utf-8"
    )


# ---------- command line ----------

def main() -> None:
    parser = argparse.ArgumentParser(description="CloudTrace evidence-loss injection")
    parser.add_argument("--run", type=Path, default=Path("data/runs/run_001"))
    parser.add_argument("--out", type=Path, default=Path("data/runs/run_001_silent"))
    parser.add_argument("--mode", choices=["silent", "fraction"], default="silent")
    parser.add_argument("--source", default="cloudtrail")
    parser.add_argument("--minutes", type=float, default=20.0)
    parser.add_argument("--fraction", type=float, default=0.25)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()

    events = load_events(args.run / "events.jsonl")
    truth = json.loads((args.run / "ground_truth.json").read_text(encoding="utf-8"))

    if args.mode == "silent":
        start = datetime.fromisoformat(truth["logging_stopped_at"])
        end = start + timedelta(minutes=args.minutes)
        degraded, record = silent_interval(events, args.source, start, end)
    else:
        degraded, record = drop_fraction(
            events, args.fraction, args.seed, source=args.source
        )

    write_degraded_run(args.out, degraded, record, args.run)
    print(
        f"{record.mode}: removed {record.removed_count} of {record.original_count} "
        f"events -> {args.out}"
    )


if __name__ == "__main__":
    main()