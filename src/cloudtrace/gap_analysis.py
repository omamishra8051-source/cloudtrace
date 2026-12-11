"""Gap analysis: find silent intervals in each log source and classify them."""

from __future__ import annotations

import argparse
import json
import statistics
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from cloudtrace.schema import NormalizedEvent

# CloudTrail actions that change or stop logging itself (ATT&CK T1562.008).
LOG_CONTROL_ACTIONS = {
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "PutEventSelectors",
    "PutInsightSelectors",
}

LIKELY_TAMPERING = "LIKELY_TAMPERING"
LIKELY_BENIGN = "LIKELY_BENIGN"
UNEXPLAINED = "UNEXPLAINED"

CLOUDTRAIL = "cloudtrail"


@dataclass
class Gap:
    source: str
    kind: str  # leading | interior | trailing
    start: datetime
    end: datetime
    duration_s: float
    threshold_s: float
    before_event_id: str | None
    after_event_id: str | None


@dataclass
class GapFinding:
    gap: Gap
    classification: str
    reasons: list[str]
    trigger_event_id: str | None
    active_sources: list[str]


@dataclass
class GapReport:
    window_start: datetime
    window_end: datetime
    thresholds: dict[str, float]
    skipped_sources: dict[str, str]
    findings: list[GapFinding] = field(default_factory=list)


def _action_name(event: NormalizedEvent) -> str:
    """'cloudtrail:StopLogging' and 'StopLogging' both give 'StopLogging'."""
    return event.action.split(":")[-1]


def _find_gaps(
    source: str,
    events: list[NormalizedEvent],
    window_start: datetime,
    window_end: datetime,
    threshold_s: float,
) -> list[Gap]:
    points: list[tuple[datetime, str | None]] = [(window_start, None)]
    points += [(e.event_time, e.event_id) for e in events]
    points.append((window_end, None))

    gaps: list[Gap] = []
    last = len(points) - 2
    for i in range(len(points) - 1):
        (t0, id0), (t1, id1) = points[i], points[i + 1]
        duration = (t1 - t0).total_seconds()
        if duration <= threshold_s:
            continue
        kind = "leading" if i == 0 else "trailing" if i == last else "interior"
        gaps.append(
            Gap(
                source=source,
                kind=kind,
                start=t0,
                end=t1,
                duration_s=duration,
                threshold_s=threshold_s,
                before_event_id=id0,
                after_event_id=id1,
            )
        )
    return gaps


def _classify(
    gap: Gap,
    by_source: dict[str, list[NormalizedEvent]],
    by_id: dict[str, NormalizedEvent],
    maintenance_windows: list[tuple[datetime, datetime]],
    trigger_window_s: float,
    min_active_events: int,
) -> GapFinding:
    reasons: list[str] = []

    # Which other sources kept producing events during this gap?
    active = sorted(
        src
        for src, evs in by_source.items()
        if src != gap.source
        and sum(1 for e in evs if gap.start < e.event_time < gap.end)
        >= min_active_events
    )

    # Declared maintenance explains the gap, so it is benign.
    for m_start, m_end in maintenance_windows:
        if gap.start < m_end and gap.end > m_start:
            reasons.append(
                f"overlaps declared maintenance window {m_start.isoformat()} "
                f"to {m_end.isoformat()}"
            )
            return GapFinding(gap, LIKELY_BENIGN, reasons, None, active)

    # A logging-control action just before a CloudTrail gap is a direct cause.
    trigger: NormalizedEvent | None = None
    if gap.source == CLOUDTRAIL:
        lower = gap.start - timedelta(seconds=trigger_window_s)
        candidates = [
            e
            for e in by_source.get(CLOUDTRAIL, [])
            if lower <= e.event_time <= gap.start
            and _action_name(e) in LOG_CONTROL_ACTIONS
        ]
        if candidates:
            trigger = candidates[-1]

    closing = by_id.get(gap.after_event_id) if gap.after_event_id else None
    if closing is not None and _action_name(closing) == "StartLogging":
        reasons.append("gap closes with a StartLogging event")

    if trigger is not None:
        reasons.insert(
            0,
            f"preceded by {_action_name(trigger)} by {trigger.actor or 'unknown actor'} "
            f"at {trigger.event_time.isoformat()}",
        )
        if active:
            reasons.append(
                f"other sources kept logging during the gap: {', '.join(active)}"
            )
        return GapFinding(gap, LIKELY_TAMPERING, reasons, trigger.event_id, active)

    if not active:
        reasons.append(
            "all sources are silent: consistent with a quiet period or a "
            "collector/delivery outage"
        )
        return GapFinding(gap, LIKELY_BENIGN, reasons, None, active)

    reasons.append(
        f"{gap.source} is silent while {', '.join(active)} kept logging, "
        "with no logged cause: collector failure or unlogged tampering"
    )
    return GapFinding(gap, UNEXPLAINED, reasons, None, active)


def analyze_gaps(
    events: list[NormalizedEvent],
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    *,
    gap_factor: float = 10.0,
    min_gap_s: float = 300.0,
    min_baseline_events: int = 8,
    trigger_window_s: float = 120.0,
    min_active_events: int = 3,
    maintenance_windows: list[tuple[datetime, datetime]] | None = None,
) -> GapReport:
    if not events:
        raise ValueError("no events to analyze")
    if window_start is None:
        window_start = min(e.event_time for e in events)
    if window_end is None:
        window_end = max(e.event_time for e in events)

    in_window = [e for e in events if window_start <= e.event_time <= window_end]
    by_source: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for e in in_window:
        by_source[e.source.value].append(e)
    for evs in by_source.values():
        evs.sort(key=lambda e: (e.event_time, e.event_id))
    by_id = {e.event_id: e for e in in_window}

    thresholds: dict[str, float] = {}
    skipped: dict[str, str] = {}
    report = GapReport(window_start, window_end, thresholds, skipped)

    for source, evs in sorted(by_source.items()):
        if len(evs) < min_baseline_events:
            skipped[source] = (
                f"only {len(evs)} events; need {min_baseline_events} for a baseline"
            )
            continue
        intervals = [
            (b.event_time - a.event_time).total_seconds()
            for a, b in zip(evs, evs[1:])
        ]
        thresholds[source] = max(min_gap_s, gap_factor * statistics.median(intervals))

    for source, threshold in thresholds.items():
        for gap in _find_gaps(
            source, by_source[source], window_start, window_end, threshold
        ):
            report.findings.append(
                _classify(
                    gap,
                    by_source,
                    by_id,
                    maintenance_windows or [],
                    trigger_window_s,
                    min_active_events,
                )
            )

    report.findings.sort(key=lambda f: (f.gap.start, f.gap.source))
    return report


# ---------- command line ----------

def load_events(path: Path) -> list[NormalizedEvent]:
    events = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                events.append(NormalizedEvent.model_validate_json(line))
    return events


def main() -> None:
    parser = argparse.ArgumentParser(description="CloudTrace gap analysis")
    parser.add_argument("--run", type=Path, default=Path("data/runs/run_001"))
    args = parser.parse_args()

    events = load_events(args.run / "events.jsonl")

    # The collection window is a collection parameter, not ground truth.
    window_start = window_end = None
    truth_path = args.run / "ground_truth.json"
    if truth_path.exists():
        truth = json.loads(truth_path.read_text(encoding="utf-8"))
        window_start = datetime.fromisoformat(truth["window_start"])
        window_end = datetime.fromisoformat(truth["window_end"])

    report = analyze_gaps(events, window_start, window_end)

    print(f"Window: {report.window_start.isoformat()} -> {report.window_end.isoformat()}")
    for src, why in report.skipped_sources.items():
        print(f"Skipped {src}: {why}")
    print(f"Gaps found: {len(report.findings)}")
    for f in report.findings:
        g = f.gap
        print(
            f"- [{f.classification}] {g.source} {g.kind} "
            f"{g.start.strftime('%H:%M:%S')} -> {g.end.strftime('%H:%M:%S')} "
            f"({g.duration_s / 60:.1f} min)"
        )
        for reason in f.reasons:
            print(f"    {reason}")

    out_path = args.run / "gap_report.json"
    out_path.write_text(
        json.dumps(asdict(report), indent=2, default=lambda o: o.isoformat()),
        encoding="utf-8",
    )
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()