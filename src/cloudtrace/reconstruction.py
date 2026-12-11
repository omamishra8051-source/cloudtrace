"""Reconstruction: rebuild attack steps from whatever evidence survived.

Each step is labelled:
  OBSERVED  - the step's authoritative record exists
  INFERRED  - only corroborating records from other sources exist
Gaps that may hide further activity are listed separately as unresolved.

Ground truth is never read here; compare_to_truth() is for evaluation only.
Confidence values are transparent heuristics, to be calibrated later.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Optional

from cloudtrace.gap_analysis import (
    LIKELY_TAMPERING,
    LOG_CONTROL_ACTIONS,
    UNEXPLAINED,
    GapReport,
    analyze_gaps,
    load_events,
)
from cloudtrace.schema import NormalizedEvent

OBSERVED = "OBSERVED"
INFERRED = "INFERRED"

CT = "cloudtrail"
CONFIG = "config"
GUARDDUTY = "guardduty"
S3_ACCESS = "s3_access"
VPC_FLOW = "vpc_flow"

# Maximum delay between an action and the record each source makes of it.
DEFAULT_LAGS_S = {
    CT: 0.0,
    CONFIG: 120.0,
    GUARDDUTY: 600.0,
    VPC_FLOW: 120.0,
    S3_ACCESS: 120.0,
}
MIN_EXFIL_BYTES = 1_000_000


# ---------- data model ----------

@dataclass
class Suspect:
    actor: str
    ip: str


@dataclass
class ReconstructedStep:
    name: str
    technique: str
    category: str
    confidence: float
    time_start: datetime
    time_end: datetime
    primary_event_ids: list[str]
    corroborating_event_ids: list[str]
    corroborating_sources: list[str]
    absence_explained_by_gap: Optional[bool]
    notes: list[str] = field(default_factory=list)


@dataclass
class UnresolvedItem:
    kind: str
    source: str
    start: datetime
    end: datetime
    classification: str
    inferred_steps_inside: list[str]
    unconfirmed_steps: list[str]
    note: str


@dataclass
class Reconstruction:
    suspect_actor: Optional[str]
    suspect_ip: Optional[str]
    steps: list[ReconstructedStep]
    unresolved: list[UnresolvedItem]


# ---------- rule library (the fixed attack grammar) ----------

def _action_name(event: NormalizedEvent) -> str:
    return event.action.split(":")[-1]


def _ct_any(*names: str) -> Callable:
    def match(e: NormalizedEvent, s: Optional[Suspect]) -> bool:
        return _action_name(e) in names

    return match


def _ct_from_suspect(*names: str) -> Callable:
    def match(e: NormalizedEvent, s: Optional[Suspect]) -> bool:
        return _action_name(e) in names and e.source_ip == s.ip

    return match


def _console_login_success(e: NormalizedEvent, s: Optional[Suspect]) -> bool:
    response = e.raw.get("responseElements") or {}
    return (
        _action_name(e) == "ConsoleLogin"
        and e.source_ip == s.ip
        and response.get("ConsoleLogin") == "Success"
    )


def _config_trail(**expected) -> Callable:
    def match(e: NormalizedEvent, s: Optional[Suspect]) -> bool:
        raw = e.raw
        return raw.get("resourceType") == "AWS::CloudTrail::Trail" and all(
            raw.get(k) == v for k, v in expected.items()
        )

    return match


def _config_iam_attach(e: NormalizedEvent, s: Optional[Suspect]) -> bool:
    raw = e.raw
    return (
        raw.get("resourceType") == "AWS::IAM::User"
        and raw.get("resourceId") == s.actor.split("/")[-1]
        and "attach" in str(raw.get("change", "")).lower()
    )


def _guardduty_logging(e: NormalizedEvent, s: Optional[Suspect]) -> bool:
    return (
        "CloudTrailLoggingDisabled" in e.action
        or "LoggingConfigurationModified" in e.action
    )


def _s3_get_by_suspect(e: NormalizedEvent, s: Optional[Suspect]) -> bool:
    return (
        e.action == "REST.GET.OBJECT"
        and e.source_ip == s.ip
        and e.raw.get("httpStatus") == 200
    )


def _vpc_to_suspect(e: NormalizedEvent, s: Optional[Suspect]) -> bool:
    return (
        e.raw.get("dstaddr") == s.ip
        and e.raw.get("action") == "ACCEPT"
        and (e.raw.get("bytes") or 0) >= MIN_EXFIL_BYTES
    )


@dataclass(frozen=True)
class Leg:
    source: str
    match: Callable
    needs_suspect: bool = False


@dataclass(frozen=True)
class StepRule:
    name: str
    technique: str
    primary: Leg
    corroborators: tuple = ()


RULES = (
    StepRule(
        "initial_access",
        "T1078",
        Leg(CT, _console_login_success, True),
    ),
    StepRule(
        "privilege_escalation",
        "T1098",
        Leg(CT, _ct_from_suspect("AttachUserPolicy", "PutUserPolicy"), True),
        (Leg(CONFIG, _config_iam_attach, True),),
    ),
    StepRule(
        "defense_evasion",
        "T1562.008",
        Leg(CT, _ct_any("StopLogging", "UpdateTrail", "PutEventSelectors")),
        (
            Leg(CONFIG, _config_trail(isLogging=False)),
            Leg(GUARDDUTY, _guardduty_logging),
        ),
    ),
    StepRule(
        "exfiltration",
        "T1530",
        Leg(S3_ACCESS, _s3_get_by_suspect, True),
        (Leg(VPC_FLOW, _vpc_to_suspect, True),),
    ),
    StepRule(
        "cover_tracks",
        "T1562.008",
        Leg(CT, _ct_any("DeleteTrail")),
        (Leg(CONFIG, _config_trail(configurationItemStatus="ResourceDeleted")),),
    ),
)


# ---------- helpers ----------

def identify_suspect(events: list[NormalizedEvent]) -> Optional[Suspect]:
    """Pivot on the actor and IP behind logging-control actions."""
    votes: Counter = Counter()
    for e in events:
        anchor = (
            e.source.value == CT and _action_name(e) in LOG_CONTROL_ACTIONS
        ) or (e.source.value == GUARDDUTY and _guardduty_logging(e, None))
        if anchor and e.actor and e.source_ip:
            votes[(e.actor, e.source_ip)] += 1
    if not votes:
        return None
    (actor, ip), _ = votes.most_common(1)[0]
    return Suspect(actor, ip)


def _match(
    leg: Leg,
    by_source: dict[str, list[NormalizedEvent]],
    suspect: Optional[Suspect],
) -> list[NormalizedEvent]:
    if leg.needs_suspect and suspect is None:
        return []
    return [e for e in by_source.get(leg.source, []) if leg.match(e, suspect)]


def _gap_explains(
    report: GapReport, source: str, start: datetime, end: datetime
) -> bool:
    return any(
        f.gap.source == source and f.gap.start < end and f.gap.end > start
        for f in report.findings
    )


def _confidence(category: str, n_sources: int, explained: Optional[bool]) -> float:
    if category == OBSERVED:
        return round(min(0.99, 0.90 + 0.05 * n_sources), 2)
    value = 0.45 + 0.15 * n_sources + (0.10 if explained else 0.0)
    return round(min(0.90, value), 2)


# ---------- reconstruction ----------

def reconstruct(
    events: list[NormalizedEvent],
    report: GapReport,
    *,
    lags: Optional[dict[str, float]] = None,
    skew_s: float = 5.0,
) -> Reconstruction:
    lag = {**DEFAULT_LAGS_S, **(lags or {})}
    by_source: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for e in sorted(events, key=lambda e: (e.event_time, e.event_id)):
        by_source[e.source.value].append(e)

    suspect = identify_suspect(events)
    steps: list[ReconstructedStep] = []

    for rule in RULES:
        primary = _match(rule.primary, by_source, suspect)
        corroborating: list[NormalizedEvent] = []
        for leg in rule.corroborators:
            matched = _match(leg, by_source, suspect)
            if primary:
                lo = min(e.event_time for e in primary) - timedelta(seconds=skew_s)
                hi = max(e.event_time for e in primary) + timedelta(
                    seconds=lag[leg.source]
                )
                matched = [e for e in matched if lo <= e.event_time <= hi]
            corroborating.extend(matched)

        if not primary and not corroborating:
            continue

        corroborating.sort(key=lambda e: (e.event_time, e.event_id))
        sources = sorted({e.source.value for e in corroborating})
        notes: list[str] = []

        if primary:
            category = OBSERVED
            start = min(e.event_time for e in primary)
            end = max(e.event_time for e in primary)
            explained = None
        else:
            category = INFERRED
            start = min(
                e.event_time - timedelta(seconds=lag[e.source.value])
                for e in corroborating
            )
            end = max(e.event_time for e in corroborating)
            explained = _gap_explains(report, rule.primary.source, start, end)
            notes.append(f"no {rule.primary.source} record of this step survives")
            notes.append(
                f"a {rule.primary.source} gap covers the expected time"
                if explained
                else f"no {rule.primary.source} gap explains the missing record"
            )

        steps.append(
            ReconstructedStep(
                name=rule.name,
                technique=rule.technique,
                category=category,
                confidence=_confidence(category, len(sources), explained),
                time_start=start,
                time_end=end,
                primary_event_ids=[e.event_id for e in primary],
                corroborating_event_ids=[e.event_id for e in corroborating],
                corroborating_sources=sources,
                absence_explained_by_gap=explained,
                notes=notes,
            )
        )

    steps.sort(key=lambda s: (s.time_start, s.time_end, s.name))

    recovered = {s.name for s in steps}
    rule_by_name = {r.name: r for r in RULES}
    unresolved: list[UnresolvedItem] = []
    for finding in report.findings:
        if finding.classification not in (LIKELY_TAMPERING, UNEXPLAINED):
            continue
        g = finding.gap
        inside = [
            s.name
            for s in steps
            if s.category == INFERRED
            and rule_by_name[s.name].primary.source == g.source
            and s.time_start < g.end
            and s.time_end > g.start
        ]
        unconfirmed = [
            r.name
            for r in RULES
            if r.primary.source == g.source and r.name not in recovered
        ]
        unresolved.append(
            UnresolvedItem(
                kind="blind_interval",
                source=g.source,
                start=g.start,
                end=g.end,
                classification=finding.classification,
                inferred_steps_inside=inside,
                unconfirmed_steps=unconfirmed,
                note=(
                    f"{g.source} recorded nothing for {g.duration_s / 60:.1f} minutes; "
                    "other actions it would normally log in that interval can be "
                    "neither confirmed nor ruled out"
                ),
            )
        )

    return Reconstruction(
        suspect_actor=suspect.actor if suspect else None,
        suspect_ip=suspect.ip if suspect else None,
        steps=steps,
        unresolved=unresolved,
    )


# ---------- evaluation against ground truth (never used by reconstruct) ----------

def compare_to_truth(rec: Reconstruction, truth: dict, slack_s: float = 1.0) -> dict:
    by_name = {s.name: s for s in rec.steps}
    slack = timedelta(seconds=slack_s)
    rows = []
    for step in truth["steps"]:
        got = by_name.get(step["name"])
        if got is None:
            rows.append(
                {
                    "step": step["name"],
                    "recovered": False,
                    "category": None,
                    "confidence": None,
                    "time_ok": None,
                }
            )
            continue
        when = datetime.fromisoformat(step["time"])
        rows.append(
            {
                "step": step["name"],
                "recovered": True,
                "category": got.category,
                "confidence": got.confidence,
                "time_ok": got.time_start - slack <= when <= got.time_end + slack,
            }
        )

    truth_names = [s["name"] for s in truth["steps"]]
    recovered_names = {r["step"] for r in rows if r["recovered"]}
    got_order = [s.name for s in rec.steps if s.name in truth_names]
    want_order = [n for n in truth_names if n in recovered_names]
    return {
        "rows": rows,
        "recall": len(recovered_names) / len(truth_names) if truth_names else 0.0,
        "false_steps": [s.name for s in rec.steps if s.name not in truth_names],
        "ordering_ok": got_order == want_order,
    }


# ---------- command line ----------

def main() -> None:
    parser = argparse.ArgumentParser(description="CloudTrace reconstruction")
    parser.add_argument("--run", type=Path, default=Path("data/runs/run_001"))
    args = parser.parse_args()

    events = load_events(args.run / "events.jsonl")

    truth = None
    window_start = window_end = None
    truth_path = args.run / "ground_truth.json"
    if truth_path.exists():
        truth = json.loads(truth_path.read_text(encoding="utf-8"))
        window_start = datetime.fromisoformat(truth["window_start"])
        window_end = datetime.fromisoformat(truth["window_end"])

    report = analyze_gaps(events, window_start, window_end)
    rec = reconstruct(events, report)

    print(f"Suspect: {rec.suspect_actor} from {rec.suspect_ip}")
    print(f"Recovered steps: {len(rec.steps)}")
    for s in rec.steps:
        print(
            f"- [{s.category} {s.confidence:.2f}] {s.name} ({s.technique}) "
            f"{s.time_start.strftime('%H:%M:%S')} -> {s.time_end.strftime('%H:%M:%S')}"
        )
        print(
            f"    primary events: {len(s.primary_event_ids)}; "
            f"corroborated by: {', '.join(s.corroborating_sources) or 'none'}"
        )
        for note in s.notes:
            print(f"    {note}")

    print(f"Unresolved items: {len(rec.unresolved)}")
    for u in rec.unresolved:
        print(
            f"- {u.kind} {u.source} {u.start.strftime('%H:%M:%S')} -> "
            f"{u.end.strftime('%H:%M:%S')} [{u.classification}]"
        )
        print(f"    {u.note}")
        if u.inferred_steps_inside:
            print(f"    inferred inside: {', '.join(u.inferred_steps_inside)}")
        if u.unconfirmed_steps:
            print(f"    could not be recovered: {', '.join(u.unconfirmed_steps)}")

    if truth is not None:
        cmp = compare_to_truth(rec, truth)
        print(
            f"Against ground truth: step recall {cmp['recall']:.0%}, "
            f"false steps {cmp['false_steps'] or 'none'}, "
            f"ordering {'ok' if cmp['ordering_ok'] else 'WRONG'}"
        )
        for row in cmp["rows"]:
            print(
                f"    {row['step']}: "
                + (
                    f"{row['category']} {row['confidence']:.2f}, "
                    f"time {'ok' if row['time_ok'] else 'OUTSIDE interval'}"
                    if row["recovered"]
                    else "MISSED"
                )
            )

    out_path = args.run / "reconstruction.json"
    out_path.write_text(
        json.dumps(asdict(rec), indent=2, default=lambda o: o.isoformat()),
        encoding="utf-8",
    )
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()