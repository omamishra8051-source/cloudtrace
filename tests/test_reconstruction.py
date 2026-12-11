from dataclasses import asdict
from datetime import datetime, timedelta

from cloudtrace.gap_analysis import analyze_gaps
from cloudtrace.generator import LogGenerator
from cloudtrace.loss import silent_interval
from cloudtrace.reconstruction import (
    INFERRED,
    OBSERVED,
    compare_to_truth,
    reconstruct,
)

NAMES = [
    "initial_access",
    "privilege_escalation",
    "defense_evasion",
    "exfiltration",
    "cover_tracks",
]


def _reconstruct(events, truth):
    report = analyze_gaps(
        events,
        datetime.fromisoformat(truth.window_start),
        datetime.fromisoformat(truth.window_end),
    )
    return reconstruct(events, report)


def _silenced(events, truth):
    stopped_at = datetime.fromisoformat(truth.logging_stopped_at)
    degraded, _ = silent_interval(
        events, "cloudtrail", stopped_at, stopped_at + timedelta(minutes=20)
    )
    return degraded


def test_complete_run_recovers_every_step_as_observed():
    events, truth = LogGenerator(seed=42).generate()
    rec = _reconstruct(events, truth)

    assert [s.name for s in rec.steps] == NAMES
    assert all(s.category == OBSERVED for s in rec.steps)
    assert all(s.confidence >= 0.90 for s in rec.steps)
    assert rec.unresolved == []

    cmp = compare_to_truth(rec, asdict(truth))
    assert cmp["recall"] == 1.0
    assert cmp["false_steps"] == []
    assert cmp["ordering_ok"]
    assert all(row["time_ok"] for row in cmp["rows"])


def test_silenced_cloudtrail_step_is_inferred_from_config():
    events, truth = LogGenerator(seed=42).generate()
    rec = _reconstruct(_silenced(events, truth), truth)
    by_name = {s.name: s for s in rec.steps}

    for name in NAMES[:4]:
        assert by_name[name].category == OBSERVED
    cover = by_name["cover_tracks"]
    assert cover.category == INFERRED
    assert cover.primary_event_ids == []
    assert cover.corroborating_sources == ["config"]
    assert cover.absence_explained_by_gap is True
    assert 0.5 < cover.confidence < by_name["defense_evasion"].confidence

    item = next(u for u in rec.unresolved if u.source == "cloudtrail")
    assert "cover_tracks" in item.inferred_steps_inside

    cmp = compare_to_truth(rec, asdict(truth))
    assert cmp["recall"] == 1.0
    assert cmp["false_steps"] == []
    assert cmp["ordering_ok"]
    assert all(row["time_ok"] for row in cmp["rows"])


def test_step_with_no_surviving_evidence_is_unconfirmed_not_invented():
    events, truth = LogGenerator(seed=42).generate()
    degraded = [
        e
        for e in _silenced(events, truth)
        if not (
            e.source.value == "config"
            and e.raw.get("configurationItemStatus") == "ResourceDeleted"
        )
    ]
    rec = _reconstruct(degraded, truth)

    assert "cover_tracks" not in [s.name for s in rec.steps]
    cmp = compare_to_truth(rec, asdict(truth))
    assert cmp["recall"] == 0.8
    assert cmp["false_steps"] == []

    item = next(u for u in rec.unresolved if u.source == "cloudtrail")
    assert "cover_tracks" in item.unconfirmed_steps


def test_without_anchor_evidence_only_config_based_steps_survive():
    events, truth = LogGenerator(seed=42).generate()
    stripped = [
        e
        for e in events
        if not (
            e.source.value == "guardduty" or e.action in ("StopLogging", "DeleteTrail")
        )
    ]
    rec = _reconstruct(stripped, truth)

    assert rec.suspect_ip is None
    assert {s.name for s in rec.steps} == {"defense_evasion", "cover_tracks"}
    assert all(s.category == INFERRED for s in rec.steps)