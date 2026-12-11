from datetime import timedelta

from cloudtrace.gap_analysis import LIKELY_BENIGN, LIKELY_TAMPERING, analyze_gaps
from cloudtrace.scenarios import build_scenarios
from cloudtrace.schema import Source


def by_name():
    return {case.name: case for case in build_scenarios(seed=42, background_events=300)}


def test_builds_attack_and_benign_families():
    cases = by_name()
    assert len(cases) == 11
    assert sum(case.label.malicious for case in cases.values()) == 5
    assert sum(not case.label.malicious for case in cases.values()) == 6
    assert all(case.truth.window_start and case.truth.window_end for case in cases.values())


def test_background_controls_have_empty_ground_truth():
    cases = by_name()
    benign = [case for case in cases.values() if not case.label.malicious]
    assert all(case.truth.steps == [] for case in benign)
    assert all(case.truth.logging_stopped_at is None for case in benign)


def test_global_outage_removes_all_sources_but_collector_failure_keeps_other_sources():
    cases = by_name()
    global_case = cases["benign_global_outage"]
    collector_case = cases["benign_collector_failure"]
    start = global_case.window_start + timedelta(minutes=30)
    end = global_case.window_start + timedelta(minutes=50)

    assert all(not (start < event.event_time <= end) for event in global_case.events)
    assert any(
        start < event.event_time <= end and event.source != Source.CLOUDTRAIL
        for event in collector_case.events
    )


def test_delivery_delay_changes_ingest_time_not_event_time():
    cases = by_name()
    case = cases["benign_delivery_delay"]
    start = case.window_start + timedelta(minutes=30)
    end = case.window_start + timedelta(minutes=50)
    delayed = [event for event in case.events if start < event.event_time <= end]

    assert delayed
    assert all(event.ingest_time - event.event_time >= timedelta(minutes=15) for event in delayed)


def test_selector_narrowing_is_an_attack_without_a_gap():
    case = by_name()["attack_event_selector_narrowing"]
    assert case.label.malicious
    assert case.label.expected_gap == "NO_GAP"
    assert any(event.action == "PutEventSelectors" for event in case.events)
    assert not any(event.action == "StopLogging" for event in case.events)


def test_authorized_change_is_explained_by_maintenance():
    case = by_name()["benign_authorized_trail_change"]
    report = analyze_gaps(
        case.events,
        case.window_start,
        case.window_end,
        maintenance_windows=case.maintenance_windows,
    )
    assert all(f.classification != LIKELY_TAMPERING for f in report.findings)
    for finding in report.findings:
        overlaps = any(
            finding.gap.start < end and finding.gap.end > start
            for start, end in case.maintenance_windows
        )
        if overlaps:
            assert finding.classification == LIKELY_BENIGN
