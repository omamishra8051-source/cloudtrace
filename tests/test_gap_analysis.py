from datetime import datetime, timedelta, timezone
from itertools import count

from cloudtrace.gap_analysis import (
    LIKELY_BENIGN,
    LIKELY_TAMPERING,
    UNEXPLAINED,
    analyze_gaps,
)
from cloudtrace.generator import LogGenerator
from cloudtrace.loss import silent_interval
from cloudtrace.schema import NormalizedEvent, Source

T0 = datetime(2026, 10, 25, 9, 0, tzinfo=timezone.utc)
WINDOW_END = T0 + timedelta(minutes=120)
_ids = count()


def ev(source: Source, minute: float, action: str = "Describe") -> NormalizedEvent:
    n = next(_ids)
    return NormalizedEvent(
        event_id=f"{source.value}-{n}",
        source=source,
        event_time=T0 + timedelta(minutes=minute),
        actor="bob",
        action=action,
        raw={"n": n},
    )


def steady(source: Source, start: int, stop: int) -> list[NormalizedEvent]:
    return [ev(source, m) for m in range(start, stop + 1)]


def test_stoplogging_gap_is_likely_tampering():
    ct = steady(Source.CLOUDTRAIL, 0, 28)
    stop = ev(Source.CLOUDTRAIL, 29, "StopLogging")
    s3 = steady(Source.S3_ACCESS, 0, 120)
    report = analyze_gaps(ct + [stop] + s3, T0, WINDOW_END)

    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.classification == LIKELY_TAMPERING
    assert finding.gap.source == "cloudtrail"
    assert finding.gap.kind == "trailing"
    assert finding.trigger_event_id == stop.event_id
    assert finding.active_sources == ["s3_access"]


def test_global_outage_is_likely_benign():
    events = []
    for source in (Source.CLOUDTRAIL, Source.S3_ACCESS):
        events += steady(source, 0, 39) + steady(source, 71, 120)
    report = analyze_gaps(events, T0, WINDOW_END)

    assert len(report.findings) == 2
    assert all(f.classification == LIKELY_BENIGN for f in report.findings)


def test_single_source_silence_without_cause_is_unexplained():
    ct = steady(Source.CLOUDTRAIL, 0, 39) + steady(Source.CLOUDTRAIL, 71, 120)
    s3 = steady(Source.S3_ACCESS, 0, 120)
    report = analyze_gaps(ct + s3, T0, WINDOW_END)

    assert len(report.findings) == 1
    assert report.findings[0].classification == UNEXPLAINED


def test_declared_maintenance_window_is_benign():
    ct = steady(Source.CLOUDTRAIL, 0, 39) + steady(Source.CLOUDTRAIL, 71, 120)
    s3 = steady(Source.S3_ACCESS, 0, 120)
    maintenance = [(T0 + timedelta(minutes=35), T0 + timedelta(minutes=75))]
    report = analyze_gaps(ct + s3, T0, WINDOW_END, maintenance_windows=maintenance)

    assert len(report.findings) == 1
    assert report.findings[0].classification == LIKELY_BENIGN


def test_sparse_source_is_skipped_not_flagged():
    gd = [ev(Source.GUARDDUTY, m) for m in (10, 50, 100)]
    s3 = steady(Source.S3_ACCESS, 0, 120)
    report = analyze_gaps(gd + s3, T0, WINDOW_END)

    assert "guardduty" in report.skipped_sources
    assert report.findings == []


def test_complete_generator_run_has_no_gaps():
    events, truth = LogGenerator(seed=42).generate()
    report = analyze_gaps(
        events,
        datetime.fromisoformat(truth.window_start),
        datetime.fromisoformat(truth.window_end),
    )
    assert report.findings == []


def test_generator_run_with_silenced_cloudtrail_is_detected():
    events, truth = LogGenerator(seed=42).generate()
    stopped_at = datetime.fromisoformat(truth.logging_stopped_at)
    degraded, record = silent_interval(
        events, "cloudtrail", stopped_at, stopped_at + timedelta(minutes=20)
    )
    assert record.removed_count > 0

    report = analyze_gaps(
        degraded,
        datetime.fromisoformat(truth.window_start),
        datetime.fromisoformat(truth.window_end),
    )
    tampering = [
        f
        for f in report.findings
        if f.classification == LIKELY_TAMPERING and f.gap.source == "cloudtrail"
    ]
    assert tampering, "no CloudTrail gap classified as likely tampering"
    gap = tampering[0].gap
    slack = timedelta(seconds=1)
    assert gap.start - slack <= stopped_at <= gap.end