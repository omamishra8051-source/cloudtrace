from datetime import datetime, timedelta, timezone
from itertools import count

import pytest

from cloudtrace.loss import drop_fraction, silent_interval
from cloudtrace.schema import NormalizedEvent, Source

T0 = datetime(2026, 10, 25, 9, 0, tzinfo=timezone.utc)
_ids = count()


def ev(source: Source, minute: int) -> NormalizedEvent:
    n = next(_ids)
    return NormalizedEvent(
        event_id=f"{source.value}-{n}",
        source=source,
        event_time=T0 + timedelta(minutes=minute),
        action="Describe",
        raw={"n": n},
    )


def test_silent_interval_removes_only_that_source_and_keeps_start_event():
    ct = [ev(Source.CLOUDTRAIL, m) for m in range(0, 11)]
    s3 = [ev(Source.S3_ACCESS, m) for m in range(0, 11)]
    start, end = T0 + timedelta(minutes=3), T0 + timedelta(minutes=7)

    kept, record = silent_interval(ct + s3, "cloudtrail", start, end)

    assert record.removed_count == 4  # minutes 4, 5, 6, 7
    assert len(kept) == len(ct + s3) - 4
    assert any(e.event_time == start and e.source == Source.CLOUDTRAIL for e in kept)
    assert sum(1 for e in kept if e.source == Source.S3_ACCESS) == 11


def test_drop_fraction_is_deterministic_and_counts_correctly():
    events = [ev(Source.CLOUDTRAIL, m) for m in range(100)]
    kept_a, rec_a = drop_fraction(events, 0.25, seed=7)
    kept_b, rec_b = drop_fraction(events, 0.25, seed=7)

    assert rec_a.removed_count == 25
    assert rec_a.removed_event_ids == rec_b.removed_event_ids
    assert [e.event_id for e in kept_a] == [e.event_id for e in kept_b]


def test_drop_fraction_zero_removes_nothing_and_protected_survive():
    events = [ev(Source.CLOUDTRAIL, m) for m in range(20)]
    kept, record = drop_fraction(events, 0.0, seed=1)
    assert record.removed_count == 0 and len(kept) == 20

    protected = {events[0].event_id}
    kept, record = drop_fraction(events, 1.0, seed=1, protected_ids=protected)
    assert [e.event_id for e in kept] == [events[0].event_id]


def test_drop_fraction_rejects_invalid_fraction():
    with pytest.raises(ValueError):
        drop_fraction([], 1.5, seed=1)