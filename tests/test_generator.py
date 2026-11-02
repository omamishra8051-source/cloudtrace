from cloudtrace.generator import LogGenerator
from cloudtrace.schema import Source


def run(seed=42):
    return LogGenerator(seed=seed).generate()


def test_same_seed_gives_identical_output():
    a, _ = run(7)
    b, _ = run(7)
    assert [e.raw_sha256 for e in a] == [e.raw_sha256 for e in b]


def test_different_seeds_differ():
    a, _ = run(1)
    b, _ = run(2)
    assert [e.raw_sha256 for e in a] != [e.raw_sha256 for e in b]


def test_all_five_sources_present():
    events, _ = run()
    assert {e.source for e in events} == set(Source)


def test_ground_truth_event_ids_exist():
    events, truth = run()
    ids = {e.event_id for e in events}
    assert len(truth.steps) == 5
    for step in truth.steps:
        assert step.event_ids
        assert set(step.event_ids) <= ids


def test_stop_logging_matches_ground_truth_time():
    events, truth = run()
    stops = [e for e in events if e.action == "StopLogging"]
    assert len(stops) == 1
    assert stops[0].event_time.isoformat() == truth.logging_stopped_at


def test_exfiltration_has_no_cloudtrail_evidence():
    events, truth = run()
    by_id = {e.event_id: e for e in events}
    step4 = next(s for s in truth.steps if s.step_id == 4)
    assert all(by_id[i].source != Source.CLOUDTRAIL for i in step4.event_ids)