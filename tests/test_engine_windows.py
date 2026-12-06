"""Sliding-window, sequence and match detector behaviour."""

from __future__ import annotations

from slm.engine import Engine
from slm.engine.detectors import MatchDetector, SequenceDetector, ThresholdDetector
from slm.engine.filters import Filter, FilterPair
from slm.models import SUCCESS

from conftest import make_event, make_rule

THRESHOLD = {
    "type": "threshold",
    "filter": {"event_type": "logon", "outcome": "failure"},
    "group_by": ["source_ip"],
    "window": "5m",
    "threshold": 5,
}


def threshold_detector(**changes) -> ThresholdDetector:
    rule = make_rule({**THRESHOLD, **changes})
    return ThresholdDetector(rule, rule.detection)


def test_threshold_fires_exactly_at_count() -> None:
    det = threshold_detector()
    results = [det.process(make_event(i * 0.5)) for i in range(5)]
    assert results[:4] == [None] * 4
    assert results[4] is not None
    assert len(results[4].evidence) == 5
    assert results[4].context["count"] == 5


def test_events_outside_window_are_evicted() -> None:
    det = threshold_detector()
    # 4 events, then a gap longer than the window, then 4 more: never 5 in 5 minutes.
    for i in range(4):
        assert det.process(make_event(i)) is None
    for i in range(4):
        assert det.process(make_event(10 + i)) is None


def test_window_boundary_is_exclusive() -> None:
    det = threshold_detector(threshold=2)
    assert det.process(make_event(0)) is None
    # Exactly window-length later: the first event is out of the window.
    assert det.process(make_event(5)) is None
    assert det.process(make_event(5.01)) is not None


def test_groups_are_independent_and_case_insensitive() -> None:
    det = threshold_detector(group_by=["user"], threshold=3)
    assert det.process(make_event(0, user="Administrator")) is None
    assert det.process(make_event(0.1, user="bob")) is None
    assert det.process(make_event(0.2, user="ADMINISTRATOR")) is None
    finding = det.process(make_event(0.3, user="administrator"))
    assert finding is not None
    assert finding.key == ("administrator",)


def test_events_missing_a_group_field_are_skipped() -> None:
    det = threshold_detector(threshold=2)
    assert det.process(make_event(0, source_ip=None)) is None
    assert det.process(make_event(0.1, source_ip=None)) is None
    assert det.windows == {}


def test_distinct_counts_unique_values() -> None:
    det = threshold_detector(distinct="user", threshold=3)
    for i in range(10):
        assert det.process(make_event(i * 0.1, user="root")) is None
    assert det.process(make_event(1.1, user="admin")) is None
    finding = det.process(make_event(1.2, user="oracle"))
    assert finding is not None
    assert finding.context["distinct_values"] == ["admin", "oracle", "root"]


def test_filter_and_exclude() -> None:
    det = threshold_detector(threshold=2, exclude={"user": ["svc_scan"]})
    assert det.process(make_event(0, outcome=SUCCESS)) is None
    assert det.process(make_event(0.1, user="svc_scan")) is None
    assert det.process(make_event(0.2, user="svc_scan")) is None
    assert det.process(make_event(0.3)) is None
    assert det.process(make_event(0.4)) is not None


def test_filter_semantics() -> None:
    event = make_event(0, user="Alice", method="password")
    assert Filter({"user": "alice"}).matches(event)
    assert Filter({"user": ["bob", "ALICE"]}).matches(event)
    assert not Filter({"attrs.missing": "x"}).matches(event)
    assert Filter({"attrs.method": "password", "outcome": "failure"}).matches(event)
    assert not Filter({"attrs.method": "password", "outcome": "success"}).matches(event)
    assert Filter({}).matches(event)
    assert FilterPair({"user": "alice"}, None).matches(event)
    assert not FilterPair({"user": "alice"}, {"attrs.method": "password"}).matches(event)


def test_idle_groups_are_swept(monkeypatch) -> None:
    monkeypatch.setattr("slm.engine.detectors.SWEEP_EVERY", 10)
    det = threshold_detector()
    for i in range(9):
        det.process(make_event(i, source_ip=f"192.0.2.{i}"))
    assert len(det.windows) == 9
    det.process(make_event(60, source_ip="192.0.2.200"))  # 10th event triggers the sweep
    assert list(det.windows) == [("192.0.2.200",)]


SEQUENCE = {
    "type": "sequence",
    "first": {"event_type": "logon", "outcome": "failure"},
    "then": {"event_type": "logon", "outcome": "success"},
    "group_by": ["host", "user"],
    "window": "15m",
    "threshold": 5,
}


def sequence_detector(**changes) -> SequenceDetector:
    rule = make_rule({**SEQUENCE, **changes})
    return SequenceDetector(rule, rule.detection)


def test_sequence_fires_after_enough_failures() -> None:
    det = sequence_detector()
    for i in range(5):
        assert det.process(make_event(i * 0.2, source_ip=f"203.0.113.{i}")) is None
    finding = det.process(make_event(2, outcome=SUCCESS, source_ip="203.0.113.99"))
    assert finding is not None
    assert len(finding.evidence) == 6
    assert finding.context["preceding_failures"] == 5
    assert finding.context["success_source_ip"] == "203.0.113.99"
    # The sequence resets after completing.
    assert det.process(make_event(3, outcome=SUCCESS)) is None


def test_sequence_ignores_typos_and_old_failures() -> None:
    det = sequence_detector()
    det.process(make_event(0))
    det.process(make_event(0.1))
    assert det.process(make_event(0.2, outcome=SUCCESS)) is None  # 2 typos
    for i in range(5):
        det.process(make_event(10 + i))
    assert det.process(make_event(40, outcome=SUCCESS)) is None  # failures too old
    assert det.process(make_event(41, outcome=SUCCESS, user="nobody")) is None


def test_sequence_sweeps_stale_groups(monkeypatch) -> None:
    monkeypatch.setattr("slm.engine.detectors.SWEEP_EVERY", 5)
    det = sequence_detector()
    for i in range(4):
        det.process(make_event(i, user=f"u{i}"))
    det.process(make_event(100, user="late"))
    assert list(det.pending) == [("bastion01", "late")]


def test_match_detector_groups_by_fields() -> None:
    rule = make_rule(
        {
            "type": "match",
            "filter": {"event_type": "account_created"},
            "group_by": ["host", "attrs.target_user"],
        }
    )
    det = MatchDetector(rule, rule.detection)
    assert det.process(make_event(0)) is None
    ev = make_event(0, event_type="account_created", outcome=SUCCESS, target_user="eve")
    finding = det.process(ev)
    assert finding is not None
    assert finding.key_values == {"host": "bastion01", "attrs.target_user": "eve"}
    missing = make_event(0, event_type="account_created", outcome=SUCCESS, other="x")
    assert det.process(missing) is None


def test_engine_sorts_input_and_enriches_country() -> None:
    rule = make_rule({**THRESHOLD, "threshold": 3})
    events = [make_event(m, source_ip="203.0.113.66") for m in (2, 0, 1)]
    result = Engine([rule]).run(events)
    assert len(result.alerts) == 1
    alert = result.alerts[0]
    assert [e.timestamp for e in alert.evidence] == sorted(e.timestamp for e in events)
    assert alert.evidence[0].attrs["country"] == "RU"
    assert result.events_processed == 3
    assert result.hits_by_rule["SLM-900"] == 1
