"""Baseline learning (rare hour, new value) and alert suppression/dedup."""

from __future__ import annotations

import json
from datetime import timedelta

from slm.engine import Engine
from slm.engine.alerts import AlertAggregator, fingerprint
from slm.engine.detectors import (
    Finding,
    NewValueDetector,
    RareHourDetector,
    describe_hours,
)
from slm.models import SUCCESS

from conftest import BASE, make_event, make_rule

RARE = {
    "type": "rare_hour",
    "filter": {"event_type": "logon", "outcome": "success"},
    "entity": "user",
    "learning_period": "3d",
    "min_events": 5,
    "tolerance_hours": 1,
}


def rare_detector(**changes) -> RareHourDetector:
    rule = make_rule({**RARE, **changes})
    return RareHourDetector(rule, rule.detection)


def logon_at(day: int, hour: int, minute: int = 0, user: str = "alice", **kw):
    at = BASE.replace(hour=0, minute=0) + timedelta(days=day, hours=hour, minutes=minute)
    return make_event(at=at, user=user, outcome=SUCCESS, **kw)


def train(det, days: int = 5, hours=(9, 10, 11, 14)) -> None:
    for day in range(days):
        for hour in hours:
            assert det.process(logon_at(day, hour)) is None


def test_rare_hour_alerts_outside_learned_hours() -> None:
    det = rare_detector()
    train(det)
    finding = det.process(logon_at(5, 3))
    assert finding is not None
    assert finding.context["hour_utc"] == 3
    assert finding.context["usual_hours"] == "09-11, 14 UTC"
    assert finding.context["baseline_events"] == 20


def test_rare_hour_tolerance_and_normal_hours() -> None:
    det = rare_detector()
    train(det)
    assert det.process(logon_at(5, 12)) is None  # within 1h of 11
    assert det.process(logon_at(5, 15)) is None
    assert det.process(logon_at(5, 17)) is not None


def test_rare_hour_wraps_around_midnight() -> None:
    det = rare_detector()
    train(det, hours=(23,))
    assert det.process(logon_at(5, 0)) is None
    assert det.process(logon_at(5, 22)) is None
    assert det.process(logon_at(5, 2)) is not None


def test_rare_hour_silent_during_learning_and_for_new_users() -> None:
    det = rare_detector()
    for day in range(2):
        for hour in (9, 10, 11):
            det.process(logon_at(day, hour))
    assert det.process(logon_at(2, 3)) is None  # still learning (< 3 days)
    det2 = rare_detector()
    train(det2)
    assert det2.process(logon_at(5, 3, user="newhire")) is None  # no history yet


def test_anomalies_do_not_train_the_baseline() -> None:
    det = rare_detector()
    train(det)
    assert det.process(logon_at(5, 3)) is not None
    assert det.process(logon_at(6, 3)) is not None  # still unusual
    assert det.profiles["alice"][3] == 0


def test_rare_hour_state_round_trip_and_resume() -> None:
    det = rare_detector()
    train(det)
    state = json.loads(json.dumps(det.state_dict()))
    restored = rare_detector()
    restored.load_state(state)
    assert restored.profiles["alice"] == det.profiles["alice"]
    # Re-processing an already-seen event (e.g. rescanning the same file) is skipped.
    assert restored.process(logon_at(4, 3)) is None
    assert restored.profiles["alice"][3] == 0
    assert restored.process(logon_at(5, 3)) is not None


def test_describe_hours() -> None:
    assert describe_hours([0] * 24) == "none"
    assert describe_hours([1] * 24) == "all hours"
    counts = [0] * 24
    counts[2] = counts[7] = counts[8] = counts[9] = 1
    assert describe_hours(counts) == "02, 07-09 UTC"


NEW_VALUE = {
    "type": "new_value",
    "filter": {"event_type": "logon", "outcome": "success"},
    "entity": "user",
    "value": "attrs.country",
    "learning_period": "3d",
    "min_events": 3,
}


def new_value_detector(**changes) -> NewValueDetector:
    rule = make_rule({**NEW_VALUE, **changes})
    return NewValueDetector(rule, rule.detection)


def test_new_value_alerts_once_per_new_value() -> None:
    det = new_value_detector()
    for day in range(4):
        assert det.process(logon_at(day, 10, country="US")) is None
    finding = det.process(logon_at(4, 10, country="RU"))
    assert finding is not None
    assert finding.context["known_values"] == ["US"]
    assert finding.key_values == {"user": "alice", "attrs.country": "RU"}
    assert det.process(logon_at(4, 11, country="RU")) is None
    assert det.process(logon_at(4, 12, country="ru")) is None  # case-insensitive


def test_new_value_requires_history_and_value() -> None:
    det = new_value_detector()
    for day in range(4):
        det.process(logon_at(day, 10, country="US"))
    assert det.process(logon_at(4, 10, user="bob", country="RU")) is None  # no history
    assert det.process(logon_at(4, 10, other="x")) is None  # no country attribute


def test_new_value_min_events_zero_for_first_sudo() -> None:
    rule = make_rule(
        {
            "type": "new_value",
            "filter": {"event_type": "sudo", "outcome": "success", "attrs.target_user": "root"},
            "entity": "user",
            "value": "attrs.target_user",
            "min_events": 0,
        }
    )
    det = NewValueDetector(rule, rule.detection)
    sudo = {"event_type": "sudo", "outcome": SUCCESS, "source_ip": None}
    alice_first = make_event(at=BASE, user="alice", target_user="root", **sudo)
    assert det.process(alice_first) is None  # learning
    later = BASE + timedelta(days=4)
    assert det.process(make_event(at=later, user="alice", target_user="root", **sudo)) is None
    assert det.process(make_event(at=later, user="dave", target_user="postgres", **sudo)) is None
    assert det.process(make_event(at=later, user="dave", target_user="root", **sudo)) is not None


def test_new_value_state_round_trip() -> None:
    det = new_value_detector()
    for day in range(4):
        det.process(logon_at(day, 10, country="US"))
    restored = new_value_detector()
    restored.load_state(json.loads(json.dumps(det.state_dict())))
    assert restored.counts["alice"] == 4
    assert restored.process(logon_at(5, 10, country="US")) is None
    assert restored.process(logon_at(5, 11, country="NL")) is not None


def test_engine_persists_state_between_runs() -> None:
    rule = make_rule(NEW_VALUE)
    first = Engine([rule])
    first.run([logon_at(d, 10, source_ip="198.51.100.23") for d in range(4)])
    second = Engine([rule], state=first.state())
    result = second.run([logon_at(5, 10, source_ip="203.0.113.66")])
    assert [a.group_key["attrs.country"] for a in result.alerts] == ["RU"]


# --- suppression -------------------------------------------------------------------


def finding(minutes: float, key=("1.2.3.4",)) -> Finding:
    ev = make_event(minutes)
    return Finding(key, {"source_ip": key[0]}, ev.timestamp, [ev], {"count": int(minutes)})


def test_repeated_hits_merge_within_suppression_window() -> None:
    rule = make_rule({"type": "match"}, suppression={"window": "1h"})
    agg = AlertAggregator()
    for m in range(0, 50, 5):
        agg.add(rule, finding(m))
    assert len(agg.alerts) == 1
    alert = agg.alerts[0]
    assert (alert.hit_count, alert.event_count, len(alert.evidence)) == (10, 10, 10)
    assert alert.last_seen == BASE + timedelta(minutes=45)
    assert alert.context["count"] == 45  # peak value kept


def test_new_alert_after_window_and_for_other_keys() -> None:
    rule = make_rule({"type": "match"}, suppression={"window": "30m"})
    agg = AlertAggregator()
    agg.add(rule, finding(0))
    agg.add(rule, finding(10, key=("5.6.7.8",)))
    agg.add(rule, finding(31))
    assert len(agg.alerts) == 3


def test_overlapping_windows_do_not_duplicate_evidence() -> None:
    rule = make_rule({"type": "match"}, max_evidence=3)
    events = [make_event(i) for i in range(6)]
    agg = AlertAggregator()
    agg.add(rule, Finding(("k",), {}, events[2].timestamp, events[:3]))
    agg.add(rule, Finding(("k",), {}, events[5].timestamp, events[1:6]))
    alert = agg.alerts[0]
    assert alert.event_count == 6
    assert len(alert.evidence) == 3  # capped by max_evidence


def test_fingerprint_is_stable() -> None:
    a = fingerprint("SLM-001", ("x", "y"), "2026-01-01T00:00:00+00:00")
    assert a == fingerprint("SLM-001", ("x", "y"), "2026-01-01T00:00:00+00:00")
    assert a != fingerprint("SLM-001", ("x", "z"), "2026-01-01T00:00:00+00:00")


def test_brute_force_of_500_events_is_one_alert(rules) -> None:
    brute = next(r for r in rules if r.id == "SLM-001")
    events = [make_event(i * 0.1, user="root", source_ip="203.0.113.66") for i in range(500)]
    result = Engine([brute]).run(events)
    assert len(result.alerts) == 1
    assert result.alerts[0].event_count == 500
    assert result.alerts[0].hit_count == 491
    assert len(result.alerts[0].evidence) == brute.max_evidence
