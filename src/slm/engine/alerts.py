"""Turn rule findings into alerts with de-duplication and suppression.

A rule usually keeps firing while an attack continues: a brute force with 400
failed logons crosses the threshold 390 times. Findings with the same rule and
group key that start within the rule's suppression window are merged into one
alert: its evidence grows (up to ``max_evidence`` events kept), ``event_count``
counts distinct evidence events and ``hit_count`` counts merged rule hits. Once
the window (measured from the alert's first evidence) has passed, the next hit
opens a new alert, so a long campaign shows up as one alert per window rather
than one alert per event.
"""

from __future__ import annotations

import hashlib
from typing import Any

from slm.engine.detectors import Finding
from slm.models import Alert, Event
from slm.ruleset import Rule


def fingerprint(rule_id: str, key: tuple[str, ...], first_seen_iso: str) -> str:
    """Stable ID: re-scanning the same logs yields the same fingerprint."""
    material = "|".join([rule_id, *key, first_seen_iso])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def _merge_context(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    merged = dict(old)
    for key, value in new.items():
        previous = merged.get(key)
        if isinstance(value, int) and isinstance(previous, int) and not isinstance(value, bool):
            merged[key] = max(previous, value)  # e.g. peak count in window
        elif isinstance(value, list) and isinstance(previous, list):
            merged[key] = sorted({*map(str, previous), *map(str, value)})[:25]
        else:
            merged[key] = value
    return merged


class AlertAggregator:
    def __init__(self) -> None:
        self.alerts: list[Alert] = []
        self._open: dict[tuple[str, tuple[str, ...]], Alert] = {}
        self._seen_seqs: dict[int, set[int]] = {}  # keyed by id(alert)

    def add(self, rule: Rule, finding: Finding) -> Alert:
        slot = (rule.id, finding.key)
        alert = self._open.get(slot)
        if alert is not None and finding.timestamp - alert.first_seen < rule.suppression.window:
            self._merge(rule, alert, finding)
            return alert
        alert = self._new_alert(rule, finding)
        self._open[slot] = alert
        self.alerts.append(alert)
        return alert

    def _new_alert(self, rule: Rule, finding: Finding) -> Alert:
        evidence = sorted(finding.evidence, key=lambda e: e.timestamp)
        first_seen = evidence[0].timestamp if evidence else finding.timestamp
        alert = Alert(
            rule_id=rule.id,
            title=rule.title,
            severity=rule.severity,
            techniques=rule.techniques,
            response=rule.response.strip(),
            description=rule.description.strip(),
            group_key=dict(finding.key_values),
            first_seen=first_seen,
            last_seen=finding.timestamp,
            evidence=[],
            event_count=0,
            hit_count=1,
            context=dict(finding.context),
            fingerprint=fingerprint(rule.id, finding.key, first_seen.isoformat()),
        )
        self._seen_seqs[id(alert)] = set()
        self._add_evidence(rule, alert, evidence)
        return alert

    def _add_evidence(self, rule: Rule, alert: Alert, events: list[Event]) -> None:
        seen = self._seen_seqs[id(alert)]
        for event in events:
            if event.seq in seen:
                continue
            seen.add(event.seq)
            alert.event_count += 1
            if len(alert.evidence) < rule.max_evidence:
                alert.evidence.append(event)

    def _merge(self, rule: Rule, alert: Alert, finding: Finding) -> None:
        alert.hit_count += 1
        alert.last_seen = max(alert.last_seen, finding.timestamp)
        alert.context = _merge_context(alert.context, finding.context)
        self._add_evidence(rule, alert, finding.evidence)
