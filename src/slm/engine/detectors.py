"""Detection strategies. Each detector consumes time-ordered events one at a time.

Detectors are pure in-memory state machines: no I/O, no clock. The baseline
detectors (``rare_hour`` and ``new_value``) can export and import their learned
state so it survives between scans.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from slm.engine.filters import Filter, FilterPair, normalize
from slm.models import Event
from slm.ruleset import (
    MatchDetection,
    NewValueDetection,
    RareHourDetection,
    Rule,
    SequenceDetection,
    ThresholdDetection,
)
from slm.timeutil import format_duration

SWEEP_EVERY = 5_000
MAX_CONTEXT_VALUES = 25


@dataclass(slots=True)
class Finding:
    """A single rule hit before suppression/merging."""

    key: tuple[str, ...]
    key_values: dict[str, Any]
    timestamp: datetime
    evidence: list[Event]
    context: dict[str, Any] = field(default_factory=dict)


def _group(event: Event, fields: list[str]) -> tuple[tuple[str, ...], dict[str, Any]] | None:
    """Return the grouping key, or None if any group field is missing."""
    values = {f: event.get(f) for f in fields}
    if any(v is None or v == "" for v in values.values()):
        return None
    return tuple(normalize(values[f]) for f in fields), values


class Detector:
    def __init__(self, rule: Rule) -> None:
        self.rule = rule

    def process(self, event: Event) -> Finding | None:  # pragma: no cover - interface
        raise NotImplementedError

    def state_dict(self) -> dict[str, Any] | None:
        """Learned state worth persisting between scans (None if stateless)."""
        return None

    def load_state(self, state: dict[str, Any]) -> None:
        """Restore state produced by :meth:`state_dict`."""


class MatchDetector(Detector):
    def __init__(self, rule: Rule, spec: MatchDetection) -> None:
        super().__init__(rule)
        self.filter = FilterPair(spec.filter, spec.exclude)
        self.group_by = spec.group_by

    def process(self, event: Event) -> Finding | None:
        if not self.filter.matches(event):
            return None
        grouped = _group(event, self.group_by)
        if grouped is None:
            return None
        key, values = grouped
        return Finding(key, values, event.timestamp, [event])


class ThresholdDetector(Detector):
    """Sliding-window count (or distinct count) per group."""

    def __init__(self, rule: Rule, spec: ThresholdDetection) -> None:
        super().__init__(rule)
        self.spec = spec
        self.filter = FilterPair(spec.filter, spec.exclude)
        self.windows: dict[tuple[str, ...], deque[Event]] = {}
        self._seen = 0

    def _evict(self, window: deque[Event], now: datetime) -> None:
        cutoff = now - self.spec.window
        while window and window[0].timestamp <= cutoff:
            window.popleft()

    def _sweep(self, now: datetime) -> None:
        """Drop idle groups so memory stays bounded on long inputs."""
        for key in list(self.windows):
            window = self.windows[key]
            self._evict(window, now)
            if not window:
                del self.windows[key]

    def process(self, event: Event) -> Finding | None:
        if not self.filter.matches(event):
            return None
        grouped = _group(event, self.spec.group_by)
        if grouped is None:
            return None
        key, values = grouped
        self._seen += 1
        if self._seen % SWEEP_EVERY == 0:
            self._sweep(event.timestamp)
        window = self.windows.setdefault(key, deque())
        window.append(event)
        self._evict(window, event.timestamp)

        context: dict[str, Any] = {
            "window": format_duration(self.spec.window),
            "threshold": self.spec.threshold,
        }
        if self.spec.distinct:
            distinct = sorted(
                {str(e.get(self.spec.distinct)) for e in window if e.get(self.spec.distinct)}
            )
            count = len(distinct)
            context["distinct_field"] = self.spec.distinct
            context["distinct_values"] = distinct[:MAX_CONTEXT_VALUES]
        else:
            count = len(window)
        if count < self.spec.threshold:
            return None
        context["count"] = count
        return Finding(key, values, event.timestamp, list(window), context)


class SequenceDetector(Detector):
    """``threshold`` or more ``first`` events then a ``then`` event, same group."""

    def __init__(self, rule: Rule, spec: SequenceDetection) -> None:
        super().__init__(rule)
        self.spec = spec
        self.first = Filter(spec.first)
        self.then = Filter(spec.then)
        self.pending: dict[tuple[str, ...], deque[Event]] = {}
        self._seen = 0

    def _sweep(self, cutoff: datetime) -> None:
        for key in list(self.pending):
            if self.pending[key][-1].timestamp <= cutoff:
                del self.pending[key]

    def process(self, event: Event) -> Finding | None:
        is_first = self.first.matches(event)
        is_then = not is_first and self.then.matches(event)
        if not (is_first or is_then):
            return None
        grouped = _group(event, self.spec.group_by)
        if grouped is None:
            return None
        key, values = grouped
        cutoff = event.timestamp - self.spec.window
        self._seen += 1
        if self._seen % SWEEP_EVERY == 0:
            self._sweep(cutoff)
        window = self.pending.get(key)
        if window is not None:
            while window and window[0].timestamp <= cutoff:
                window.popleft()
        if is_first:
            self.pending.setdefault(key, deque()).append(event)
            return None
        if not window:
            self.pending.pop(key, None)
            return None
        count = len(window)
        evidence = [*window, event]
        del self.pending[key]  # The sequence completed; start counting afresh.
        if count < self.spec.threshold:
            return None
        sources = sorted({e.source_ip for e in evidence if e.source_ip})
        context = {
            "preceding_failures": count,
            "window": format_duration(self.spec.window),
            "threshold": self.spec.threshold,
            "success_source_ip": event.source_ip,
            "failure_source_ips": sources[:MAX_CONTEXT_VALUES],
        }
        return Finding(key, values, event.timestamp, evidence, context)


class _BaselineDetector(Detector):
    """Shared learning-period and resume logic for baseline detectors.

    * Nothing alerts until ``learning_period`` has passed since the first event
      this detector ever saw (persisted), and the entity has ``min_events`` of
      history.
    * ``resume_after`` is the newest timestamp processed in an earlier scan;
      events at or before it are skipped so re-scanning the same logs does not
      double-count the baseline.
    """

    def __init__(self, rule: Rule, spec: RareHourDetection | NewValueDetection) -> None:
        super().__init__(rule)
        self.filter = FilterPair(spec.filter, spec.exclude)
        self.entity = spec.entity
        self.learning_period: timedelta = spec.learning_period
        self.min_events = spec.min_events
        self.first_ts: datetime | None = None
        self.last_ts: datetime | None = None
        self.resume_after: datetime | None = None

    def _accept(self, event: Event) -> str | None:
        """Return the normalized entity if this event should be evaluated."""
        if self.resume_after is not None and event.timestamp <= self.resume_after:
            return None
        if not self.filter.matches(event):
            return None
        entity = event.get(self.entity)
        if entity is None or entity == "":
            return None
        if self.first_ts is None:
            self.first_ts = event.timestamp
        if self.last_ts is None or event.timestamp > self.last_ts:
            self.last_ts = event.timestamp
        return normalize(entity)

    def learning(self, now: datetime) -> bool:
        return self.first_ts is None or now - self.first_ts < self.learning_period

    def _base_state(self) -> dict[str, Any]:
        return {
            "first_ts": self.first_ts.isoformat() if self.first_ts else None,
            "last_ts": self.last_ts.isoformat() if self.last_ts else None,
        }

    def _load_base(self, state: dict[str, Any]) -> None:
        if state.get("first_ts"):
            self.first_ts = datetime.fromisoformat(state["first_ts"])
        if state.get("last_ts"):
            self.last_ts = datetime.fromisoformat(state["last_ts"])
            self.resume_after = self.last_ts


def describe_hours(counts: list[int]) -> str:
    """Summarize active hours, e.g. ``07-15 UTC`` or ``02, 07-15 UTC``."""
    hours = [h for h in range(24) if counts[h] > 0]
    if not hours:
        return "none"
    if len(hours) == 24:
        return "all hours"
    ranges: list[list[int]] = []
    for h in hours:
        if ranges and h == ranges[-1][1] + 1:
            ranges[-1][1] = h
        else:
            ranges.append([h, h])
    parts = [f"{a:02d}" if a == b else f"{a:02d}-{b:02d}" for a, b in ranges]
    return ", ".join(parts) + " UTC"


class RareHourDetector(_BaselineDetector):
    """Activity at an hour of day the entity has never been active near.

    Anomalous events are deliberately *not* added to the baseline, so an
    attacker cannot "teach" the profile by repeating the behaviour.
    """

    def __init__(self, rule: Rule, spec: RareHourDetection) -> None:
        super().__init__(rule, spec)
        self.tolerance = spec.tolerance_hours
        self.profiles: dict[str, list[int]] = defaultdict(lambda: [0] * 24)

    def process(self, event: Event) -> Finding | None:
        entity = self._accept(event)
        if entity is None:
            return None
        counts = self.profiles[entity]
        hour = event.timestamp.hour
        total = sum(counts)
        nearby = sum(counts[(hour + d) % 24] for d in range(-self.tolerance, self.tolerance + 1))
        if not self.learning(event.timestamp) and total >= self.min_events and nearby == 0:
            context = {
                "hour_utc": hour,
                "usual_hours": describe_hours(counts),
                "baseline_events": total,
                "tolerance_hours": self.tolerance,
            }
            return Finding(
                (entity,), {self.entity: event.get(self.entity)}, event.timestamp, [event], context
            )
        counts[hour] += 1
        return None

    def state_dict(self) -> dict[str, Any]:
        return {**self._base_state(), "profiles": dict(self.profiles)}

    def load_state(self, state: dict[str, Any]) -> None:
        self._load_base(state)
        for entity, counts in state.get("profiles", {}).items():
            if isinstance(counts, list) and len(counts) == 24:
                self.profiles[entity] = [int(c) for c in counts]


class NewValueDetector(_BaselineDetector):
    """First time an entity is seen with a given value (e.g. user + country)."""

    def __init__(self, rule: Rule, spec: NewValueDetection) -> None:
        super().__init__(rule, spec)
        self.value_path = spec.value
        # entity -> {normalized value: value as first seen (for display)}
        self.values: dict[str, dict[str, str]] = defaultdict(dict)
        self.counts: dict[str, int] = defaultdict(int)

    def process(self, event: Event) -> Finding | None:
        entity = self._accept(event)
        if entity is None:
            return None
        raw_value = event.get(self.value_path)
        if raw_value is None or raw_value == "":
            return None
        value = normalize(raw_value)
        known = self.values[entity]
        history = self.counts[entity]
        finding = None
        if value not in known and not self.learning(event.timestamp) and history >= self.min_events:
            context = {
                "new_value": str(raw_value),
                "value_field": self.value_path,
                "known_values": sorted(known.values())[:MAX_CONTEXT_VALUES],
                "baseline_events": history,
            }
            finding = Finding(
                (entity, value),
                {self.entity: event.get(self.entity), self.value_path: raw_value},
                event.timestamp,
                [event],
                context,
            )
        known.setdefault(value, str(raw_value))
        self.counts[entity] = history + 1
        return finding

    def state_dict(self) -> dict[str, Any]:
        return {
            **self._base_state(),
            "profiles": {
                entity: {"count": self.counts[entity], "values": sorted(values.values())}
                for entity, values in self.values.items()
            },
        }

    def load_state(self, state: dict[str, Any]) -> None:
        self._load_base(state)
        for entity, profile in state.get("profiles", {}).items():
            self.values[entity] = {normalize(v): str(v) for v in profile.get("values", [])}
            self.counts[entity] = int(profile.get("count", 0))


def build_detector(rule: Rule) -> Detector:
    spec = rule.detection
    if isinstance(spec, MatchDetection):
        return MatchDetector(rule, spec)
    if isinstance(spec, ThresholdDetection):
        return ThresholdDetector(rule, spec)
    if isinstance(spec, SequenceDetection):
        return SequenceDetector(rule, spec)
    if isinstance(spec, RareHourDetection):
        return RareHourDetector(rule, spec)
    return NewValueDetector(rule, spec)
