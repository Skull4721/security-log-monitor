"""The detection engine: enrich events, run every rule's detector, build alerts."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from slm.engine.alerts import AlertAggregator
from slm.engine.detectors import Detector, Finding, build_detector
from slm.geoip import GeoIP
from slm.models import Alert, Event
from slm.ruleset import Rule

__all__ = ["Engine", "EngineResult", "Finding"]


@dataclass(slots=True)
class EngineResult:
    alerts: list[Alert]
    events_processed: int
    hits_by_rule: Counter[str] = field(default_factory=Counter)


class Engine:
    """Evaluate rules over a stream of events.

    Events must be processed in timestamp order; :meth:`run` sorts its input.
    Learned baselines can be passed in via ``state`` and read back with
    :meth:`state` so they persist across scans.
    """

    def __init__(
        self,
        rules: Iterable[Rule],
        geoip: GeoIP | None = None,
        state: Mapping[str, dict[str, Any]] | None = None,
    ) -> None:
        self.rules = [r for r in rules if r.enabled]
        self.geoip = geoip if geoip is not None else GeoIP.bundled()
        self.detectors: list[Detector] = [build_detector(r) for r in self.rules]
        for detector in self.detectors:
            saved = (state or {}).get(detector.rule.id)
            if saved:
                detector.load_state(saved)

    def enrich(self, event: Event, seq: int) -> Event:
        return self.geoip.enrich(event, seq=seq)

    def run(self, events: Iterable[Event]) -> EngineResult:
        aggregator = AlertAggregator()
        hits: Counter[str] = Counter()
        processed = 0
        for raw_event in sorted(events, key=lambda e: e.timestamp):
            processed += 1
            event = self.enrich(raw_event, seq=processed)
            for detector in self.detectors:
                finding = detector.process(event)
                if finding is not None:
                    hits[detector.rule.id] += 1
                    aggregator.add(detector.rule, finding)
        alerts = sorted(aggregator.alerts, key=lambda a: (a.first_seen, a.rule_id))
        return EngineResult(alerts=alerts, events_processed=processed, hits_by_rule=hits)

    def state(self) -> dict[str, dict[str, Any]]:
        """Persistable baseline state keyed by rule ID."""
        result = {}
        for detector in self.detectors:
            state = detector.state_dict()
            if state is not None:
                result[detector.rule.id] = state
        return result
