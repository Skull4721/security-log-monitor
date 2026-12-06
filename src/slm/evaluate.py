"""Measure detection quality against generated data with known ground truth.

For each seed: run the benign week alone (every alert is a false positive), then
each attack scenario on top of the same benign week. A scenario counts as
detected when every expected rule raised an alert whose evidence includes at
least one injected line. Any alert without injected evidence is a false positive.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime

from slm.engine import Engine
from slm.generator import SCENARIOS, GeneratedLogs, generate
from slm.geoip import GeoIP
from slm.models import Alert, Event
from slm.parsers import parse_text
from slm.ruleset import Rule, load_rules

DEFAULT_END = datetime(2026, 3, 16, tzinfo=UTC)


@dataclass
class ScenarioResult:
    name: str
    expected: tuple[str, ...]
    runs: int = 0
    detected: int = 0
    also_fired: Counter[str] = field(default_factory=Counter)


@dataclass
class Evaluation:
    seeds: list[int]
    benign_events: int = 0
    benign_false_positives: int = 0
    false_positive_rules: Counter[str] = field(default_factory=Counter)
    scenario_false_positives: int = 0
    malformed_lines: int = 0
    scenarios: dict[str, ScenarioResult] = field(default_factory=dict)

    @property
    def detection_rate(self) -> float:
        runs = sum(s.runs for s in self.scenarios.values())
        found = sum(s.detected for s in self.scenarios.values())
        return found / runs if runs else 0.0

    def to_markdown(self) -> str:
        lines = [
            f"Seeds: {len(self.seeds)} ({self.seeds[0]}..{self.seeds[-1]}), "
            f"benign events per week: ~{self.benign_events // max(len(self.seeds), 1)}",
            "",
            "| Scenario | Expected rule(s) | Detected | Other rules that also fired |",
            "|---|---|---|---|",
        ]
        for result in self.scenarios.values():
            others = ", ".join(f"{r} ({n})" for r, n in sorted(result.also_fired.items())) or "-"
            lines.append(
                f"| {result.name} | {', '.join(result.expected)} | "
                f"{result.detected}/{result.runs} | {others} |"
            )
        fp_rules = ", ".join(f"{r}: {n}" for r, n in sorted(self.false_positive_rules.items()))
        lines += [
            "",
            f"False positives on benign-only weeks: {self.benign_false_positives} "
            f"alerts across {len(self.seeds)} weeks" + (f" ({fp_rules})" if fp_rules else ""),
            f"False positives in attack runs (alerts with no injected evidence): "
            f"{self.scenario_false_positives}",
            f"Malformed lines counted and skipped per week: {self.malformed_lines}",
        ]
        return "\n".join(lines)


def parse_generated(logs: GeneratedLogs) -> tuple[list[Event], int]:
    events: list[Event] = []
    malformed = 0
    for name, lines in logs.files.items():
        result = parse_text(lines, name=name, reference=logs.end)
        events.extend(result.events)
        malformed += result.stats.malformed
    return events, malformed


def run_logs(logs: GeneratedLogs, rules: list[Rule], geoip: GeoIP) -> list[Alert]:
    events, _ = parse_generated(logs)
    return Engine(rules, geoip=geoip).run(events).alerts


def is_true_positive(alert: Alert, injected: set[str]) -> bool:
    return any(e.raw in injected for e in alert.evidence)


def evaluate(seeds: list[int], end: datetime = DEFAULT_END) -> Evaluation:
    rules = load_rules()
    geoip = GeoIP.bundled()
    report = Evaluation(seeds=seeds)
    for name, (_, expected, _) in SCENARIOS.items():
        report.scenarios[name] = ScenarioResult(name, expected)

    for seed in seeds:
        benign = generate(seed=seed, end=end, scenarios=[])
        events, malformed = parse_generated(benign)
        report.benign_events += len(events)
        report.malformed_lines = malformed
        for alert in Engine(rules, geoip=geoip).run(events).alerts:
            report.benign_false_positives += 1
            report.false_positive_rules[alert.rule_id] += 1

        for name in SCENARIOS:
            logs = generate(seed=seed, end=end, scenarios=[name])
            injected = logs.all_injected
            alerts = run_logs(logs, rules, geoip)
            true_rules = {a.rule_id for a in alerts if is_true_positive(a, injected)}
            report.scenario_false_positives += sum(
                1 for a in alerts if not is_true_positive(a, injected)
            )
            result = report.scenarios[name]
            result.runs += 1
            if set(result.expected) <= true_rules:
                result.detected += 1
            for rule_id in sorted(true_rules - set(result.expected)):
                result.also_fired[rule_id] += 1
    return report
