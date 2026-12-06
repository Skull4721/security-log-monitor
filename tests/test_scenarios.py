"""Replay generated attack scenarios end to end: generator -> parsers -> engine.

Each attack must be detected by its expected rule(s) with injected lines in the
evidence, and the benign week must raise zero alerts.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from slm.evaluate import evaluate, is_true_positive, parse_generated, run_logs
from slm.generator import SCENARIOS, generate
from slm.geoip import GeoIP

END = datetime(2026, 3, 16, tzinfo=UTC)
GEO = GeoIP.bundled()


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5])
def test_benign_week_produces_no_alerts(rules, seed: int) -> None:
    logs = generate(seed=seed, end=END, scenarios=[])
    assert run_logs(logs, rules, GEO) == []


@pytest.mark.parametrize("scenario", list(SCENARIOS))
def test_each_attack_scenario_is_detected(rules, scenario: str) -> None:
    logs = generate(seed=11, end=END, scenarios=[scenario])
    injected = logs.all_injected
    assert injected, "scenario injected no lines"
    alerts = run_logs(logs, rules, GEO)
    detected = {a.rule_id for a in alerts if is_true_positive(a, injected)}
    assert set(logs.expected[scenario]) <= detected
    false_positives = [a for a in alerts if not is_true_positive(a, injected)]
    assert false_positives == []


def test_all_scenarios_together(rules) -> None:
    logs = generate(seed=3, end=END)
    alerts = run_logs(logs, rules, GEO)
    injected = logs.all_injected
    assert all(is_true_positive(a, injected) for a in alerts)
    expected = {rule for rules_ in logs.expected.values() for rule in rules_}
    assert expected == {a.rule_id for a in alerts}
    brute = next(a for a in alerts if a.rule_id == "SLM-001")
    assert brute.event_count == 45  # one alert, not 36 (one per threshold crossing)
    assert brute.hit_count == 36


def test_generator_is_deterministic_and_counts_malformed() -> None:
    a = generate(seed=9, end=END)
    b = generate(seed=9, end=END)
    assert a.files == b.files
    events, malformed = parse_generated(a)
    assert malformed == a.malformed_lines == 3
    assert len(events) > 1000
    clean = generate(seed=9, end=END, malformed=False)
    assert parse_generated(clean)[1] == 0


def test_generator_writes_files(tmp_path) -> None:
    logs = generate(seed=1, end=END, scenarios=["log_cleared"])
    paths = logs.write(tmp_path)
    names = sorted(p.relative_to(tmp_path).as_posix() for p in paths)
    assert "linux/bastion01/auth.log" in names
    assert "windows/SRV-FILE01.jsonl" in names
    # Windows exports are newest first, like Get-WinEvent.
    lines = (tmp_path / "windows/SRV-FILE01.jsonl").read_text().splitlines()
    first, last = json.loads(lines[0]), json.loads(lines[-1])
    assert first["TimeCreated"] > last["TimeCreated"]


def test_generator_validates_arguments() -> None:
    with pytest.raises(ValueError, match="at least 5"):
        generate(days=3)
    with pytest.raises(ValueError, match="unknown scenario"):
        generate(scenarios=["nope"])


def test_evaluate_report_small() -> None:
    report = evaluate([1])
    assert report.benign_false_positives == 0
    assert report.scenario_false_positives == 0
    assert report.detection_rate == 1.0
    text = report.to_markdown()
    assert "| ssh_bruteforce | SLM-001 | 1/1 |" in text
