from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
import yaml

from slm.ruleset import RuleError, load_rule_text, load_rules, parse_rule

VALID: dict[str, Any] = {
    "id": "SLM-100",
    "title": "Example threshold rule",
    "description": "Counts failures in a window.",
    "severity": "medium",
    "attack": [{"id": "T1110.001", "name": "Password Guessing", "tactic": "Credential Access"}],
    "detection": {
        "type": "threshold",
        "filter": {"event_type": "logon", "outcome": "failure"},
        "group_by": ["source_ip"],
        "window": "5m",
        "threshold": 5,
    },
    "response": "Block the address and review.",
}


def with_change(path: str, value: Any) -> dict[str, Any]:
    data = copy.deepcopy(VALID)
    target = data
    keys = path.split("/")
    for key in keys[:-1]:
        target = target[int(key)] if isinstance(target, list) else target[key]
    if value is DELETE:
        del target[keys[-1]]
    else:
        target[keys[-1]] = value
    return data


DELETE = object()


def test_bundled_rules_are_valid_and_unique() -> None:
    rules = load_rules()
    assert len(rules) == 10
    assert len({r.id for r in rules}) == 10
    for rule in rules:
        assert rule.attack, rule.id
        assert rule.response.strip(), rule.id


def test_bundled_rules_cover_required_techniques() -> None:
    techniques = {t.id for r in load_rules() for t in r.attack}
    assert {
        "T1110.001",
        "T1110.003",
        "T1110",
        "T1078",
        "T1136.001",
        "T1098",
        "T1070.001",
        "T1548.003",
    } <= techniques


def test_valid_rule_parses_with_durations() -> None:
    rule = parse_rule(VALID)
    assert rule.detection.window.total_seconds() == 300
    assert rule.suppression.window.total_seconds() == 3600
    assert rule.techniques[0].url == "https://attack.mitre.org/techniques/T1110/001/"


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        ("id", "RULE-1", "id"),
        ("severity", "urgent", "severity"),
        ("attack", [], "attack"),
        ("attack/0/id", "T110", "attack.0.id"),
        ("detection/type", "magic", "detection"),
        ("detection/window", "five minutes", "window"),
        ("detection/threshold", 1, "threshold"),
        ("detection/group_by", ["src_ip"], "unknown field"),
        ("detection/filter", {"usr": "x"}, "unknown field"),
        ("detection/filter", {"user": []}, "empty"),
        ("detection/distinct", "source_ip", "distinct field"),
        ("detection/extra", 1, "extra"),
        ("response", DELETE, "response"),
        ("typo_key", True, "typo_key"),
    ],
)
def test_invalid_rules_are_rejected_with_location(path: str, value: Any, message: str) -> None:
    with pytest.raises(RuleError) as info:
        parse_rule(with_change(path, value), source="bad.yaml")
    text = str(info.value)
    assert text.startswith("bad.yaml")
    assert message in text


def test_sequence_and_baseline_rules_validate() -> None:
    seq = with_change(
        "detection",
        {
            "type": "sequence",
            "first": {"outcome": "failure"},
            "then": {"outcome": "success"},
            "group_by": ["user"],
            "window": "10m",
            "threshold": 3,
        },
    )
    assert parse_rule(seq).detection.type == "sequence"
    empty_then = copy.deepcopy(seq)
    empty_then["detection"]["then"] = {}
    with pytest.raises(RuleError):
        parse_rule(empty_then)
    rare = with_change("detection", {"type": "rare_hour", "tolerance_hours": 9})
    with pytest.raises(RuleError, match="tolerance_hours"):
        parse_rule(rare)
    new_value = with_change("detection", {"type": "new_value", "value": "attrs.country"})
    assert parse_rule(new_value).detection.entity == "user"
    with pytest.raises(RuleError):
        parse_rule(with_change("detection", {"type": "new_value", "value": "country"}))


def test_yaml_errors_and_non_mapping() -> None:
    with pytest.raises(RuleError, match="YAML syntax"):
        load_rule_text("id: [unclosed", "x.yaml")
    with pytest.raises(RuleError, match="mapping"):
        load_rule_text("- just\n- a list", "x.yaml")


def test_load_rules_from_directory_reports_all_errors(tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text(yaml.safe_dump(VALID))
    dup = copy.deepcopy(VALID)
    (tmp_path / "b.yaml").write_text(yaml.safe_dump(dup))
    (tmp_path / "c.yml").write_text("severity: nope")
    (tmp_path / "readme.txt").write_text("ignored")
    with pytest.raises(RuleError) as info:
        load_rules(tmp_path)
    text = str(info.value)
    assert "duplicate rule id SLM-100" in text
    assert "c.yml" in text


def test_disabled_rules_are_skipped_unless_requested(tmp_path: Path) -> None:
    disabled = copy.deepcopy(VALID)
    disabled["enabled"] = False
    (tmp_path / "a.yaml").write_text(yaml.safe_dump(disabled))
    assert load_rules(tmp_path) == []
    assert len(load_rules(tmp_path, include_disabled=True)) == 1


def test_missing_rules_directory(tmp_path: Path) -> None:
    with pytest.raises(RuleError, match="not found"):
        load_rules(tmp_path / "missing")
