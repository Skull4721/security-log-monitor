"""Detection rule schema (YAML) and loader.

Rules are small YAML documents loosely modelled on Sigma: metadata, ATT&CK
mapping, a ``detection`` block whose ``type`` picks the evaluation strategy,
suppression settings and a recommended response. The schema is strict
(unknown keys are errors) so a typo cannot silently disable a rule.
"""

from __future__ import annotations

import re
from datetime import timedelta
from importlib import resources
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from slm.models import EVENT_FIELDS, Technique
from slm.timeutil import parse_duration

TECHNIQUE_RE = r"^T\d{4}(\.\d{3})?$"
RULE_ID_RE = r"^SLM-\d{3}$"
_ATTR_RE = re.compile(r"^attrs\.[A-Za-z_][A-Za-z0-9_]*$")

Duration = Annotated[timedelta, BeforeValidator(parse_duration)]
Scalar = str | int | bool
FilterSpec = dict[str, Scalar | list[Scalar]]


def validate_field_path(path: str) -> str:
    if path in EVENT_FIELDS or _ATTR_RE.match(path):
        return path
    allowed = ", ".join(sorted(EVENT_FIELDS))
    raise ValueError(f"unknown field {path!r}; use one of {allowed} or attrs.<name>")


def _check_filter(spec: FilterSpec) -> FilterSpec:
    for key, value in spec.items():
        validate_field_path(key)
        if isinstance(value, list) and not value:
            raise ValueError(f"filter list for {key!r} is empty")
    return spec


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class TechniqueSpec(_Strict):
    id: str = Field(pattern=TECHNIQUE_RE)
    name: str = Field(min_length=3)
    tactic: str = Field(min_length=3)

    def to_model(self) -> Technique:
        return Technique(id=self.id, name=self.name, tactic=self.tactic)


class _Filtered(_Strict):
    filter: FilterSpec = Field(default_factory=dict)
    exclude: FilterSpec = Field(default_factory=dict)

    @field_validator("filter", "exclude")
    @classmethod
    def _valid_filter(cls, value: FilterSpec) -> FilterSpec:
        return _check_filter(value)


def _check_paths(paths: list[str]) -> list[str]:
    for path in paths:
        validate_field_path(path)
    return paths


class MatchDetection(_Filtered):
    """Every matching event is a finding."""

    type: Literal["match"]
    group_by: list[str] = Field(default_factory=lambda: ["host"])

    check_group_by = field_validator("group_by")(_check_paths)


class ThresholdDetection(_Filtered):
    """``threshold`` matching events (or distinct values) per group in a sliding window."""

    type: Literal["threshold"]
    group_by: list[str] = Field(min_length=1)
    window: Duration
    threshold: int = Field(ge=2)
    distinct: str | None = None

    check_group_by = field_validator("group_by")(_check_paths)

    @field_validator("distinct")
    @classmethod
    def _distinct_path(cls, value: str | None) -> str | None:
        return None if value is None else validate_field_path(value)


class SequenceDetection(_Strict):
    """At least ``threshold`` ``first`` events followed by a ``then`` event in a window."""

    type: Literal["sequence"]
    first: FilterSpec
    then: FilterSpec
    group_by: list[str] = Field(min_length=1)
    window: Duration
    threshold: int = Field(ge=1)

    check_group_by = field_validator("group_by")(_check_paths)

    @field_validator("first", "then")
    @classmethod
    def _valid_filter(cls, value: FilterSpec) -> FilterSpec:
        if not value:
            raise ValueError("sequence filters must not be empty")
        return _check_filter(value)


class _Baseline(_Filtered):
    entity: str = "user"
    learning_period: Duration = Field(default=timedelta(days=3))
    min_events: int = Field(default=10, ge=0)

    @field_validator("entity")
    @classmethod
    def _entity_path(cls, value: str) -> str:
        return validate_field_path(value)


class RareHourDetection(_Baseline):
    """Entity active at an hour (UTC) with no baseline activity within +/- tolerance."""

    type: Literal["rare_hour"]
    tolerance_hours: int = Field(default=2, ge=0, le=6)


class NewValueDetection(_Baseline):
    """Entity seen with a value of ``value`` it never had before (after learning)."""

    type: Literal["new_value"]
    value: str

    @field_validator("value")
    @classmethod
    def _value_path(cls, value: str) -> str:
        return validate_field_path(value)


Detection = Annotated[
    MatchDetection | ThresholdDetection | SequenceDetection | RareHourDetection | NewValueDetection,
    Field(discriminator="type"),
]


class Suppression(_Strict):
    window: Duration = Field(default=timedelta(hours=1))


class Rule(_Strict):
    id: str = Field(pattern=RULE_ID_RE)
    title: str = Field(min_length=5)
    description: str = Field(min_length=10)
    severity: Literal["low", "medium", "high", "critical"]
    enabled: bool = True
    attack: list[TechniqueSpec] = Field(min_length=1)
    detection: Detection
    suppression: Suppression = Field(default_factory=Suppression)
    response: str = Field(min_length=10)
    false_positives: list[str] = Field(default_factory=list)
    max_evidence: int = Field(default=100, ge=1, le=1000)

    @model_validator(mode="after")
    def _distinct_not_grouped(self) -> Rule:
        det = self.detection
        if isinstance(det, ThresholdDetection) and det.distinct in det.group_by:
            raise ValueError("distinct field cannot also be in group_by")
        return self

    @property
    def techniques(self) -> list[Technique]:
        return [t.to_model() for t in self.attack]


class RuleError(Exception):
    """A rule file failed to load; the message names the file and the problem."""


def _format_validation_error(source: str, exc: ValidationError) -> str:
    lines = [f"{source}: invalid rule"]
    for err in exc.errors():
        loc = ".".join(str(p) for p in err["loc"])
        lines.append(f"  - {loc or '<root>'}: {err['msg']}")
    return "\n".join(lines)


def parse_rule(data: Any, source: str = "<rule>") -> Rule:
    if not isinstance(data, dict):
        raise RuleError(f"{source}: a rule must be a YAML mapping")
    try:
        return Rule.model_validate(data)
    except ValidationError as exc:
        raise RuleError(_format_validation_error(source, exc)) from exc


def load_rule_text(text: str, source: str = "<rule>") -> Rule:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RuleError(f"{source}: YAML syntax error: {exc}") from exc
    return parse_rule(data, source)


def load_rules(directory: Path | None = None, include_disabled: bool = False) -> list[Rule]:
    """Load rules from ``directory`` or the bundled rule set.

    Raises RuleError listing every broken file, and on duplicate rule IDs.
    """
    if directory is None:
        texts = [
            (entry.name, entry.read_text("utf-8"))
            for entry in resources.files("slm.rules").iterdir()
            if entry.name.endswith((".yaml", ".yml"))
        ]
    else:
        if not directory.is_dir():
            raise RuleError(f"rules directory not found: {directory}")
        texts = [
            (str(p), p.read_text("utf-8"))
            for p in directory.iterdir()
            if p.suffix in {".yaml", ".yml"}
        ]
    rules: list[Rule] = []
    errors: list[str] = []
    seen: dict[str, str] = {}
    for source, text in sorted(texts):
        try:
            rule = load_rule_text(text, source)
        except RuleError as exc:
            errors.append(str(exc))
            continue
        if rule.id in seen:
            errors.append(f"{source}: duplicate rule id {rule.id} (also in {seen[rule.id]})")
            continue
        seen[rule.id] = source
        rules.append(rule)
    if errors:
        raise RuleError("\n".join(errors))
    rules.sort(key=lambda r: r.id)
    return [r for r in rules if r.enabled or include_disabled]
