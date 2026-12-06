from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from slm.models import ACCOUNT_CREATED, FAILURE, GROUP_MEMBER_ADDED, LOG_CLEARED, LOGON, SUCCESS
from slm.parsers import windows

FIXTURE = Path(__file__).parent / "fixtures" / "windows_security_sample.jsonl"


def load_fixture():
    with FIXTURE.open(encoding="utf-8") as handle:  # BOM left in on purpose
        return windows.parse_lines(handle, name=FIXTURE.name)


def test_fixture_counts_events_ignored_and_malformed() -> None:
    result = load_fixture()
    stats = result.stats
    assert stats.lines == 14
    assert stats.events == 6
    assert stats.ignored == 3  # 4672, SYSTEM service logon, machine account
    assert stats.malformed == 5


def test_failed_network_logon_fields() -> None:
    events = {e.attrs.get("event_id"): e for e in load_fixture().events}
    e = events["4625"]
    assert e.timestamp == datetime(2026, 12, 1, 14, 3, 22, 123456, tzinfo=UTC)
    assert (e.host, e.user, e.source_ip) == (
        "SRV-FILE01.clinic.local",
        "Administrator",
        "10.20.1.77",
    )
    assert (e.event_type, e.outcome, e.source) == (LOGON, FAILURE, "windows")
    assert e.attrs["logon_type"] == "3"
    assert e.attrs["substatus"] == "0xc000006a"
    assert e.attrs["workstation"] == "KALI"


def test_rdp_logon_strips_ipv4_mapped_prefix() -> None:
    e = next(e for e in load_fixture().events if e.user == "tnguyen")
    assert e.outcome == SUCCESS
    assert e.source_ip == "10.20.1.15"
    assert e.attrs["logon_type_name"] == "RemoteInteractive (RDP)"


def test_account_group_and_log_cleared_events() -> None:
    by_type: dict[str, list] = {}
    for e in load_fixture().events:
        by_type.setdefault(e.event_type, []).append(e)
    created = by_type[ACCOUNT_CREATED][0]
    assert (created.user, created.attrs["target_user"]) == ("itadmin", "helpdesk2")
    domain, local = sorted(by_type[GROUP_MEMBER_ADDED], key=lambda e: e.attrs["event_id"])
    assert local.attrs["event_id"] == "4732"
    assert local.attrs["target_user"] == "S-1-5-21-1-2-3-1104"  # MemberName "-" -> SID
    assert local.attrs["group_scope"] == "local"
    assert domain.attrs["target_user"].startswith("CN=Eve")
    cleared = by_type[LOG_CLEARED][0]
    assert cleared.user == "itadmin"


def record(**overrides):
    base = {
        "TimeCreated": "2026-12-01T10:00:00Z",
        "EventId": 4624,
        "Computer": "PC1",
        "Data": {"TargetUserName": "bob", "LogonType": "2", "IpAddress": "127.0.0.1"},
    }
    base.update(overrides)
    return base


def test_legacy_powershell_date_format_and_aliases() -> None:
    rec = record(TimeCreated="/Date(1764583200000)/")
    rec["Id"] = rec.pop("EventId")
    rec["MachineName"] = rec.pop("Computer")
    e = windows.parse_record(rec, "raw")
    assert e is not None
    assert e.timestamp == datetime(2025, 12, 1, 10, 0, tzinfo=UTC)
    assert e.host == "PC1"


@pytest.mark.parametrize(
    "data",
    [
        {"TargetUserName": "bob", "LogonType": "5"},
        {"TargetUserName": "DWM-3", "LogonType": "2"},
        {"TargetUserName": "PC1$", "LogonType": "3"},
        {"TargetUserName": "ANONYMOUS LOGON", "LogonType": "3"},
        {"TargetUserName": "-", "LogonType": "3"},
    ],
)
def test_noise_logons_are_ignored(data) -> None:
    assert windows.parse_record(record(Data=data), "raw") is None


def test_unsupported_event_id_is_ignored() -> None:
    assert windows.parse_record(record(EventId=4672), "raw") is None


@pytest.mark.parametrize(
    "line",
    [
        "{not json",
        json.dumps(record(EventId=None)),
        json.dumps(record(EventId=True)),
        json.dumps(record(Computer="")),
        json.dumps(record(Data="oops")),
        json.dumps(record(EventId="abc")),
        json.dumps(record(EventId=4732, Data={"MemberName": "x"})),
        '"just a string"',
    ],
)
def test_malformed_records_are_counted(line: str) -> None:
    result = windows.parse_lines([line])
    assert result.stats.malformed == 1
    assert result.events == []
