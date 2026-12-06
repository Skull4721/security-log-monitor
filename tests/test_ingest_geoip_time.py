from __future__ import annotations

import gzip
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from slm.geoip import GeoIP
from slm.parsers import detect_format, discover_files, ingest
from slm.timeutil import format_duration, parse_duration, parse_since, to_utc

FIXTURES = Path(__file__).parent / "fixtures"
REF = datetime(2026, 12, 5, tzinfo=UTC)


def test_detect_format() -> None:
    assert detect_format(["", '﻿{"EventId": 1}']) == "windows"
    assert detect_format(["Dec  1 10:00:00 h sshd[1]: x"]) == "linux"
    assert detect_format([]) == "linux"


def test_ingest_directory_mixes_formats_and_sorts(tmp_path: Path) -> None:
    shutil.copy(FIXTURES / "auth_sample.log", tmp_path / "auth.log")
    shutil.copy(FIXTURES / "windows_security_sample.jsonl", tmp_path / "security.jsonl")
    (tmp_path / "notes.md").write_text("not a log")
    (tmp_path / ".hidden.log").write_text("hidden")
    result = ingest([tmp_path], reference=REF)
    assert len(result.files) == 2
    assert result.malformed == 1 + 5
    timestamps = [e.timestamp for e in result.events]
    assert timestamps == sorted(timestamps)
    assert {e.source for e in result.events} == {"linux", "windows"}
    linux_stats = next(f for f in result.files if f.name.endswith("auth.log"))
    assert linux_stats.events == 5  # 1 + 2 repeated + accepted + sudo
    assert linux_stats.ignored == 2


def test_ingest_gzip_and_since(tmp_path: Path) -> None:
    gz = tmp_path / "auth.log.2.gz"
    with gzip.open(gz, "wt", encoding="utf-8") as handle:
        handle.write((FIXTURES / "auth_sample.log").read_text())
    since = datetime(2026, 12, 1, 10, 19, tzinfo=UTC)
    result = ingest([gz], reference=REF, since=since)
    assert [e.user for e in result.events] == ["alice", "alice"]
    assert result.files[0].events == 2


def test_discover_missing_path_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        discover_files([tmp_path / "nope"])


def test_binary_garbage_does_not_crash(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"
    path.write_bytes(b"\xff\xfe\x00garbage\n\x89PNG\r\n")
    result = ingest([path], reference=REF)
    assert result.events == []
    assert result.malformed == 2


def test_geoip_lookup_and_enrich() -> None:
    geo = GeoIP.bundled()
    assert geo.lookup("203.0.113.66") == ("RU", "Russia")
    assert geo.lookup("203.0.113.200") == ("KP", "North Korea")
    assert geo.lookup("10.20.1.5")[0] == "LAN"
    assert geo.lookup("8.8.8.8")[0] == "??"
    assert geo.lookup("not-an-ip")[0] == "??"
    assert geo.lookup(None)[0] == "??"


def test_geoip_most_specific_prefix_wins(tmp_path: Path) -> None:
    csv_path = tmp_path / "geo.csv"
    csv_path.write_text(
        "cidr,country_code,country_name\n10.0.0.0/8,AA,Wide\n10.1.0.0/16,BB,Narrow\n"
    )
    geo = GeoIP.from_csv(csv_path)
    assert geo.lookup("10.1.2.3") == ("BB", "Narrow")
    assert geo.lookup("10.2.2.3") == ("AA", "Wide")


def test_geoip_bad_row() -> None:
    with pytest.raises(ValueError):
        GeoIP.from_rows([["10.0.0.0/8", "AA"]])


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("30s", timedelta(seconds=30)),
        ("5m", timedelta(minutes=5)),
        ("1h", timedelta(hours=1)),
        ("3d", timedelta(days=3)),
        ("2w", timedelta(weeks=2)),
        (90, timedelta(seconds=90)),
    ],
)
def test_parse_duration(text, expected) -> None:
    assert parse_duration(text) == expected


@pytest.mark.parametrize("text", ["", "5", "5x", "-5m", "0m", True, 1.5, None])
def test_parse_duration_rejects(text) -> None:
    with pytest.raises(ValueError):
        parse_duration(text)


def test_format_duration_and_since() -> None:
    assert format_duration(timedelta(minutes=15)) == "15m"
    assert format_duration(timedelta(days=1)) == "1d"
    assert format_duration(timedelta(seconds=90)) == "90s"
    assert parse_since("24h", REF) == REF - timedelta(hours=24)
    assert parse_since("2026-12-01", REF) == datetime(2026, 12, 1, tzinfo=UTC)
    with pytest.raises(ValueError):
        parse_since("yesterday", REF)
    assert to_utc(datetime(2026, 1, 1)).tzinfo == UTC
