from __future__ import annotations

from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest

from slm.models import ACCOUNT_CREATED, FAILURE, GROUP_MEMBER_ADDED, LOGON, SUCCESS, SUDO
from slm.parsers import linux

REF = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)


def one(line: str, ref: datetime = REF):
    events = linux.parse_line(line, ref)
    assert events is not None
    assert len(events) == 1
    return events[0]


def test_traditional_failed_password_invalid_user() -> None:
    e = one(
        "Dec  5 10:15:32 bastion01 sshd[812]: Failed password for invalid user admin "
        "from 192.0.2.4 port 50122 ssh2"
    )
    assert e.timestamp == datetime(2026, 12, 5, 10, 15, 32, tzinfo=UTC)
    assert (e.host, e.user, e.source_ip) == ("bastion01", "admin", "192.0.2.4")
    assert (e.event_type, e.outcome, e.source) == (LOGON, FAILURE, "linux")
    assert e.attrs["invalid_user"] == "true"
    assert e.attrs["method"] == "password"


def test_iso_timestamp_with_offset_is_converted_to_utc() -> None:
    e = one(
        "2026-12-05T10:15:32.123456-05:00 web01 sshd[812]: Accepted publickey for deploy "
        "from 10.0.5.10 port 50122 ssh2: ED25519 SHA256:abc"
    )
    assert e.timestamp == datetime(2026, 12, 5, 15, 15, 32, 123456, tzinfo=UTC)
    assert (e.user, e.outcome, e.attrs["method"]) == ("deploy", SUCCESS, "publickey")


def test_iso_timestamp_with_z_suffix() -> None:
    e = one("2026-12-05T10:15:32Z web01 sshd[1]: Failed password for root from 1.2.3.4 port 2 ssh2")
    assert e.timestamp.hour == 10
    assert e.attrs.get("invalid_user") is None


def test_sshd_session_program_name_from_openssh_9_8() -> None:
    e = one(
        "Dec  5 10:00:00 h sshd-session[99]: Failed password for root from 192.0.2.9 port 1 ssh2"
    )
    assert e.user == "root"


def test_traditional_timestamp_uses_previous_year_for_future_dates() -> None:
    ref = datetime(2027, 1, 2, 9, 0, tzinfo=UTC)
    e = one("Dec 31 23:59:59 h sshd[1]: Failed password for root from 1.2.3.4 port 2 ssh2", ref)
    assert e.timestamp.year == 2026


def test_traditional_timestamp_in_local_time_zone() -> None:
    events = linux.parse_line(
        "Jul  1 08:00:00 h sshd[1]: Failed password for root from 1.2.3.4 port 2 ssh2",
        datetime(2026, 12, 5, tzinfo=UTC),
        ZoneInfo("America/Denver"),
    )
    assert events is not None
    assert events[0].timestamp == datetime(2026, 7, 1, 14, 0, tzinfo=UTC)  # MDT = UTC-6


def test_message_repeated_expands_to_distinct_events() -> None:
    events = linux.parse_line(
        "Dec  5 10:00:00 h sshd[1]: message repeated 3 times: [ Failed password for root "
        "from 203.0.113.66 port 4242 ssh2]",
        REF,
    )
    assert events is not None
    assert len(events) == 3
    assert len({id(e) for e in events}) == 3
    assert all(e.user == "root" and e.outcome == FAILURE for e in events)


def test_sudo_success() -> None:
    e = one(
        "Dec  5 10:00:00 web01 sudo[77]:     dave : TTY=pts/1 ; PWD=/home/dave ; USER=root ; "
        "COMMAND=/bin/bash"
    )
    assert (e.event_type, e.outcome, e.user) == (SUDO, SUCCESS, "dave")
    assert e.attrs["target_user"] == "root"
    assert e.attrs["command"] == "/bin/bash"


def test_sudo_with_env_field_and_failure() -> None:
    e = one(
        "Dec  5 10:00:00 web01 sudo[77]: eve : 3 incorrect password attempts ; TTY=pts/0 ; "
        "PWD=/tmp ; USER=root ; ENV=FOO=bar ; COMMAND=/usr/bin/id"
    )
    assert e.outcome == FAILURE
    assert e.attrs["problem"] == "3 incorrect password attempts"
    assert e.attrs["command"] == "/usr/bin/id"


def test_sudo_not_in_sudoers_is_failure() -> None:
    e = one(
        "Dec  5 10:00:00 web01 sudo[77]: eve : user NOT in sudoers ; TTY=pts/0 ; PWD=/tmp ; "
        "USER=root ; COMMAND=/bin/sh"
    )
    assert e.outcome == FAILURE


def test_useradd_and_usermod_and_gpasswd() -> None:
    created = one(
        "Dec  5 21:02:40 web01 useradd[5]: new user: name=sysupdate, UID=1005, GID=1005, "
        "home=/home/sysupdate, shell=/bin/bash, from=/dev/pts/2"
    )
    assert created.event_type == ACCOUNT_CREATED
    assert created.attrs["target_user"] == "sysupdate"
    added = one("Dec  5 21:02:49 web01 usermod[6]: add 'sysupdate' to group 'sudo'")
    assert added.event_type == GROUP_MEMBER_ADDED
    assert (added.attrs["group"], added.attrs["target_user"]) == ("sudo", "sysupdate")
    gp = one("Dec  5 21:03:00 web01 gpasswd[7]: user eve added by root to group wheel")
    assert (gp.user, gp.attrs["group"], gp.attrs["target_user"]) == ("root", "wheel", "eve")


@pytest.mark.parametrize(
    "line",
    [
        "Dec  5 10:00:00 h CRON[1]: pam_unix(cron:session): session opened for user root",
        "Dec  5 10:00:00 h sshd[1]: Connection closed by 1.2.3.4 port 22 [preauth]",
        "Dec  5 10:00:00 h sshd[1]: Invalid user admin from 1.2.3.4 port 22",
        "Dec  5 10:00:00 h sudo[1]: pam_unix(sudo:session): session opened for user root",
        "Dec  5 10:00:00 h useradd[1]: new group: name=bob, GID=1005",
        "Dec  5 10:00:00 h usermod[1]: change user 'bob' shell",
        "Dec  5 10:00:00 h systemd-logind[1]: New session 5 of user alice.",
    ],
)
def test_irrelevant_lines_are_ignored(line: str) -> None:
    assert linux.parse_line(line, REF) is None


@pytest.mark.parametrize(
    "line",
    [
        "Dec  5 10:1",
        "\x00\x00\x00\x00",
        "garbage without structure",
        "Foo  5 10:00:00 h sshd[1]: Failed password for root from 1.2.3.4 port 2 ssh2",
        "Feb 30 10:00:00 h sshd[1]: Failed password for root from 1.2.3.4 port 2 ssh2",
        "2026-13-45T10:00:00Z h sshd[1]: Failed password for root from 1.2.3.4 port 2 ssh2",
    ],
)
def test_malformed_lines_raise(line: str) -> None:
    with pytest.raises(ValueError):
        linux.parse_line(line, REF)


def test_parse_lines_counts_and_skips_malformed() -> None:
    lines = [
        "Dec  5 10:00:00 h sshd[1]: Failed password for root from 1.2.3.4 port 2 ssh2\n",
        "\n",
        "Dec  5 10:0",
        "Dec  5 10:00:01 h CRON[1]: something",
        "\x00\x00",
        "Dec  5 10:00:02 h sshd[1]: Accepted password for root from 1.2.3.4 port 2 ssh2",
    ]
    result = linux.parse_lines(lines, name="auth.log", reference=REF)
    assert [e.outcome for e in result.events] == [FAILURE, SUCCESS]
    stats = result.stats
    assert (stats.lines, stats.events, stats.malformed, stats.ignored) == (5, 2, 2, 1)
    assert stats.malformed_samples == [3, 5]
