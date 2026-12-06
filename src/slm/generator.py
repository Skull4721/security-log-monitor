"""Synthetic log generator: a benign week for a small clinic network plus attacks.

The environment: a Linux bastion host exposed to the internet (``bastion01``)
that admins hop through to ``web01`` and ``db01``, and a Windows file server
(``SRV-FILE01``) with two workstations. Benign activity includes the noise that
makes detection hard in practice: users mistyping passwords, internet scanners
hitting SSH a few times each, rsyslog "message repeated" lines, machine-account
and service logons, a 24/7 deploy account, and a few corrupted lines.

Attack scenarios are injected on the last two days, after the baseline
learning period, and every injected line is tracked so tests can tell which
alerts are true positives.

Output mirrors real inputs: ``auth.log`` files (both timestamp styles) and
Windows JSON Lines in the format ``scripts/Export-SecurityEvents.ps1`` writes
(newest first, like Get-WinEvent).
"""

from __future__ import annotations

import json
import random
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

DOMAIN = "CLINIC"
FQDN = "clinic.local"
BASTION_INTERNAL_IP = "10.0.0.5"
DEPLOY_IP = "10.0.5.10"
SCANNER_USERS = ["root", "admin", "test", "ubuntu", "oracle", "postgres", "git", "user", "pi"]
EXISTING_LINUX_ACCOUNTS = {"root", "postgres"}
ISO_HOSTS = {"web01"}  # rsyslog high-precision timestamps; the others use the classic format


@dataclass(frozen=True)
class LinuxUser:
    name: str
    uid: int
    hours: tuple[int, int]
    home_ip: str
    targets: tuple[str, ...]
    sudo_target: str | None
    method: str = "password"


@dataclass(frozen=True)
class WindowsUser:
    name: str
    hours: tuple[int, int]
    workstation: str | None
    workstation_ip: str
    sessions: tuple[int, int]
    rdp: bool = False


LINUX_USERS = (
    LinuxUser("alice", 1001, (7, 16), "198.51.100.23", ("web01", "db01"), "root"),
    LinuxUser("bob", 1002, (13, 22), "198.51.100.140", ("web01",), "root", "publickey"),
    LinuxUser("carol", 1003, (8, 17), "198.51.100.57", ("db01",), "postgres"),
    LinuxUser("dave", 1004, (9, 18), "198.51.100.88", ("web01",), None),
)
WINDOWS_USERS = (
    WindowsUser("jsmith", (7, 15), "WS-FRONTDESK01", "10.20.1.21", (4, 8)),
    WindowsUser("mgarcia", (10, 19), "WS-EXAM02", "10.20.1.22", (4, 8)),
    WindowsUser("tnguyen", (8, 17), None, "10.20.1.15", (4, 7), rdp=True),
    WindowsUser("itadmin", (8, 17), None, "10.20.1.5", (0, 2), rdp=True),
)
WINDOWS_HOSTS = ("WS-FRONTDESK01", "WS-EXAM02", "SRV-FILE01")
LINUX_HOSTS = ("bastion01", "web01", "db01")
USER_SIDS = {
    name: f"S-1-5-21-3623811015-3361044348-30300820-{1100 + i}"
    for i, name in enumerate(["jsmith", "mgarcia", "tnguyen", "itadmin", "helpdesk2"])
}


@dataclass
class _Syslog:
    ts: datetime
    host: str
    prog: str
    pid: int
    msg: str
    tag: str | None


@dataclass
class _WinEvent:
    ts: datetime
    host: str
    event_id: int
    data: dict[str, str]
    tag: str | None


@dataclass
class GeneratedLogs:
    """Rendered files plus ground truth for evaluation."""

    files: dict[str, list[str]]
    injected: dict[str, set[str]]
    expected: dict[str, tuple[str, ...]]
    start: datetime
    end: datetime
    malformed_lines: int

    def write(self, directory: Path) -> list[Path]:
        written = []
        for rel, lines in self.files.items():
            path = directory / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
            written.append(path)
        return written

    @property
    def all_injected(self) -> set[str]:
        return set().union(*self.injected.values()) if self.injected else set()


@dataclass
class _Builder:
    rng: random.Random
    syslog: list[_Syslog] = field(default_factory=list)
    win: list[_WinEvent] = field(default_factory=list)

    def pid(self) -> int:
        return self.rng.randint(1000, 65000)

    def port(self) -> int:
        return self.rng.randint(32768, 60999)

    def log(
        self,
        ts: datetime,
        host: str,
        prog: str,
        msg: str,
        tag: str | None = None,
        pid: int | None = None,
    ) -> None:
        self.syslog.append(_Syslog(ts, host, prog, pid or self.pid(), msg, tag))

    def event(
        self, ts: datetime, host: str, event_id: int, data: dict[str, str], tag: str | None = None
    ) -> None:
        self.win.append(_WinEvent(ts, host, event_id, data, tag))

    # --- Windows event bodies -------------------------------------------------
    def logon(
        self,
        ts: datetime,
        host: str,
        user: str,
        logon_type: int,
        ip: str | None,
        success: bool = True,
        status: str = "0xc000006d",
        sub_status: str = "0xc000006a",
        tag: str | None = None,
    ) -> None:
        data = {
            "SubjectUserSid": "S-1-5-18",
            "SubjectUserName": f"{host}$",
            "SubjectDomainName": DOMAIN,
            "TargetUserSid": USER_SIDS.get(user, "S-1-0-0"),
            "TargetUserName": user,
            "TargetDomainName": DOMAIN,
            "LogonType": str(logon_type),
            "LogonProcessName": "User32" if logon_type in (2, 7, 10) else "NtLmSsp",
            "AuthenticationPackageName": "Negotiate" if logon_type in (2, 7, 10) else "NTLM",
            "WorkstationName": host if logon_type in (2, 7) else "-",
            "IpAddress": ip or "-",
            "IpPort": "0" if ip in (None, "127.0.0.1") else str(self.port()),
        }
        if not success:
            data.update({"Status": status, "SubStatus": sub_status, "FailureReason": "%%2313"})
        self.event(ts, host, 4624 if success else 4625, data, tag)


def _at(day: datetime, hour: int, minute: int = 0, second: int = 0) -> datetime:
    return day + timedelta(hours=hour, minutes=minute, seconds=second)


def _rand_time(rng: random.Random, day: datetime, hours: tuple[int, int]) -> datetime:
    start, end = hours
    seconds = rng.randint(start * 3600, end * 3600 - 1)
    return day + timedelta(seconds=seconds)


# --- Benign activity -------------------------------------------------------------


def _linux_user_day(b: _Builder, user: LinuxUser, day: datetime) -> None:
    rng = b.rng
    sessions = rng.randint(1, 3)
    for _ in range(sessions):
        t = _rand_time(rng, day, (user.hours[0], user.hours[1] - 1))
        port = b.port()
        pid = b.pid()
        if user.method == "password" and rng.random() < 0.12:
            for i in range(rng.randint(1, 2)):
                b.log(
                    t - timedelta(seconds=8 * (2 - i)),
                    "bastion01",
                    "sshd",
                    f"Failed password for {user.name} from {user.home_ip} port {port} ssh2",
                    pid=pid,
                )
        b.log(
            t,
            "bastion01",
            "sshd",
            f"Accepted {user.method} for {user.name} from {user.home_ip} port {port} ssh2",
            pid=pid,
        )
        b.log(
            t,
            "bastion01",
            "sshd",
            f"pam_unix(sshd:session): session opened for user {user.name}(uid={user.uid}) "
            "by (uid=0)",
            pid=pid,
        )
        target = rng.choice(user.targets)
        hop = t + timedelta(seconds=rng.randint(20, 120))
        hop_pid = b.pid()
        b.log(
            hop,
            target,
            "sshd",
            f"Accepted publickey for {user.name} from {BASTION_INTERNAL_IP} port {b.port()} "
            "ssh2: ED25519 SHA256:k3yF1ngerpr1ntExampleOnlyAAAAAAAAAAAAAAAAAA",
            pid=hop_pid,
        )
        b.log(
            hop + timedelta(seconds=1),
            target,
            "systemd-logind",
            f"New session {rng.randint(100, 999)} of user {user.name}.",
        )
        if user.sudo_target:
            for j in range(rng.randint(1, 3)):
                cmd = rng.choice(
                    [
                        "/usr/bin/systemctl restart nginx",
                        "/usr/bin/journalctl -u nginx --since today",
                        "/usr/bin/apt-get update",
                        "/usr/bin/psql -c 'select 1'",
                        "/usr/bin/tail -n 100 /var/log/syslog",
                    ]
                )
                b.log(
                    hop + timedelta(minutes=2 + 5 * j),
                    target,
                    "sudo",
                    f"{user.name} : TTY=pts/{rng.randint(0, 4)} ; PWD=/home/{user.name} ; "
                    f"USER={user.sudo_target} ; COMMAND={cmd}",
                )
        end = hop + timedelta(minutes=rng.randint(20, 50))
        b.log(
            end,
            target,
            "sshd",
            f"Received disconnect from {BASTION_INTERNAL_IP} port "
            f"{b.port()}:11: disconnected by user",
            pid=hop_pid,
        )
        b.log(
            end,
            "bastion01",
            "sshd",
            f"pam_unix(sshd:session): session closed for user {user.name}",
            pid=pid,
        )


def _deploy_day(b: _Builder, day: datetime) -> None:
    for slot in range(48):
        t = day + timedelta(minutes=30 * slot, seconds=b.rng.randint(0, 90))
        b.log(
            t,
            "web01",
            "sshd",
            f"Accepted publickey for deploy from {DEPLOY_IP} port "
            f"{b.port()} ssh2: ED25519 SHA256:DeployKeyFingerprintExampleOnlyBBBBBBBBBBBB",
        )


def _cron_day(b: _Builder, day: datetime) -> None:
    for host in LINUX_HOSTS:
        for hour in range(24):
            b.log(
                _at(day, hour, 17),
                host,
                "CRON",
                "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
            )


def _scanner_noise_day(b: _Builder, day: datetime) -> None:
    """Internet background noise: short bursts of 1-4 guesses per scanner IP."""
    rng = b.rng
    for hour in range(24):
        for _ in range(rng.randint(0, 3)):
            ip = f"192.0.2.{rng.randint(1, 254)}"
            t = _at(day, hour, rng.randint(0, 58), rng.randint(0, 59))
            port = b.port()
            pid = b.pid()
            user = rng.choice(SCANNER_USERS)
            attempts = rng.randint(1, 4)
            invalid = "" if user in EXISTING_LINUX_ACCOUNTS else "invalid user "
            if invalid:
                b.log(t, "bastion01", "sshd", f"Invalid user {user} from {ip} port {port}", pid=pid)
            failed = f"Failed password for {invalid}{user} from {ip} port {port} ssh2"
            b.log(t + timedelta(seconds=2), "bastion01", "sshd", failed, pid=pid)
            if attempts > 1:
                b.log(
                    t + timedelta(seconds=6),
                    "bastion01",
                    "sshd",
                    f"message repeated {attempts - 1} times: [ {failed}]",
                    pid=pid,
                )
            b.log(
                t + timedelta(seconds=8),
                "bastion01",
                "sshd",
                f"Connection closed by {invalid}{'authenticating user ' if not invalid else ''}"
                f"{user} {ip} port {port} [preauth]",
                pid=pid,
            )


def _windows_user_day(b: _Builder, user: WindowsUser, day: datetime) -> None:
    rng = b.rng
    count = rng.randint(*user.sessions)
    times = sorted(_rand_time(rng, day, user.hours) for _ in range(count))
    for i, t in enumerate(times):
        if user.workstation:
            logon_type = 2 if i == 0 else 7
            if rng.random() < 0.1:
                for k in range(rng.randint(1, 2)):
                    b.logon(
                        t - timedelta(seconds=10 * (k + 1)),
                        user.workstation,
                        user.name,
                        logon_type,
                        "127.0.0.1",
                        success=False,
                    )
            b.logon(t, user.workstation, user.name, logon_type, "127.0.0.1")
            if i == 0 or rng.random() < 0.3:  # mapped drive to the file server
                b.logon(
                    t + timedelta(seconds=rng.randint(5, 40)),
                    "SRV-FILE01",
                    user.name,
                    3,
                    user.workstation_ip,
                )
        elif user.rdp:
            if rng.random() < 0.08:
                b.logon(
                    t - timedelta(seconds=12),
                    "SRV-FILE01",
                    user.name,
                    10,
                    user.workstation_ip,
                    success=False,
                )
            b.logon(t, "SRV-FILE01", user.name, 10, user.workstation_ip)
            b.logon(
                t + timedelta(seconds=rng.randint(30, 300)),
                "SRV-FILE01",
                user.name,
                3,
                user.workstation_ip,
            )


def _windows_noise_day(b: _Builder, day: datetime) -> None:
    rng = b.rng
    for hour in range(24):
        for ws, ip in (("WS-FRONTDESK01", "10.20.1.21"), ("WS-EXAM02", "10.20.1.22")):
            b.logon(_at(day, hour, rng.randint(0, 59)), "SRV-FILE01", f"{ws}$", 3, ip)
        for host in WINDOWS_HOSTS:
            if rng.random() < 0.5:
                b.event(
                    _at(day, hour, rng.randint(0, 59)),
                    host,
                    4624,
                    {
                        "SubjectUserSid": "S-1-5-18",
                        "SubjectUserName": f"{host}$",
                        "TargetUserName": "SYSTEM",
                        "TargetDomainName": "NT AUTHORITY",
                        "LogonType": "5",
                        "IpAddress": "-",
                        "IpPort": "-",
                    },
                )
    # Nightly backup: a service logon (filtered) and a network logon to the share.
    b.event(
        _at(day, 1, 0, rng.randint(0, 59)),
        "SRV-FILE01",
        4624,
        {
            "TargetUserName": "svc_backup",
            "TargetDomainName": DOMAIN,
            "LogonType": "5",
            "IpAddress": "-",
        },
    )
    b.logon(_at(day, 1, rng.randint(1, 5)), "SRV-FILE01", "svc_backup", 3, "10.20.1.30")


# --- Attack scenarios ----------------------------------------------------------------


def _ssh_bruteforce(b: _Builder, d_a: datetime, d_b: datetime, tag: str) -> None:
    ip = "203.0.113.66"
    t = _at(d_a, 10, 20)
    for _ in range(15):  # 15 connections x 3 guesses = 45 failures in about 5 minutes
        port, pid = b.port(), b.pid()
        failed = f"Failed password for root from {ip} port {port} ssh2"
        b.log(t, "bastion01", "sshd", failed, tag, pid)
        b.log(
            t + timedelta(seconds=4),
            "bastion01",
            "sshd",
            f"message repeated 2 times: [ {failed}]",
            tag,
            pid,
        )
        t += timedelta(seconds=b.rng.randint(15, 22))


def _windows_bruteforce(b: _Builder, d_a: datetime, d_b: datetime, tag: str) -> None:
    t = _at(d_a, 14, 5)
    for _ in range(30):
        b.logon(t, "SRV-FILE01", "Administrator", 3, "10.20.1.77", success=False, tag=tag)
        t += timedelta(seconds=b.rng.randint(4, 8))


def _password_spray(b: _Builder, d_a: datetime, d_b: datetime, tag: str) -> None:
    real = ["jsmith", "mgarcia", "tnguyen", "itadmin", "svc_backup", "Administrator"]
    fake = [
        "reception",
        "vet1",
        "vet2",
        "manager",
        "scanner",
        "printer",
        "guest",
        "kiosk",
        "billing",
        "lab",
        "pharmacy",
        "xray",
        "training",
        "temp",
    ]
    t = _at(d_b, 2, 10)
    for user in real + fake:
        sub = "0xc000006a" if user in real else "0xc0000064"
        b.logon(t, "SRV-FILE01", user, 3, "10.20.1.99", success=False, sub_status=sub, tag=tag)
        t += timedelta(seconds=b.rng.randint(20, 40))


def _brute_then_success(b: _Builder, d_a: datetime, d_b: datetime, tag: str) -> None:
    ip = "203.0.113.45"
    t = _at(d_b, 11, 30)
    port, pid = b.port(), b.pid()
    for _ in range(8):
        b.log(
            t,
            "bastion01",
            "sshd",
            f"Failed password for carol from {ip} port {port} ssh2",
            tag,
            pid,
        )
        t += timedelta(seconds=b.rng.randint(3, 6))
    b.log(
        t, "bastion01", "sshd", f"Accepted password for carol from {ip} port {port} ssh2", tag, pid
    )


def _new_local_account(b: _Builder, d_a: datetime, d_b: datetime, tag: str) -> None:
    b.event(
        _at(d_b, 15, 12, 4),
        "WS-FRONTDESK01",
        4720,
        {
            "TargetUserName": "helpdesk2",
            "TargetDomainName": "WS-FRONTDESK01",
            "TargetSid": USER_SIDS["helpdesk2"],
            "SubjectUserSid": USER_SIDS["itadmin"],
            "SubjectUserName": "itadmin",
            "SubjectDomainName": DOMAIN,
            "SamAccountName": "helpdesk2",
            "UserAccountControl": "%%2080",
        },
        tag,
    )


def _admin_group_add(b: _Builder, d_a: datetime, d_b: datetime, tag: str) -> None:
    b.event(
        _at(d_b, 15, 14, 30),
        "SRV-FILE01",
        4732,
        {
            "MemberName": "-",
            "MemberSid": USER_SIDS["helpdesk2"],
            "TargetUserName": "Administrators",
            "TargetDomainName": "Builtin",
            "TargetSid": "S-1-5-32-544",
            "SubjectUserSid": USER_SIDS["itadmin"],
            "SubjectUserName": "itadmin",
            "SubjectDomainName": DOMAIN,
        },
        tag,
    )


def _log_cleared(b: _Builder, d_a: datetime, d_b: datetime, tag: str) -> None:
    b.event(
        _at(d_b, 16, 40, 9),
        "SRV-FILE01",
        1102,
        {
            "SubjectUserSid": USER_SIDS["itadmin"],
            "SubjectUserName": "itadmin",
            "SubjectDomainName": DOMAIN,
            "SubjectLogonId": "0x3e7a1f",
        },
        tag,
    )


def _unusual_hour(b: _Builder, d_a: datetime, d_b: datetime, tag: str) -> None:
    b.logon(_at(d_a, 3, 14, 51), "SRV-FILE01", "tnguyen", 10, "10.20.1.15", tag=tag)


def _new_country(b: _Builder, d_a: datetime, d_b: datetime, tag: str) -> None:
    b.log(
        _at(d_b, 17, 5, 33),
        "bastion01",
        "sshd",
        f"Accepted publickey for bob from 203.0.113.200 port {b.port()} ssh2",
        tag,
    )


def _first_sudo_root(b: _Builder, d_a: datetime, d_b: datetime, tag: str) -> None:
    b.log(
        _at(d_b, 10, 45, 12),
        "web01",
        "sudo",
        "dave : TTY=pts/1 ; PWD=/home/dave ; USER=root ; COMMAND=/bin/bash",
        tag,
    )


def _linux_persistence(b: _Builder, d_a: datetime, d_b: datetime, tag: str) -> None:
    t = _at(d_b, 21, 2, 40)
    b.log(
        t,
        "web01",
        "useradd",
        "new user: name=sysupdate, UID=1005, GID=1005, home=/home/sysupdate, "
        "shell=/bin/bash, from=/dev/pts/2",
        tag,
    )
    b.log(t + timedelta(seconds=9), "web01", "usermod", "add 'sysupdate' to group 'sudo'", tag)
    b.log(
        t + timedelta(seconds=9), "web01", "usermod", "add 'sysupdate' to shadow group 'sudo'", tag
    )


Scenario = Callable[[_Builder, datetime, datetime, str], None]

SCENARIOS: dict[str, tuple[Scenario, tuple[str, ...], str]] = {
    "ssh_bruteforce": (
        _ssh_bruteforce,
        ("SLM-001",),
        "45 SSH password guesses for root from one internet IP",
    ),
    "windows_bruteforce": (
        _windows_bruteforce,
        ("SLM-002",),
        "30 failed network logons for Administrator on the file server",
    ),
    "password_spray": (
        _password_spray,
        ("SLM-003",),
        "One internal host tries 20 accounts once each over ~10 minutes",
    ),
    "brute_then_success": (
        _brute_then_success,
        ("SLM-004",),
        "8 failed SSH logons for carol, then a successful one",
    ),
    "new_local_account": (
        _new_local_account,
        ("SLM-005",),
        "Local account helpdesk2 created on a workstation (4720)",
    ),
    "admin_group_add": (
        _admin_group_add,
        ("SLM-006",),
        "helpdesk2 added to local Administrators on the file server (4732)",
    ),
    "log_cleared": (_log_cleared, ("SLM-007",), "Security log cleared on the file server (1102)"),
    "unusual_hour": (_unusual_hour, ("SLM-008",), "RDP logon by a 08-17 user at 03:14 UTC"),
    "new_country": (_new_country, ("SLM-009",), "bob logs on to the bastion from a new country"),
    "first_sudo_root": (
        _first_sudo_root,
        ("SLM-010",),
        "dave, who never used sudo, opens a root shell",
    ),
    "linux_persistence": (
        _linux_persistence,
        ("SLM-005", "SLM-006"),
        "useradd + usermod -aG sudo on web01",
    ),
}


# --- Rendering ------------------------------------------------------------------------


def _render_syslog(entry: _Syslog) -> str:
    ts = entry.ts
    if entry.host in ISO_HOSTS:
        stamp = ts.isoformat(timespec="microseconds")
    else:
        stamp = f"{ts:%b} {ts.day:2d} {ts:%H:%M:%S}"
    return f"{stamp} {entry.host} {entry.prog}[{entry.pid}]: {entry.msg}"


def _render_win(entry: _WinEvent, record_id: int) -> str:
    stamp = entry.ts.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"  # 7 digits, like .NET "o"
    record: dict[str, Any] = {
        "TimeCreated": stamp,
        "EventId": entry.event_id,
        "RecordId": record_id,
        "Computer": f"{entry.host}.{FQDN}",
        "Provider": "Microsoft-Windows-Eventlog"
        if entry.event_id == 1102
        else "Microsoft-Windows-Security-Auditing",
        "Data": entry.data,
    }
    return json.dumps(record, separators=(",", ":"))


def generate(
    seed: int = 7,
    days: int = 7,
    end: datetime | None = None,
    scenarios: list[str] | None = None,
    malformed: bool = True,
) -> GeneratedLogs:
    """Generate ``days`` of benign logs ending at midnight of ``end``'s day.

    ``scenarios`` defaults to all of them; pass ``[]`` for benign data only.
    """
    if days < 5:
        raise ValueError("days must be at least 5 (3 days of baseline learning + attacks)")
    names = list(SCENARIOS) if scenarios is None else scenarios
    unknown = sorted(set(names) - set(SCENARIOS))
    if unknown:
        raise ValueError(f"unknown scenario(s): {', '.join(unknown)}")
    end = (end or datetime.now(UTC)).astimezone(UTC)
    last_midnight = end.replace(hour=0, minute=0, second=0, microsecond=0)
    start = last_midnight - timedelta(days=days)
    rng = random.Random(seed)
    b = _Builder(rng)

    for d in range(days):
        day = start + timedelta(days=d)
        weekend = day.weekday() >= 5
        _cron_day(b, day)
        _deploy_day(b, day)
        _scanner_noise_day(b, day)
        _windows_noise_day(b, day)
        for luser in LINUX_USERS:
            if not weekend or rng.random() < 0.25:
                _linux_user_day(b, luser, day)
        for wuser in WINDOWS_USERS:
            if not weekend or rng.random() < 0.25:
                _windows_user_day(b, wuser, day)

    d_a = start + timedelta(days=days - 2)
    d_b = start + timedelta(days=days - 1)
    for name in names:
        func, _, _ = SCENARIOS[name]
        func(b, d_a, d_b, name)

    files: dict[str, list[str]] = {}
    injected: dict[str, set[str]] = defaultdict(set)

    by_host: dict[str, list[_Syslog]] = defaultdict(list)
    for entry in b.syslog:
        by_host[entry.host].append(entry)
    for host in LINUX_HOSTS:
        lines = []
        for entry in sorted(by_host[host], key=lambda e: e.ts):
            line = _render_syslog(entry)
            lines.append(line)
            if entry.tag:
                injected[entry.tag].add(line)
        files[f"linux/{host}/auth.log"] = lines

    win_by_host: dict[str, list[_WinEvent]] = defaultdict(list)
    for wentry in b.win:
        win_by_host[wentry.host].append(wentry)
    for host in WINDOWS_HOSTS:
        lines = []
        ordered = sorted(win_by_host[host], key=lambda e: e.ts)
        for record_id, wentry in enumerate(ordered, start=rng.randint(10_000, 90_000)):
            line = _render_win(wentry, record_id)
            lines.append(line)
            if wentry.tag:
                injected[wentry.tag].add(line)
        lines.reverse()  # Get-WinEvent returns newest first
        files[f"windows/{host}.jsonl"] = lines

    malformed_count = 0
    if malformed:
        bastion = files["linux/bastion01/auth.log"]
        bastion.insert(len(bastion) // 3, bastion[len(bastion) // 3][:11])  # truncated write
        bastion.insert(len(bastion) // 2, "\x00" * 24)  # NUL padding after a crash
        server = files["windows/SRV-FILE01.jsonl"]
        server.insert(len(server) // 2, server[len(server) // 2][:57])  # cut-off JSON
        malformed_count = 3

    return GeneratedLogs(
        files=files,
        injected=dict(injected),
        expected={name: SCENARIOS[name][1] for name in names},
        start=start,
        end=last_midnight,
        malformed_lines=malformed_count,
    )
