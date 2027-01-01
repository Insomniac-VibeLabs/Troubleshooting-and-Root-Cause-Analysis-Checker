# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Read-only live system snapshot, installed software discovery, and log collection.

Runs strictly read-only on Windows and Linux without escalating privileges. Any protected
log that cannot be read with current permissions is recorded as an AccessGap with a
concrete least-privilege recommendation.
"""

from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from tarcac import log
from tarcac.core.intake import IngestedLog, ingest_file, ingest_raw_text
from tarcac.core.models import AccessGap, DiskUsageInfo, SoftwareItem, SystemSnapshot, clean_text
from tarcac.core.privilege import inspect_privileges, least_privilege_hint
from tarcac.core.redaction import redact_text

_MAX_APP_LOG_FILES = 60
_MAX_CMD_TIMEOUT = 15
_MAX_LOOKBACK_HOURS = 8760
_LINUX_SYSTEM_LOGS = (
    "/var/log/syslog",
    "/var/log/messages",
    "/var/log/kern.log",
    "/var/log/auth.log",
    "/var/log/dmesg",
    "/var/log/dpkg.log",
    "/var/log/apt/term.log",
    "/var/log/dnf.log",
    "/var/log/Xorg.0.log",
)
_LINUX_APP_LOG_DIRS = (
    "/var/log/nginx",
    "/var/log/apache2",
    "/var/log/httpd",
    "/var/log/postgresql",
    "/var/log/mysql",
    "/var/log/redis",
    "/var/log/docker",
    "/var/log/supervisor",
)
_WINDOWS_EVENT_CHANNELS = ("System", "Application", "Setup", "Security")


def _sanitize_hours(hours: int) -> int:
    """Clamp lookback hours to a safe positive integer range [1, 8760]."""
    return max(1, min(int(hours), _MAX_LOOKBACK_HOURS))


def _run_readonly(cmd: list[str], timeout: int = _MAX_CMD_TIMEOUT) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _disk_snapshot() -> tuple[DiskUsageInfo, ...]:
    mounts: list[str] = []
    if sys.platform == "win32":
        for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
            drive = f"{letter}:\\"
            if Path(drive).exists():
                mounts.append(drive)
    else:
        import tempfile

        mounts.extend(["/", "/var", "/home", tempfile.gettempdir()])
    seen: set[int] = set()
    disks: list[DiskUsageInfo] = []
    for mount in mounts:
        try:
            st = os.stat(mount)
            if st.st_dev in seen:
                continue
            seen.add(st.st_dev)
            usage = shutil.disk_usage(mount)
            total_gb = round(usage.total / (1024**3), 2)
            free_gb = round(usage.free / (1024**3), 2)
            pct = round((usage.used / usage.total) * 100.0, 1) if usage.total else 0.0
            disks.append(DiskUsageInfo(mount=mount, total_gb=total_gb, free_gb=free_gb, percent_used=pct))
        except OSError:
            continue
    return tuple(disks)


def _parse_proc_meminfo(meminfo: str) -> tuple[float | None, float | None]:
    values: dict[str, int] = {}
    for line in meminfo.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        parts = v.strip().split()
        if parts and parts[0].isdigit():
            values[k] = int(parts[0])
    total = round(values["MemTotal"] / (1024**2), 2) if "MemTotal" in values else None
    avail = round(values["MemAvailable"] / (1024**2), 2) if "MemAvailable" in values else None
    return total, avail


def _memory_snapshot() -> tuple[float | None, float | None]:
    if sys.platform != "linux":
        return _windows_memory_snapshot()
    try:
        return _parse_proc_meminfo(Path("/proc/meminfo").read_text("utf-8", "replace"))
    except OSError:
        return None, None


def _windows_memory_snapshot() -> tuple[float | None, float | None]:
    if sys.platform != "win32":
        return None, None
    try:
        import ctypes

        class MemoryStatusEx(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = MemoryStatusEx()
        stat.dwLength = ctypes.sizeof(MemoryStatusEx)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))  # type: ignore[attr-defined]
        return round(stat.ullTotalPhys / (1024**3), 2), round(stat.ullAvailPhys / (1024**3), 2)
    except (AttributeError, OSError):
        return None, None


def _uptime_seconds() -> float | None:
    if sys.platform == "linux":
        try:
            first = Path("/proc/uptime").read_text("utf-8").split()[0]
            return round(float(first), 1)
        except (OSError, ValueError, IndexError):
            return None
    if sys.platform == "win32":
        try:
            import ctypes

            ms = ctypes.windll.kernel32.GetTickCount64()  # type: ignore[attr-defined]
            return round(ms / 1000.0, 1)
        except (AttributeError, OSError):
            return None
    return None


def _failed_services_linux() -> tuple[str, ...]:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return ()
    proc = _run_readonly([systemctl, "--failed", "--no-legend", "--no-pager", "--plain"])
    if not proc or proc.returncode != 0:
        return ()
    names = [line.split()[0] for line in proc.stdout.splitlines() if line.strip()]
    return tuple(names[:50])


def collect_system_snapshot() -> SystemSnapshot:
    """Gather a read-only system health snapshot without modifying anything."""
    priv = inspect_privileges()
    mem_total, mem_avail = _memory_snapshot()
    failed = _failed_services_linux() if sys.platform == "linux" else ()
    return SystemSnapshot(
        hostname=clean_text(socket.gethostname(), 80),
        os_name=platform.system(),
        os_version=clean_text(platform.platform(), 160),
        kernel=clean_text(platform.release(), 80),
        architecture=platform.machine(),
        cpu_count=os.cpu_count() or 0,
        memory_total_gb=mem_total,
        memory_available_gb=mem_avail,
        uptime_seconds=_uptime_seconds(),
        privilege_level=priv.level,
        privilege_groups=priv.groups[:20],
        disks=_disk_snapshot(),
        failed_services=failed,
        collected_at=datetime.now(tz=UTC).isoformat(),
    )


def discover_installed_software() -> list[SoftwareItem]:
    """Discover installed programs and services (read-only) along with known log folders."""
    if sys.platform == "win32":
        return _discover_windows_software()
    return _discover_linux_software()


def _discover_linux_services() -> list[SoftwareItem]:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return []
    proc = _run_readonly([systemctl, "list-units", "--type=service", "--no-legend", "--no-pager", "--plain"])
    if not proc or proc.returncode != 0:
        return []
    items: list[SoftwareItem] = []
    for line in proc.stdout.splitlines()[:80]:
        parts = line.split()
        if len(parts) >= 4:
            items.append(SoftwareItem(name=parts[0], kind="service", status=parts[3]))
    return items


def _discover_linux_packages() -> list[SoftwareItem]:
    dpkg = shutil.which("dpkg-query")
    if not dpkg:
        return []
    proc = _run_readonly([dpkg, "-W", "-f=${Package}\t${Version}\n"])
    if not proc or proc.returncode != 0:
        return []
    items: list[SoftwareItem] = []
    for line in proc.stdout.splitlines()[:120]:
        pkg, _, ver = line.partition("\t")
        if pkg:
            items.append(SoftwareItem(name=pkg, version=ver, kind="package", status="installed"))
    return items


def _discover_linux_software() -> list[SoftwareItem]:
    return [*_discover_linux_services(), *_discover_linux_packages()]


def _discover_windows_software() -> list[SoftwareItem]:
    items: list[SoftwareItem] = []
    if sys.platform != "win32":
        return items
    import winreg

    roots = (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    )
    seen: set[str] = set()
    for hive, subkey in roots:
        _read_uninstall_hive(winreg, hive, subkey, seen, items)
    return items[:200]


def _read_uninstall_hive(
    winreg: object,
    hive: int,
    subkey: str,
    seen: set[str],
    items: list[SoftwareItem],
) -> None:
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:  # type: ignore[attr-defined]
            count = winreg.QueryInfoKey(key)[0]  # type: ignore[attr-defined]
            for idx in range(min(count, 400)):
                try:
                    name = winreg.EnumKey(key, idx)  # type: ignore[attr-defined]
                    with winreg.OpenKey(key, name, 0, winreg.KEY_READ) as app_key:  # type: ignore[attr-defined]
                        display = str(winreg.QueryValueEx(app_key, "DisplayName")[0]).strip()  # type: ignore[attr-defined]
                        if not display or display.lower() in seen:
                            continue
                        seen.add(display.lower())
                        try:
                            ver = str(winreg.QueryValueEx(app_key, "DisplayVersion")[0]).strip()  # type: ignore[attr-defined]
                        except OSError:
                            ver = ""
                        items.append(
                            SoftwareItem(name=display, version=ver, kind="application", status="installed")
                        )
                except OSError:
                    continue
    except OSError:
        return


def _collect_linux_journal(hours: int) -> tuple[list[IngestedLog], list[AccessGap]]:
    journalctl = shutil.which("journalctl")
    if not journalctl:
        return [], []
    since_ts = (datetime.now(tz=UTC) - timedelta(hours=_sanitize_hours(hours))).strftime("%Y-%m-%d %H:%M:%S")
    proc = _run_readonly(
        [
            journalctl,
            "--no-pager",
            "--utc",
            f"--since={since_ts}",
            "-n",
            "4000",
            "-o",
            "json",
        ],
        timeout=20,
    )
    if not proc:
        return [], []
    if proc.returncode != 0 and not proc.stdout.strip():
        return [], [
            AccessGap(
                target="systemd-journal",
                reason=clean_text(proc.stderr.strip() or "Could not query systemd journal.", 200),
                least_privilege_hint=least_privilege_hint("systemd-journal"),
                category="system",
            )
        ]
    if not proc.stdout.strip():
        return [], []
    ingested = ingest_raw_text(
        proc.stdout,
        name="systemd-journal",
        origin="journalctl",
        kind="journal",
        software="systemd",
    )
    return [ingested], []


def _collect_linux_app_dir(
    folder: Path,
    remaining: int,
    logs: list[IngestedLog],
    gaps: list[AccessGap],
) -> int:
    if not folder.exists() or remaining <= 0:
        return 0
    try:
        entries = sorted(folder.rglob("*.log"))
    except PermissionError:
        gaps.append(
            AccessGap(
                target=redact_text(str(folder)),
                reason="Permission denied listing application log directory.",
                least_privilege_hint=least_privilege_hint(str(folder)),
                category="application",
            )
        )
        return 0
    added = 0
    for file_path in entries:
        if added >= remaining:
            break
        if file_path.is_symlink() or not file_path.is_file():
            continue
        added += 1
        got, got_gaps = ingest_file(file_path, kind="application", software=file_path.parent.name)
        logs.extend(got)
        gaps.extend(got_gaps)
    return added


def _collect_linux_files() -> tuple[list[IngestedLog], list[AccessGap]]:
    logs: list[IngestedLog] = []
    gaps: list[AccessGap] = []
    for candidate in _LINUX_SYSTEM_LOGS:
        path = Path(candidate)
        if not path.exists():
            continue
        got, got_gaps = ingest_file(path, kind="system", software=path.stem)
        logs.extend(got)
        gaps.extend(got_gaps)

    app_dirs = [Path(d) for d in _LINUX_APP_LOG_DIRS]
    home = Path.home()
    app_dirs.extend(home / rel for rel in (".local/state", ".local/share", ".cache") if (home / rel).is_dir())

    collected = 0
    for folder in app_dirs:
        if collected >= _MAX_APP_LOG_FILES:
            break
        collected += _collect_linux_app_dir(folder, _MAX_APP_LOG_FILES - collected, logs, gaps)
    return logs, gaps


def _collect_windows_event_logs(hours: int) -> tuple[list[IngestedLog], list[AccessGap]]:
    wevtutil = shutil.which("wevtutil")
    if not wevtutil:
        return [], []
    logs: list[IngestedLog] = []
    gaps: list[AccessGap] = []
    ms = _sanitize_hours(hours) * 3_600_000
    xpath = f"*[System[TimeCreated[timediff(@SystemTime) <= {ms}]]]"
    for channel in _WINDOWS_EVENT_CHANNELS:
        proc = _run_readonly(
            [wevtutil, "qe", channel, "/q:" + xpath, "/c:1500", "/rd:true", "/f:xml"],
            timeout=20,
        )
        if not proc:
            continue
        if proc.returncode != 0:
            gaps.append(
                AccessGap(
                    target=f"Windows Event Log: {channel}",
                    reason=clean_text(
                        proc.stderr.strip() or "Access denied querying Event Log channel.", 200
                    ),
                    least_privilege_hint=least_privilege_hint(channel),
                    category="system",
                )
            )
            continue
        if proc.stdout.strip():
            logs.append(
                ingest_raw_text(
                    proc.stdout,
                    name=f"EventLog-{channel}.xml",
                    origin=f"wevtutil:{channel}",
                    kind="eventlog",
                    software=f"Windows {channel}",
                )
            )
    return logs, gaps


def _collect_windows_folder_logs(
    folder: Path,
    remaining: int,
    logs: list[IngestedLog],
    gaps: list[AccessGap],
) -> int:
    added = 0
    try:
        candidates = sorted(folder.glob("*.log"))[:5]
    except PermissionError:
        gaps.append(
            AccessGap(
                target=redact_text(str(folder)),
                reason="Permission denied reading Windows application log folder.",
                least_privilege_hint=least_privilege_hint(str(folder)),
                category="application",
            )
        )
        return 0
    for log_file in candidates:
        if added >= remaining:
            break
        if log_file.is_symlink() or not log_file.is_file():
            continue
        added += 1
        got, got_gaps = ingest_file(log_file, kind="application", software=folder.name)
        logs.extend(got)
        gaps.extend(got_gaps)
    return added


def _collect_windows_app_logs() -> tuple[list[IngestedLog], list[AccessGap]]:
    logs: list[IngestedLog] = []
    gaps: list[AccessGap] = []
    roots = [
        Path(os.environ.get("LOCALAPPDATA", "")),
        Path(os.environ.get("APPDATA", "")),
        Path(os.environ.get("PROGRAMDATA", "")),
        Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "Logs",
    ]
    collected = 0
    for root in roots:
        if not str(root) or not root.is_dir():
            continue
        for folder in _iter_shallow_dirs(root, max_depth=2):
            if collected >= _MAX_APP_LOG_FILES:
                break
            collected += _collect_windows_folder_logs(folder, _MAX_APP_LOG_FILES - collected, logs, gaps)
    return logs, gaps


def _iter_shallow_dirs(root: Path, max_depth: int) -> list[Path]:
    found: list[Path] = []
    queue: list[tuple[Path, int]] = [(root, 0)]
    while queue and len(found) < 200:
        current, depth = queue.pop(0)
        found.append(current)
        if depth >= max_depth:
            continue
        try:
            for child in sorted(current.iterdir()):
                if child.is_dir() and not child.is_symlink():
                    queue.append((child, depth + 1))
        except PermissionError:
            continue
    return found


def collect_live_system(
    hours: int = 24,
) -> tuple[SystemSnapshot, list[SoftwareItem], list[IngestedLog], list[AccessGap]]:
    """Run a full least-privilege, read-only live scan of the local Windows or Linux host."""
    with log.step("discovery", f"Live system scan (last {hours}h)"):
        snapshot = collect_system_snapshot()
        software = discover_installed_software()
        if sys.platform == "win32":
            ev_logs, ev_gaps = _collect_windows_event_logs(hours)
            app_logs, app_gaps = _collect_windows_app_logs()
            return snapshot, software, [*ev_logs, *app_logs], [*ev_gaps, *app_gaps]
        j_logs, j_gaps = _collect_linux_journal(hours)
        f_logs, f_gaps = _collect_linux_files()
        return snapshot, software, [*j_logs, *f_logs], [*j_gaps, *f_gaps]
