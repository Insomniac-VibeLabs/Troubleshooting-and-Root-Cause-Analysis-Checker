# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Strictly read-only, opt-in live system inspection helpers for AI troubleshooting agents.

Security invariants:
- NEVER modifies files, registry keys, services, network settings, or system configuration.
- Every subprocess uses a fixed argument list with shell=False and a short timeout.
- User/AI-supplied service names are validated against a strict identifier allowlist.
- File reads are restricted to standard OS/application log directories, reject symlinks and
  sensitive filenames, enforce line/byte bounds, and pass through secret redaction.
- Every invocation is recorded in TARCAC's Diagnostic Log for full transparency.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tarcac import log
from tarcac.core.models import clean_text
from tarcac.core.redaction import redact_text

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
_SAFE_LOG_EXTS = frozenset(
    {".log", ".txt", ".wer", ".xml", ".json", ".jsonl", ".out", ".err", ".syslog", ".csv"}
)
_BLOCKED_NAMES = (
    "shadow",
    "passwd",
    "gshadow",
    "sam",
    "ntds",
    "credentials",
    "secret",
    "private",
    "id_rsa",
    "id_ed25519",
    ".env",
    "cookies",
    "login data",
    "vault",
    "keystore",
)
_CMD_TIMEOUT = 15
_DEFAULT_WIN_ROOT = r"C:\Windows"


def _run_ro(cmd: list[str], timeout: int = _CMD_TIMEOUT) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        out = proc.stdout.strip() or proc.stderr.strip()
        return proc.returncode, clean_text(redact_text(out), 6000, keep_newlines=True)
    except (OSError, subprocess.SubprocessError) as exc:
        return -1, clean_text(str(exc), 240)


def allowed_log_roots() -> tuple[Path, ...]:
    """Return the fixed read-only directories where AI is permitted to inspect log files."""
    if sys.platform == "win32":
        win_root = Path(os.environ.get("SYSTEMROOT", _DEFAULT_WIN_ROOT))
        raw = [
            win_root / "Logs",
            win_root / "Panther",
            Path(os.environ.get("PROGRAMDATA", "")),
            Path(os.environ.get("LOCALAPPDATA", "")),
            Path(os.environ.get("APPDATA", "")),
        ]
    else:
        home = Path.home()
        raw = [
            Path("/var/log"),
            home / ".local/state",
            home / ".local/share",
            home / ".cache",
        ]
    roots: list[Path] = []
    for candidate in raw:
        if str(candidate) and candidate.is_dir():
            try:
                roots.append(candidate.resolve())
            except OSError:
                continue
    return tuple(roots)


def _inspect_windows_dumps() -> tuple[list[dict[str, Any]], list[str]]:
    dumps: list[dict[str, Any]] = []
    notes: list[str] = []
    sysroot = Path(os.environ.get("SYSTEMROOT", _DEFAULT_WIN_ROOT))
    for target in (sysroot / "Minidump", sysroot / "LiveKernelReports"):
        if not target.is_dir():
            continue
        try:
            for item in sorted(target.glob("*.dmp"), key=lambda p: p.stat().st_mtime, reverse=True)[:15]:
                st = item.stat()
                dumps.append(
                    {
                        "file": item.name,
                        "folder": redact_text(str(target)),
                        "size_kb": round(st.st_size / 1024, 1),
                        "modified_utc": datetime.fromtimestamp(st.st_mtime, tz=UTC).isoformat(),
                    }
                )
        except PermissionError:
            notes.append(f"Permission denied listing {redact_text(str(target))}")
    mem_dmp = sysroot / "MEMORY.DMP"
    if mem_dmp.is_file():
        try:
            st = mem_dmp.stat()
            dumps.append(
                {
                    "file": "MEMORY.DMP",
                    "folder": redact_text(str(sysroot)),
                    "size_mb": round(st.st_size / (1024**2), 1),
                    "modified_utc": datetime.fromtimestamp(st.st_mtime, tz=UTC).isoformat(),
                }
            )
        except OSError:
            notes.append("MEMORY.DMP present but metadata could not be read.")
    return dumps, notes


def _inspect_linux_dumps() -> tuple[list[dict[str, Any]], list[str]]:
    dumps: list[dict[str, Any]] = []
    notes: list[str] = []
    crash_dir = Path("/var/crash")
    if crash_dir.is_dir():
        try:
            for item in sorted(crash_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)[:15]:
                st = item.stat()
                dumps.append(
                    {
                        "file": item.name,
                        "size_kb": round(st.st_size / 1024, 1),
                        "modified_utc": datetime.fromtimestamp(st.st_mtime, tz=UTC).isoformat(),
                    }
                )
        except PermissionError:
            notes.append("Permission denied listing /var/crash")
    coredumpctl = shutil.which("coredumpctl")
    if coredumpctl:
        rc, out = _run_ro([coredumpctl, "list", "--no-pager", "-n", "15"])
        if rc == 0 and out:
            notes.append(f"coredumpctl:\n{out}")
    return dumps, notes


def inspect_crash_dumps() -> dict[str, Any]:
    """List crash dump and WER/coredump metadata (read-only; never executes dumps)."""
    log.note("live_inspect", "AI called inspect_crash_dumps (read-only)")
    dumps, notes = _inspect_windows_dumps() if sys.platform == "win32" else _inspect_linux_dumps()
    return {"crash_dumps": dumps, "notes": notes}


def inspect_storage_health() -> dict[str, Any]:
    """Read-only physical disk, volume, and storage controller health summary."""
    log.note("live_inspect", "AI called inspect_storage_health (read-only)")
    if sys.platform == "win32":
        ps = shutil.which("powershell") or shutil.which("pwsh")
        if ps:
            script = (
                "Get-PhysicalDisk | Select-Object FriendlyName,MediaType,HealthStatus,"
                "OperationalStatus,Size | Format-Table -AutoSize"
            )
            rc, out = _run_ro([ps, "-NoProfile", "-NonInteractive", "-Command", script])
            return {"platform": "windows", "returncode": rc, "output": out}
        return {"platform": "windows", "error": "PowerShell not available for Get-PhysicalDisk."}
    lsblk = shutil.which("lsblk")
    if lsblk:
        rc, out = _run_ro([lsblk, "-o", "NAME,MODEL,SIZE,TYPE,FSTYPE,MOUNTPOINT"])
        return {"platform": "linux", "returncode": rc, "output": out}
    return {"platform": "linux", "error": "lsblk not available."}


def inspect_recent_changes() -> dict[str, Any]:
    """List recently installed OS updates/hotfixes or package changes (read-only)."""
    log.note("live_inspect", "AI called inspect_recent_changes (read-only)")
    if sys.platform == "win32":
        ps = shutil.which("powershell") or shutil.which("pwsh")
        if ps:
            script = (
                "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15 "
                "HotFixID,Description,InstalledOn | Format-Table -AutoSize"
            )
            rc, out = _run_ro([ps, "-NoProfile", "-NonInteractive", "-Command", script])
            return {"platform": "windows", "recent_hotfixes": out, "returncode": rc}
        return {"platform": "windows", "error": "PowerShell not available."}
    dpkg_log = Path("/var/log/dpkg.log")
    if dpkg_log.is_file():
        try:
            lines = dpkg_log.read_text("utf-8", "replace").splitlines()
            changes = [ln for ln in lines if any(k in ln for k in (" install ", " upgrade ", " remove "))]
            return {"platform": "linux", "source": "/var/log/dpkg.log", "recent_changes": changes[-30:]}
        except PermissionError:
            return {"platform": "linux", "error": "Permission denied reading /var/log/dpkg.log"}
    return {"platform": "linux", "recent_changes": []}


def _inspect_windows_drivers_or_service(clean_name: str) -> dict[str, Any]:
    if clean_name:
        sc = shutil.which("sc")
        if not sc:
            return {"error": "sc.exe not found."}
        rc_q, out_q = _run_ro([sc, "queryex", clean_name])
        rc_c, out_c = _run_ro([sc, "qc", clean_name])
        return {"service": clean_name, "query_rc": rc_q, "query": out_q, "config_rc": rc_c, "config": out_c}
    dq = shutil.which("driverquery")
    if not dq:
        return {"error": "driverquery not found."}
    rc, out = _run_ro([dq, "/v", "/fo", "csv"])
    return {"platform": "windows", "returncode": rc, "drivers_sample": out.splitlines()[:60]}


def _inspect_linux_drivers_or_service(clean_name: str) -> dict[str, Any]:
    if clean_name:
        systemctl = shutil.which("systemctl")
        if not systemctl:
            return {"error": "systemctl not found."}
        rc, out = _run_ro([systemctl, "status", "--no-pager", "-n", "25", clean_name])
        return {"service": clean_name, "returncode": rc, "status": out}
    lsmod = shutil.which("lsmod")
    if not lsmod:
        return {"error": "lsmod not found."}
    rc, out = _run_ro([lsmod])
    return {"platform": "linux", "returncode": rc, "modules_sample": out.splitlines()[:60]}


def inspect_drivers_or_service(name: str = "") -> dict[str, Any]:
    """Inspect loaded drivers/modules or read-only status of a specific named service."""
    clean_name = name.strip()
    log.note("live_inspect", f"AI called inspect_drivers_or_service(name={clean_name or 'all'})")
    if clean_name and not _SAFE_NAME_RE.fullmatch(clean_name):
        return {"error": "Invalid service/driver name. Only alphanumeric, '.', '_', '-', '@' allowed."}
    if sys.platform == "win32":
        return _inspect_windows_drivers_or_service(clean_name)
    return _inspect_linux_drivers_or_service(clean_name)


def inspect_network_state() -> dict[str, Any]:
    """Read-only network interface, DNS, and listening port summary."""
    log.note("live_inspect", "AI called inspect_network_state (read-only)")
    if sys.platform == "win32":
        ipcfg = shutil.which("ipconfig")
        if ipcfg:
            rc, out = _run_ro([ipcfg, "/all"])
            return {"platform": "windows", "returncode": rc, "output": out}
        return {"error": "ipconfig not found."}
    results: dict[str, Any] = {"platform": "linux"}
    ip_bin = shutil.which("ip")
    if ip_bin:
        _, results["interfaces"] = _run_ro([ip_bin, "-brief", "addr"])
    ss_bin = shutil.which("ss")
    if ss_bin:
        _, results["listening"] = _run_ro([ss_bin, "-tuln"])
    return results


def _validate_allowed_log_path(path_str: str) -> tuple[Path | None, str]:
    if not path_str or len(path_str) > 300:
        return None, "Invalid path."
    candidate = Path(path_str)
    if candidate.is_symlink():
        return None, "Refused to read symbolic link."
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return None, "File does not exist or cannot be accessed."
    low_name = resolved.name.lower()
    if (
        not resolved.is_file()
        or resolved.suffix.lower() not in _SAFE_LOG_EXTS
        or any(bad in low_name for bad in _BLOCKED_NAMES)
    ):
        return None, "File type or name is outside the read-only log allowlist."
    if not any(resolved.is_relative_to(root) for root in allowed_log_roots()):
        return None, "Path is outside TARCAC's allowlisted OS/application log directories."
    return resolved, ""


def read_allowed_log_file(path_str: str, tail_lines: int = 80) -> dict[str, Any]:
    """Read the tail of a log file strictly inside allowlisted OS/app log directories."""
    log.note("live_inspect", "AI called read_allowed_log_file (read-only)")
    resolved, err = _validate_allowed_log_path(path_str)
    if resolved is None:
        return {"error": err}
    cap = max(1, min(tail_lines, 150))
    try:
        data = resolved.read_bytes()[-512_000:]
    except PermissionError:
        return {"error": "Permission denied reading file."}
    except OSError as exc:
        return {"error": f"Could not read file: {exc.strerror or type(exc).__name__}"}
    lines = data.decode("utf-8", "replace").splitlines()[-cap:]
    safe_lines = [clean_text(redact_text(line), 400) for line in lines]
    return {"file": resolved.name, "lines_returned": len(safe_lines), "lines": safe_lines}
