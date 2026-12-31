# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Least-privilege inspection and opt-in scoped read-only collection support.

TARCAC always starts unprivileged. It inspects what the current account can read,
records explicit AccessGap entries for protected logs, and explains the narrowest
read-only group or one-shot collection command needed to read them.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from tarcac import log, paths


@dataclass(frozen=True)
class PrivilegeStatus:
    """Current process privilege posture."""

    is_elevated: bool
    level: str  # "elevated", "log-reader", "standard"
    groups: tuple[str, ...]
    summary: str


def _linux_groups() -> tuple[str, ...]:
    try:
        import grp

        gids = set(os.getgroups())
        gids.add(os.getegid())
        names: list[str] = []
        for gid in sorted(gids):
            try:
                names.append(grp.getgrgid(gid).gr_name)
            except KeyError:
                continue
        return tuple(names)
    except (ImportError, OSError):
        return ()


def _windows_is_admin() -> bool:
    try:
        shell32 = ctypes.windll.shell32  # type: ignore[attr-defined]
        return bool(shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _windows_groups() -> tuple[str, ...]:
    whoami = shutil.which("whoami")
    if not whoami:
        return ()
    try:
        proc = subprocess.run(
            [whoami, "/groups", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ()
    groups: list[str] = []
    for line in proc.stdout.splitlines():
        first = line.split(",", 1)[0].strip().strip('"')
        if first:
            groups.append(first)
    return tuple(groups[:64])


def inspect_privileges() -> PrivilegeStatus:
    """Inspect current privileges without requesting elevation."""
    if sys.platform == "win32":
        elevated = _windows_is_admin()
        groups = _windows_groups()
        is_reader = any("event log readers" in g.lower() for g in groups)
        if elevated:
            return PrivilegeStatus(True, "elevated", groups, "Running with Administrator privileges")
        if is_reader:
            return PrivilegeStatus(
                False,
                "log-reader",
                groups,
                "Standard user in Event Log Readers group (least-privilege log access)",
            )
        return PrivilegeStatus(
            False,
            "standard",
            groups,
            "Standard user (least privilege). Protected system logs may require Event Log Readers or scoped read-only collection.",
        )

    geteuid = getattr(os, "geteuid", None)
    elevated = bool(geteuid is not None and geteuid() == 0)
    groups = _linux_groups()
    reader_groups = {"adm", "systemd-journal", "wheel"}
    matched = sorted(reader_groups.intersection(groups))
    if elevated:
        return PrivilegeStatus(True, "elevated", groups, "Running with root privileges")
    if matched:
        return PrivilegeStatus(
            False,
            "log-reader",
            groups,
            f"Standard user with read-only log group access ({', '.join(matched)})",
        )
    return PrivilegeStatus(
        False,
        "standard",
        groups,
        "Standard user (least privilege). Protected system logs may require membership in 'adm'/'systemd-journal' or scoped read-only collection.",
    )


def least_privilege_hint(target: str) -> str:
    """Return a concrete, least-privilege instruction for accessing a protected log."""
    if sys.platform == "win32":
        if "security" in target.lower():
            return (
                "Add this account to the built-in 'Event Log Readers' group (or run a one-shot "
                "read-only 'TARCAC.exe collect --out bundle.zip' as Administrator, then inspect unprivileged)."
            )
        return (
            "Grant read-only access via 'Event Log Readers' / folder read ACL, or run "
            "'TARCAC.exe collect --out bundle.zip' once as Administrator and load the bundle unprivileged."
        )
    return (
        "Add your user to 'adm' and 'systemd-journal' (read-only log groups), or run "
        "'sudo ./TARCAC-linux-x86_64 collect --out bundle.zip' once and open the bundle unprivileged."
    )


def build_scoped_collect_command(output_bundle: Path, hours: int = 24) -> list[str]:
    """Build the exact fixed argument vector for scoped read-only log collection."""
    safe_hours = max(1, min(hours, 720))
    base = [str(Path(sys.executable).resolve())] if paths.FROZEN else [sys.executable, "-m", "tarcac"]
    return [*base, "collect", "--read-only", "--hours", str(safe_hours), "--out", str(output_bundle)]


def run_scoped_privileged_collect(output_bundle: Path, hours: int = 24) -> Path:
    """Opt-in one-shot elevated read-only collector that hands a zip bundle back to the unprivileged GUI.

    Only ever invokes TARCAC's own read-only `collect` command with fixed arguments.
    """
    cmd = build_scoped_collect_command(output_bundle, hours=hours)
    output_bundle.parent.mkdir(parents=True, exist_ok=True)
    log.note("privilege", f"Starting opt-in scoped read-only collection (hours={hours})")
    if sys.platform == "win32":
        return _run_windows_elevated(cmd, output_bundle)
    return _run_linux_elevated(cmd, output_bundle)


def _run_windows_elevated(cmd: list[str], output_bundle: Path) -> Path:
    """Launch TARCAC's read-only collector via ShellExecuteExW 'runas' (no shell string interpolation)."""
    import subprocess as sp

    exe = cmd[0]
    params = sp.list2cmdline(cmd[1:])
    shell32 = ctypes.windll.shell32  # type: ignore[attr-defined]
    ret = shell32.ShellExecuteW(None, "runas", exe, params, str(output_bundle.parent), 0)
    if ret <= 32:
        raise log.Explained(
            "Elevated collection was canceled or could not start.",
            f"ShellExecuteW runas returned {ret}",
            hint="You can run 'TARCAC.exe collect --out bundle.zip' manually in an elevated prompt and upload the bundle.",
        )
    return output_bundle


def _run_linux_elevated(cmd: list[str], output_bundle: Path) -> Path:
    """Launch TARCAC's read-only collector via pkexec when available (strictly argument-vector, shell=False)."""
    pkexec = shutil.which("pkexec")
    if not pkexec:
        raise log.Explained(
            "No graphical elevation helper (pkexec) is installed on this system.",
            hint=f"Run in a terminal: sudo {' '.join(cmd)}",
        )
    proc = subprocess.run([pkexec, *cmd], capture_output=True, text=True, timeout=180, check=False)
    if proc.returncode != 0:
        raise log.Explained(
            "Scoped privileged collection did not complete.",
            f"pkexec exited with status {proc.returncode}",
            hint=f"You can also run manually: sudo {' '.join(cmd)}",
        )
    if not output_bundle.is_file():
        raise log.Explained("Scoped collection finished without writing an output bundle.")
    return output_bundle
