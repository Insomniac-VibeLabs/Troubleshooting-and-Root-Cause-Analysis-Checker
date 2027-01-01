# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Portable path resolution for both source checkouts and single-file executables."""

from __future__ import annotations

import os
import sys
from pathlib import Path

FROZEN = bool(getattr(sys, "frozen", False))
REPO = Path(__file__).resolve().parents[2]
FOLDER = "TARCAC data"
KINDS = {
    "sessions": ("sessions",),
    "agents": ("agents",),
    "settings": ("settings.json", "appearance.json", "models.json", "local_model.json"),
}


def program_dir() -> Path | None:
    """Directory holding the portable executable, or None when running from source."""
    return Path(sys.executable).resolve().parent if FROZEN else None


def profile_dir() -> Path:
    """Fallback per-user data directory when beside-executable storage is unavailable."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local"))
        return base / "TARCAC"
    if sys.platform == "darwin":
        return Path.home() / "Library/Application Support/TARCAC"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "tarcac"


def find_folder() -> tuple[Path, str]:
    """Return the active TARCAC data folder and why it was chosen, without creating it."""
    if override := os.environ.get("TARCAC_HOME"):
        return Path(override), "set"
    program = program_dir()
    if program:
        return program / FOLDER, "beside"
    return profile_dir(), "profile"


def user_dir() -> Path:
    """Ensure and return the user-writable TARCAC data directory (mode 0700)."""
    base, why = find_folder()
    try:
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError:
        if why != "beside":
            raise
        base = profile_dir()
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
    return base


def bundle_dir() -> Path:
    """Directory containing bundled assets (PyInstaller _MEIPASS or package root)."""
    return Path(sys._MEIPASS) if FROZEN else Path(__file__).resolve().parent  # type: ignore[attr-defined]  # skipcq: PYL-W0212


def llm_dir() -> Path:
    """Directory containing the optional tarcac-llm native library built from llm/."""
    if override := os.environ.get("TARCAC_LLM"):
        return Path(override)
    return bundle_dir() / "llm" if FROZEN else REPO / "llm" / "build" / "bin"


def icons_dir() -> Path:
    """Directory containing TARCAC SVG icons."""
    return (
        bundle_dir() / "tarcac" / "data" / "icons"
        if FROZEN
        else Path(__file__).resolve().parent / "data" / "icons"
    )


def licenses_text() -> str:
    """Return TARCAC's license and third-party notices."""
    folder = bundle_dir() if FROZEN else REPO
    parts: list[str] = []
    for name in ("LICENSE", "NOTICE", *(("THIRD-PARTY.txt",) if FROZEN else ())):
        target = folder / name
        if target.is_file():
            parts.append(target.read_text("utf-8"))
    return "\n\n".join(parts)


_PROTECTED_WRITE_DIRS = (
    "/etc",
    "/bin",
    "/sbin",
    "/usr",
    "/boot",
    "/proc",
    "/sys",
)


def sanitize_cli_path(raw_path: Path, *, allow_missing: bool = False, for_write: bool = False) -> Path:
    """Validate and canonicalize a local filesystem path before read/write operations.

    Rejects null bytes, explicit '..' path-traversal segments, symlink targets on write,
    and writes into protected OS directories. Uses Path.is_relative_to containment check.
    """
    raw_text = str(raw_path)
    if not raw_text or "\x00" in raw_text:
        raise ValueError("Path is empty or contains a null byte.")
    if ".." in raw_path.parts:
        raise ValueError("Path traversal ('..') segments are not permitted; supply a direct path.")
    if for_write and raw_path.is_symlink():
        raise ValueError("Refusing to write through a symbolic link.")
    resolved = raw_path.resolve()
    anchor = Path(resolved.anchor) if resolved.anchor else Path.cwd().resolve()
    if not resolved.is_relative_to(anchor):
        raise ValueError(f"Path '{resolved}' failed root containment validation.")
    if for_write:
        _check_not_protected_system_path(resolved)
    if not allow_missing and not resolved.exists():
        raise FileNotFoundError(f"Path does not exist: {resolved}")
    return resolved


def _check_not_protected_system_path(resolved: Path) -> None:
    if sys.platform == "win32":
        win_sys = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")).resolve()
        if resolved.is_relative_to(win_sys):
            raise ValueError(f"Refusing to write inside protected Windows directory: {win_sys}")
        return
    for protected in _PROTECTED_WRITE_DIRS:
        prot_path = Path(protected)
        if resolved == prot_path or resolved.is_relative_to(prot_path):
            raise ValueError(f"Refusing to write inside protected system directory: {protected}")
