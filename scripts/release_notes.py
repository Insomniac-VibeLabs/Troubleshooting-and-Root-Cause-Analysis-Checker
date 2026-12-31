# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Generate release notes with SHA-256 checksums from CHANGELOG.md.

python scripts/release_notes.py dist/TARCAC.exe dist/TARCAC-linux-x86_64 notes.md
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

from tarcac import __version__

CHANGELOG = Path(__file__).resolve().parents[1] / "CHANGELOG.md"
REPOSITORY = "Insomniac-VibeLabs/Troubleshooting-and-Root-Cause-Analysis-Checker"


def changes(version: str, changelog: str) -> str:
    found = re.search(
        rf"^## {re.escape(version)} - .*?$(.*?)(?=^## |\Z)",
        changelog,
        re.MULTILINE | re.DOTALL,
    )
    if not found or not found[1].strip():
        raise SystemExit(f"CHANGELOG.md has no release section for '## {version} - <date>'")
    return found[1].strip()


def notes(version: str, changelog: str, win_sha: str, linux_sha: str) -> str:
    page = f"https://github.com/{REPOSITORY}"
    return f"""{changes(version, changelog)}

## Download

**Windows:** [TARCAC.exe]({page}/releases/download/v{version}/TARCAC.exe) — single portable file, runs unprivileged by default.

**Linux:** [TARCAC-linux-x86_64]({page}/releases/download/v{version}/TARCAC-linux-x86_64) — single portable file (`chmod +x TARCAC-linux-x86_64 && ./TARCAC-linux-x86_64`).

SHA-256 of `TARCAC.exe`: `{win_sha}`

SHA-256 of `TARCAC-linux-x86_64`: `{linux_sha}`

Verify build provenance: `gh attestation verify TARCAC.exe --repo {REPOSITORY}`
"""


def main() -> None:
    windows, linux, out = map(Path, sys.argv[1:])
    hashes = [hashlib.sha256(program.read_bytes()).hexdigest() for program in (windows, linux)]
    out.write_text(notes(__version__, CHANGELOG.read_text("utf-8"), *hashes), "utf-8")


if __name__ == "__main__":
    main()
