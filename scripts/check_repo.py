# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Repository checks enforced in CI (copyright headers, no stray binaries, changelog entries).

python scripts/check_repo.py                    check everything
python scripts/check_repo.py --fix              add missing copyright headers
python scripts/check_repo.py --changelog BASE   require CHANGELOG.md entry since commit BASE
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEADER = ("Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs", "SPDX-License-Identifier: MIT")
COMMENT = {
    ".py": "#",
    ".spec": "#",
    ".cpp": "//",
    ".yml": "#",
    ".yaml": "#",
    ".toml": "#",
    ".ps1": "#",
    ".sh": "#",
    ".properties": "#",
}
MAGIC = {
    b"MZ": "Windows binary",
    b"\x7fELF": "Linux binary",
    b"PK\x03\x04": "ZIP archive",
    b"\x1f\x8b": "gzip archive",
}


def git(*args: str) -> str:
    # skipcq: BAN-B607
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout


def tracked_files() -> list[Path]:
    listed = git("ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0")
    return [ROOT / name for name in listed if name and (ROOT / name).is_file()]


def check_headers(fix: bool) -> list[str]:
    problems: list[str] = []
    for path in tracked_files():
        mark = COMMENT.get(path.suffix)
        if not mark or path.name == "uv.lock":
            continue
        text = path.read_text("utf-8")
        if all(line in "\n".join(text.splitlines()[:5]) for line in HEADER):
            continue
        if not fix:
            problems.append(f"{path.relative_to(ROOT)}: missing copyright header (run with --fix)")
            continue
        first, rest = "", text
        if text.startswith("#!"):
            first, _, rest = text.partition("\n")
            first += "\n"
        block = "".join(f"{mark} {line}\n" for line in HEADER)
        path.write_text(first + block + ("\n" if rest.strip() else "") + rest, "utf-8")
    return problems


def check_no_binaries() -> list[str]:
    problems: list[str] = []
    for path in tracked_files():
        with path.open("rb") as handle:
            start = handle.read(8)
        for magic, kind in MAGIC.items():
            if start.startswith(magic):
                problems.append(
                    f"{path.relative_to(ROOT)}: looks like a {kind}; do not commit binaries/archives"
                )
    return problems


def check_changelog(base: str) -> list[str]:
    known = next((commit for commit in git("rev-list", "--all").split() if commit == base), None)
    if known is None:
        return [f"{base!r} is not a known commit SHA in this repository"]
    changed = git("diff", "--name-only", f"{known}...HEAD").split()
    if not changed or "CHANGELOG.md" in changed:
        return []
    return ["CHANGELOG.md has no entry for this pull request"]


def main() -> None:
    args = sys.argv[1:]
    if args[:1] == ["--changelog"]:
        problems = check_changelog(args[1])
    else:
        problems = check_headers("--fix" in args) + check_no_binaries()
    print("\n".join(problems) or "ok")
    sys.exit(bool(problems))


if __name__ == "__main__":
    main()
