# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Structured in-memory diagnostic log and AI/dev error report builder for TARCAC.

Everything TARCAC does, how long it took, and any errors are recorded in memory only.
Nothing is written to disk or sent over the network unless the user explicitly copies
or saves a diagnostic report. Secrets, tokens, and user home directories are redacted.
"""

from __future__ import annotations

import itertools
import os
import platform
import sys
import threading
import time
from collections import deque
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from types import TracebackType

from tarcac import __version__, paths
from tarcac.core.models import clean_text
from tarcac.core.redaction import redact_text

LIMIT = 5000
_LONGEST = 800
_FRAMES = 8
_SHORTEST_SECRET = 6


@dataclass(frozen=True)
class Entry:
    """One diagnostic log entry."""

    number: int
    when: float
    area: str
    text: str
    problem: bool = False
    seconds: float | None = None
    detail: str = ""

    def line(self) -> str:
        """Format as a single log line."""
        moment = time.localtime(self.when)
        clock = f"{time.strftime('%H:%M:%S', moment)}.{int(self.when % 1 * 1000):03}"
        took = f"  [{took_text(self.seconds)}]" if self.seconds is not None else ""
        mark = "PROBLEM" if self.problem else "-"
        return f"{self.number:>5}  {clock}  {mark:<7}  {self.area:<11}  {self.text}{took}"


class Explained(Exception):
    """An application error with a clear user-facing message and optional redacted log text."""

    expected: bool = False

    def __init__(self, message: str = "", logged: str | None = None, hint: str = ""):
        super().__init__(message)
        self.logged = message if logged is None else logged
        self.hint = hint


_lock = threading.Lock()
_entries: deque[Entry] = deque(maxlen=LIMIT)
_secrets: set[str] = set()
_numbers = itertools.count(1)
_error_listeners: list[object] = []


def took_text(seconds: float | None) -> str:
    if seconds is None:
        return ""
    return f"{seconds:.2f} s" if seconds < 100 else f"{seconds:,.0f} s"


def hide(secret: str) -> None:
    """Register an explicit runtime secret so it never appears in diagnostic output."""
    if len(secret) >= _SHORTEST_SECRET:
        with _lock:
            _secrets.add(secret)


def _clean(text: str, limit: int = _LONGEST, *, keep_newlines: bool = False) -> str:
    with _lock:
        secrets = sorted(_secrets, key=len, reverse=True)
    for secret in secrets:
        text = text.replace(secret, "[hidden]")
    redacted = redact_text(text)
    return clean_text(redacted.replace("\t", " "), limit, keep_newlines=keep_newlines)


def _add(area: str, text: str, bad: bool, seconds: float | None, detail: str = "") -> Entry:
    cleaned = _clean(text)
    cleaned_detail = _clean(detail, limit=4000, keep_newlines=True) if detail else ""
    with _lock:
        number = next(_numbers)  # skipcq: PTC-W0063
        entry = Entry(number, time.time(), area, cleaned, bad, seconds, cleaned_detail)
        _entries.append(entry)
        return entry


def note(area: str, text: str, seconds: float | None = None) -> Entry:
    return _add(area, text, False, seconds)


def problem(area: str, text: str, seconds: float | None = None, detail: str = "") -> Entry:
    return _add(area, text, True, seconds, detail=detail)


def failed(area: str, what: str, exc: BaseException, seconds: float | None = None) -> Entry | None:
    """Record an exception once in the diagnostic log with sanitized location frames."""
    if getattr(exc, "in_log", False):
        return None
    detail = "\n".join(where(exc.__traceback__))
    entry = _add(
        area,
        f"{what}: {reason(exc)}",
        not getattr(exc, "expected", False),
        seconds,
        detail=detail,
    )
    with suppress(AttributeError):
        exc.in_log = True  # type: ignore[attr-defined]
    return entry


@contextmanager
def step(area: str, what: str) -> Iterator[None]:
    """Log step start, completion duration, and any failure."""
    note(area, f"{what}: started")
    begin = time.monotonic()
    try:
        yield
    except Exception as exc:
        failed(area, what, exc, time.monotonic() - begin)
        raise
    else:
        note(area, f"{what}: done", time.monotonic() - begin)


def reason(exc: BaseException) -> str:
    """Summarize an exception safely without leaking unredacted file contents."""
    if isinstance(exc, Explained):
        said = exc.logged or type(exc).__name__
        cause = exc.__cause__
        return f"{said} (cause: {reason(cause)})" if cause and cause is not exc else said
    told = type(exc).__name__
    if isinstance(exc, OSError) and exc.errno is not None:
        number = getattr(exc, "winerror", None) or exc.errno
        told += f" {number}, {os.strerror(exc.errno)}"
    elif str(exc):
        told += f": {_clean(str(exc), limit=220)}"
    places = where(exc.__traceback__)
    return f"{told} at {' > '.join(places)}" if places else told


def where(trace: TracebackType | None) -> list[str]:
    """Extract compact relative file:line stack frames."""
    found: deque[str] = deque(maxlen=_FRAMES)
    while trace:
        parts = trace.tb_frame.f_code.co_filename.replace("\\", "/").split("/")
        found.append(f"{'/'.join(parts[-2:])}:{trace.tb_lineno}")
        trace = trace.tb_next
    return list(found)


def catch_everything() -> None:
    """Install top-level exception hooks so GUI/background errors are always logged."""
    before, before_in_threads = sys.excepthook, threading.excepthook

    def unhandled(kind: type[BaseException], exc: BaseException, trace: TracebackType | None) -> None:
        failed("TARCAC", "Unexpected error", exc)
        if sys.stderr:
            before(kind, exc, trace)

    def in_thread(args: threading.ExceptHookArgs) -> None:
        if args.exc_value:
            failed("TARCAC", "Unexpected background error", args.exc_value)
        if sys.stderr:
            before_in_threads(args)

    sys.excepthook, threading.excepthook = unhandled, in_thread


def entries(after: int = 0) -> list[Entry]:
    with _lock:
        if not _entries or _entries[-1].number <= after:
            return []
        return [entry for entry in _entries if entry.number > after]


def clear() -> None:
    with _lock:
        _entries.clear()


def about() -> list[str]:
    """Environment facts helpful for troubleshooting TARCAC itself."""
    built = "packaged" if paths.FROZEN else "from source"
    return [
        f"TARCAC {__version__}, {built}",
        f"System: {platform.platform()}, {platform.machine()}, {os.cpu_count()} CPUs",
        f"Python: {platform.python_version()}",
    ]


def written(more: Sequence[str] = ()) -> str:
    """Render the full diagnostic log as plain text for copying or saving."""
    kept = entries()
    head = [
        "TARCAC Diagnostic Log",
        time.strftime("Written %Y-%m-%d %H:%M:%S, UTC%z"),
        *about(),
        *(_clean(line) for line in more if line),
    ]
    if kept and kept[0].number > 1:
        head.append(f"{kept[0].number - 1:,} earlier entries were trimmed")
    return "\n".join([*head, "", *(entry.line() for entry in kept), ""])


def format_ai_bug_report(
    title: str,
    user_message: str,
    exc: BaseException | None = None,
    *,
    extra_context: Sequence[str] = (),
    tail_entries: int = 40,
) -> str:
    """Format a structured, redacted Markdown error report ready to paste into AI or GitHub Issues."""
    lines = [
        f"## TARCAC Error Report: {_clean(title, 160)}",
        "",
        "### What Happened",
        _clean(user_message, 1000, keep_newlines=True),
        "",
        "### Environment",
        *(f"- {item}" for item in about()),
        *(f"- {_clean(item, 240)}" for item in extra_context if item),
    ]
    if exc is not None:
        lines.extend(["", "### Error Details", f"- Exception: `{reason(exc)}`"])
        frames = where(exc.__traceback__)
        if frames:
            lines.append(f"- Stack frames: `{' -> '.join(frames)}`")
    recent = entries()[-tail_entries:]
    if recent:
        lines.extend(
            [
                "",
                f"### Recent Diagnostic Log (last {len(recent)} entries)",
                "```text",
                *(entry.line() for entry in recent),
                "```",
            ]
        )
    lines.append("")
    return "\n".join(lines)
