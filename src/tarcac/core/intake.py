# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Safe manual log file, folder, and archive ingestion with strict resource bounds.

Protects against path traversal (zip-slip), symlinks, decompression bombs, and huge files.
For files larger than MAX_BYTES_PER_FILE, reads the tail so the most recent errors are kept.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

from tarcac import log
from tarcac.core.models import AccessGap, LogEvent, LogSource
from tarcac.core.parsers import parse_json_array, parse_log_text
from tarcac.core.privilege import least_privilege_hint
from tarcac.core.redaction import redact_text
from tarcac.paths import sanitize_cli_path

MAX_BYTES_PER_FILE = 4 * 1024 * 1024  # 4 MiB tail read per log file
MAX_ARCHIVE_FILES = 150
MAX_ARCHIVE_TOTAL_BYTES = 32 * 1024 * 1024  # 32 MiB uncompressed ceiling
MAX_FOLDER_FILES = 200

LOG_EXTENSIONS = frozenset(
    {
        ".log",
        ".txt",
        ".out",
        ".err",
        ".syslog",
        ".json",
        ".jsonl",
        ".ndjson",
        ".xml",
        ".csv",
        ".trace",
        ".crash",
        ".dmp",
    }
)
ARCHIVE_EXTENSIONS = frozenset({".zip", ".tar", ".tgz", ".gz"})


@dataclass
class IngestedLog:
    """One parsed log source and its raw lines for search/chunk inspection."""

    source: LogSource
    events: list[LogEvent]
    raw_lines: list[str]


def make_source_id(origin: str) -> str:
    return hashlib.sha256(origin.encode("utf-8", "replace")).hexdigest()[:12]


def _is_safe_member_name(name: str) -> bool:
    if not name or name.startswith(("/", "\\")):
        return False
    parts = Path(name.replace("\\", "/")).parts
    return ".." not in parts


def read_tail_bytes(path: Path, max_bytes: int = MAX_BYTES_PER_FILE) -> tuple[bytes, int, bool]:
    """Read up to ``max_bytes`` from the end of ``path`` without loading a giant file."""
    safe_path = sanitize_cli_path(path)
    size = safe_path.stat().st_size
    if size <= max_bytes:
        return safe_path.read_bytes(), size, False
    with safe_path.open("rb") as handle:
        handle.seek(size - max_bytes)
        data = handle.read(max_bytes)
    newline = data.find(b"\n")
    if 0 < newline < 4096:
        data = data[newline + 1 :]
    return data, size, True


def _decode_bytes(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    return data.decode("utf-8", "replace")


def _ingest_text(
    text: str,
    *,
    name: str,
    origin: str,
    kind: str,
    software: str,
    bytes_read: int,
    total_bytes: int,
    truncated: bool,
    naive_tz: object = None,
) -> IngestedLog:
    from datetime import tzinfo

    tz = naive_tz if isinstance(naive_tz, tzinfo) else None
    source_id = make_source_id(f"{kind}:{origin}")
    events: list[LogEvent] = []
    stripped = text.lstrip()
    if stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
            events = parse_json_array(loaded, source_id, name, default_program=software or name, naive_tz=tz)
        except ValueError:
            events = []
    if not events:
        events = parse_log_text(text, source_id, name, default_program=software or name, naive_tz=tz)

    errors = sum(1 for e in events if e.severity.rank >= 3)
    warnings = sum(1 for e in events if e.severity.rank == 2)
    source = LogSource(
        source_id=source_id,
        name=name,
        kind=kind,
        origin=redact_text(origin),
        software=software,
        bytes_read=bytes_read,
        total_bytes=total_bytes,
        truncated=truncated,
        event_count=len(events),
        error_count=errors,
        warning_count=warnings,
    )
    return IngestedLog(source=source, events=events, raw_lines=text.splitlines())


def reparse_ingested(item: IngestedLog, naive_tz: object) -> IngestedLog:
    """Re-parse an already ingested log using a different assumed local timezone for naive timestamps."""
    text = "\n".join(item.raw_lines)
    reparsed = _ingest_text(
        text,
        name=item.source.name,
        origin=item.source.origin,
        kind=item.source.kind,
        software=item.source.software,
        bytes_read=item.source.bytes_read,
        total_bytes=item.source.total_bytes,
        truncated=item.source.truncated,
        naive_tz=naive_tz,
    )
    # Keep the exact original source_id so existing references stay stable
    updated_source = LogSource(
        source_id=item.source.source_id,
        name=reparsed.source.name,
        kind=reparsed.source.kind,
        origin=item.source.origin,
        software=reparsed.source.software,
        bytes_read=reparsed.source.bytes_read,
        total_bytes=reparsed.source.total_bytes,
        truncated=reparsed.source.truncated,
        event_count=reparsed.source.event_count,
        error_count=reparsed.source.error_count,
        warning_count=reparsed.source.warning_count,
    )
    rebound_events = [
        LogEvent(
            source_id=item.source.source_id,
            source_name=e.source_name,
            line_number=e.line_number,
            timestamp=e.timestamp,
            severity=e.severity,
            program=e.program,
            message=e.message,
            event_id=e.event_id,
            raw_excerpt=e.raw_excerpt,
            tz_origin=e.tz_origin,
        )
        for e in reparsed.events
    ]
    return IngestedLog(source=updated_source, events=rebound_events, raw_lines=item.raw_lines)


def _ingest_plain_file(
    path: Path,
    *,
    kind: str,
    software: str,
) -> tuple[list[IngestedLog], list[AccessGap]]:
    try:
        data, total, truncated = read_tail_bytes(path)
    except PermissionError:
        return [], [
            AccessGap(
                target=redact_text(str(path)),
                reason="Permission denied while reading file.",
                least_privilege_hint=least_privilege_hint(str(path)),
                category=kind,
            )
        ]
    except (OSError, ValueError) as exc:
        log.failed("intake", f"Reading {path.name}", exc)
        return [], []
    if b"\x00" in data[:1024] and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return [], []
    ingested = _ingest_text(
        _decode_bytes(data),
        name=path.name,
        origin=str(path),
        kind=kind,
        software=software,
        bytes_read=len(data),
        total_bytes=total,
        truncated=truncated,
    )
    return [ingested], []


def ingest_file(
    path: Path,
    *,
    kind: str = "uploaded",
    software: str = "",
) -> tuple[list[IngestedLog], list[AccessGap]]:
    """Ingest a single log file or supported archive safely."""
    if path.is_symlink():
        return [], [
            AccessGap(
                target=redact_text(str(path)),
                reason="Skipped symbolic link for safety.",
                least_privilege_hint="Pass the target log file directly instead of a symlink.",
                category=kind,
            )
        ]
    suffix = path.suffix.lower()
    if suffix == ".zip":
        return _ingest_zip(path, kind=kind)
    if suffix in (".tar", ".tgz") or path.name.lower().endswith(".tar.gz"):
        return _ingest_tar(path, kind=kind)
    if suffix == ".gz":
        return _ingest_gzip(path, kind=kind, software=software)
    return _ingest_plain_file(path, kind=kind, software=software)


def _ingest_gzip(
    path: Path,
    *,
    kind: str,
    software: str,
) -> tuple[list[IngestedLog], list[AccessGap]]:
    try:
        safe_path = sanitize_cli_path(path)
        with gzip.open(safe_path, "rb") as gz:
            data = gz.read(MAX_BYTES_PER_FILE + 1)
    except PermissionError:
        return [], [
            AccessGap(
                target=redact_text(str(path)),
                reason="Permission denied while reading gzip log.",
                least_privilege_hint=least_privilege_hint(str(path)),
                category=kind,
            )
        ]
    except (OSError, ValueError) as exc:
        log.failed("intake", f"Reading gzip {path.name}", exc)
        return [], []
    truncated = len(data) > MAX_BYTES_PER_FILE
    if truncated:
        data = data[:MAX_BYTES_PER_FILE]
    ingested = _ingest_text(
        _decode_bytes(data),
        name=path.stem,
        origin=str(path),
        kind=kind,
        software=software,
        bytes_read=len(data),
        total_bytes=len(data),
        truncated=truncated,
    )
    return [ingested], []


def _ingest_zip(path: Path, *, kind: str) -> tuple[list[IngestedLog], list[AccessGap]]:
    results: list[IngestedLog] = []
    total_read = 0
    try:
        safe_path = sanitize_cli_path(path)
        with zipfile.ZipFile(safe_path) as archive:
            for info in archive.infolist():
                if info.is_dir() or not _is_safe_member_name(info.filename):
                    continue
                if len(results) >= MAX_ARCHIVE_FILES or total_read >= MAX_ARCHIVE_TOTAL_BYTES:
                    log.note("intake", f"Archive limit reached for {path.name}")
                    break
                with archive.open(info, "r") as member:
                    raw = member.read(MAX_BYTES_PER_FILE + 1)
                truncated = len(raw) > MAX_BYTES_PER_FILE
                if truncated:
                    raw = raw[:MAX_BYTES_PER_FILE]
                total_read += len(raw)
                if b"\x00" in raw[:1024] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                    continue
                results.append(
                    _ingest_text(
                        _decode_bytes(raw),
                        name=Path(info.filename).name,
                        origin=f"{path.name}!{info.filename}",
                        kind=kind,
                        software=Path(info.filename).parent.name,
                        bytes_read=len(raw),
                        total_bytes=info.file_size,
                        truncated=truncated,
                    )
                )
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        log.failed("intake", f"Opening zip archive {path.name}", exc)
        raise log.Explained(
            f"Could not open ZIP archive '{path.name}'.",
            f"Bad or unreadable ZIP archive ({type(exc).__name__})",
        ) from exc
    return results, []


def _read_tar_member(
    archive: tarfile.TarFile,
    member: tarfile.TarInfo,
    archive_name: str,
    kind: str,
) -> tuple[IngestedLog | None, int]:
    if not member.isfile() or member.issym() or member.islnk() or not _is_safe_member_name(member.name):
        return None, 0
    extracted = archive.extractfile(member)
    if extracted is None:
        return None, 0
    raw = extracted.read(MAX_BYTES_PER_FILE + 1)
    truncated = len(raw) > MAX_BYTES_PER_FILE
    if truncated:
        raw = raw[:MAX_BYTES_PER_FILE]
    if b"\x00" in raw[:1024] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return None, len(raw)
    ingested = _ingest_text(
        _decode_bytes(raw),
        name=Path(member.name).name,
        origin=f"{archive_name}!{member.name}",
        kind=kind,
        software=Path(member.name).parent.name,
        bytes_read=len(raw),
        total_bytes=member.size,
        truncated=truncated,
    )
    return ingested, len(raw)


def _ingest_tar(path: Path, *, kind: str) -> tuple[list[IngestedLog], list[AccessGap]]:
    results: list[IngestedLog] = []
    total_read = 0
    try:
        safe_path = sanitize_cli_path(path)
        with tarfile.open(safe_path, "r:*") as archive:
            for member in archive.getmembers():
                if len(results) >= MAX_ARCHIVE_FILES or total_read >= MAX_ARCHIVE_TOTAL_BYTES:
                    log.note("intake", f"Archive limit reached for {path.name}")
                    break
                ingested, nbytes = _read_tar_member(archive, member, path.name, kind)
                total_read += nbytes
                if ingested is not None:
                    results.append(ingested)
    except (OSError, ValueError, tarfile.TarError) as exc:
        log.failed("intake", f"Opening tar archive {path.name}", exc)
        raise log.Explained(
            f"Could not open tar archive '{path.name}'.",
            f"Bad or unreadable tar archive ({type(exc).__name__})",
        ) from exc
    return results, []


def _ingest_directory(
    target: Path,
    kind: str,
    remaining: int,
) -> tuple[list[IngestedLog], list[AccessGap], int]:
    ingested: list[IngestedLog] = []
    gaps: list[AccessGap] = []
    added = 0
    for candidate in sorted(target.rglob("*")):
        if added >= remaining:
            log.note("intake", f"Folder scan cap ({MAX_FOLDER_FILES} files) reached")
            break
        if candidate.is_symlink() or not candidate.is_file():
            continue
        ext = candidate.suffix.lower()
        if ext not in LOG_EXTENSIONS and ext not in ARCHIVE_EXTENSIONS:
            continue
        added += 1
        got, got_gaps = ingest_file(candidate, kind=kind, software=candidate.parent.name)
        ingested.extend(got)
        gaps.extend(got_gaps)
    return ingested, gaps, added


def ingest_paths(targets: list[Path], *, kind: str = "uploaded") -> tuple[list[IngestedLog], list[AccessGap]]:
    """Ingest any combination of log files, archives, and folders."""
    ingested: list[IngestedLog] = []
    gaps: list[AccessGap] = []
    files_seen = 0
    for target in targets:
        if target.is_file():
            got, got_gaps = ingest_file(target, kind=kind)
            ingested.extend(got)
            gaps.extend(got_gaps)
        elif target.is_dir():
            got, got_gaps, added = _ingest_directory(target, kind, MAX_FOLDER_FILES - files_seen)
            ingested.extend(got)
            gaps.extend(got_gaps)
            files_seen += added
        else:
            gaps.append(
                AccessGap(
                    target=redact_text(str(target)),
                    reason="Path does not exist or is not accessible.",
                    least_privilege_hint="Verify the path and read permissions.",
                    category=kind,
                )
            )
    return ingested, gaps


def ingest_raw_text(
    text: str,
    *,
    name: str,
    origin: str,
    kind: str,
    software: str = "",
) -> IngestedLog:
    """Ingest in-memory collected log text (e.g. from journalctl or wevtutil)."""
    raw_bytes = text.encode("utf-8", "replace")
    truncated = len(raw_bytes) > MAX_BYTES_PER_FILE
    if truncated:
        raw_bytes = raw_bytes[-MAX_BYTES_PER_FILE:]
        text = raw_bytes.decode("utf-8", "replace")
    return _ingest_text(
        text,
        name=name,
        origin=origin,
        kind=kind,
        software=software,
        bytes_read=len(raw_bytes),
        total_bytes=len(raw_bytes),
        truncated=truncated,
    )


def build_bundle_bytes(items: list[tuple[str, str]]) -> bytes:
    """Create an in-memory ZIP bundle of (archive_path, utf8_text) pairs."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_path, content in items:
            if _is_safe_member_name(rel_path):
                zf.writestr(rel_path, content.encode("utf-8", "replace"))
    return buf.getvalue()
