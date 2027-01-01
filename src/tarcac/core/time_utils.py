# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Timezone normalization (UTC/Zulu vs machine-local) and incident time-window filtering."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, tzinfo

_OFFSET_RE = re.compile(r"^([+-])(\d{1,2})(?::?(\d{2}))?$")


def local_timezone() -> tzinfo:
    """Return the current machine's local timezone offset."""
    return datetime.now().astimezone().tzinfo or UTC


def local_offset_label(tz: tzinfo | None = None) -> str:
    """Human-readable offset label such as 'UTC-08:00' or 'UTC+00:00'."""
    active = tz or local_timezone()
    now = datetime.now(tz=active)
    offset = now.utcoffset() or timedelta(0)
    total_minutes = int(offset.total_seconds() // 60)
    sign = "+" if total_minutes >= 0 else "-"
    hours, minutes = divmod(abs(total_minutes), 60)
    return f"UTC{sign}{hours:02d}:{minutes:02d}"


def parse_timezone_spec(spec: str) -> tzinfo:
    """Parse 'local', 'UTC', 'Z', or an explicit offset like '-08:00' / '+02:00'."""
    cleaned = spec.strip()
    if not cleaned or cleaned.lower() == "local":
        return local_timezone()
    if cleaned.upper() in ("UTC", "Z", "GMT"):
        return UTC
    trimmed = cleaned.upper().removeprefix("UTC").removeprefix("GMT")
    match = _OFFSET_RE.match(trimmed)
    if not match:
        raise ValueError(f"Unsupported timezone offset: {spec!r}. Use 'local', 'UTC', or '+HH:MM'/'-HH:MM'.")
    sign = 1 if match.group(1) == "+" else -1
    hours = int(match.group(2))
    minutes = int(match.group(3) or "0")
    if hours > 14 or minutes >= 60:
        raise ValueError(f"Timezone offset out of range: {spec!r}")
    from datetime import timezone

    return timezone(timedelta(minutes=sign * (hours * 60 + minutes)))


def parse_user_timestamp(text: str, *, default_tz: tzinfo | None = None) -> datetime | None:
    """Parse a user-entered incident start/end timestamp into UTC."""
    raw = text.strip()
    if not raw:
        return None
    tz = default_tz or local_timezone()
    normalized = raw.replace("Z", "+00:00").replace("/", "-")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M"):
        try:
            dt = datetime.strptime(normalized, fmt)
            return dt.replace(tzinfo=tz).astimezone(UTC)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=tz)
        return dt.astimezone(UTC)
    except ValueError:
        return None


def format_timestamp(
    dt: datetime | None,
    *,
    display_tz: tzinfo | None = None,
    use_utc: bool = False,
) -> str:
    """Format a UTC datetime for UI/report display in either local time or UTC/Zulu."""
    if dt is None:
        return "unknown"
    if use_utc:
        return dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    target = display_tz or local_timezone()
    local_dt = dt.astimezone(target)
    return f"{local_dt.strftime('%Y-%m-%d %H:%M:%S')} ({local_offset_label(target)})"


@dataclass(frozen=True)
class IncidentWindow:
    """User-specified window of when the problem started and resolved, with optional padding."""

    start_utc: datetime | None = None
    end_utc: datetime | None = None
    padding_minutes: int = 15

    @property
    def active(self) -> bool:
        return self.start_utc is not None or self.end_utc is not None

    @property
    def effective_start(self) -> datetime | None:
        if self.start_utc is None:
            return None
        return self.start_utc - timedelta(minutes=max(0, self.padding_minutes))

    @property
    def effective_end(self) -> datetime | None:
        if self.end_utc is None:
            return None
        return self.end_utc + timedelta(minutes=max(0, self.padding_minutes))

    def contains(self, ts: datetime | None) -> bool:
        """Return True if ``ts`` falls within the padded incident window (untimestamped events stay visible)."""
        if not self.active or ts is None:
            return True
        if self.effective_start is not None and ts < self.effective_start:
            return False
        return not (self.effective_end is not None and ts > self.effective_end)

    def describe(self, *, display_tz: tzinfo | None = None, use_utc: bool = False) -> str:
        if not self.active:
            return "All collected timestamps (no incident window filter)"
        start_s = (
            format_timestamp(self.start_utc, display_tz=display_tz, use_utc=use_utc)
            if self.start_utc
            else "any"
        )
        end_s = (
            format_timestamp(self.end_utc, display_tz=display_tz, use_utc=use_utc)
            if self.end_utc
            else "ongoing"
        )
        return f"{start_s} -> {end_s} (±{self.padding_minutes}m context buffer)"
