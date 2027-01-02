# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Timezone normalization (UTC/Zulu vs machine-local) and incident time-window filtering."""

from __future__ import annotations

import calendar
import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, timezone, tzinfo

_OFFSET_RE = re.compile(r"^([+-])(\d{1,2})(?::?(\d{2}))?$")
_YEAR_RE = re.compile(r"^(\d{4})$")
_YEAR_MONTH_RE = re.compile(r"^(\d{4})-(\d{1,2})$")
_MONTH_YEAR_RE = re.compile(r"^(\d{1,2})-(\d{4})$")
_YEAR_DOY_RE = re.compile(r"^(\d{4})-(?:d)?(\d{3})$", re.IGNORECASE)
_YMD_RE = re.compile(r"^(\d{4})-(\d{1,2})-(\d{1,2})$")
_MDY_RE = re.compile(r"^(\d{1,2})-(\d{1,2})-(\d{4})$")
_MD_RE = re.compile(r"^(\d{1,2})-(\d{1,2})$")
_REL_AGO_RE = re.compile(r"^(\d{1,4})\s*(m|min|mins|h|hr|hrs|d|day|days)\s+ago$", re.IGNORECASE)
_TIME_PART_RE = re.compile(r"^(\d{1,2})(?::(\d{2})(?::(\d{2}))?)?\s*(am|pm)?$", re.IGNORECASE)

_MONTH_NAMES: dict[str, int] = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}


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
    return timezone(timedelta(minutes=sign * (hours * 60 + minutes)))


def _day_bounds(day: date, tz: tzinfo, end_of_period: bool) -> datetime:
    if end_of_period:
        return datetime(day.year, day.month, day.day, 23, 59, 59, tzinfo=tz).astimezone(UTC)
    return datetime(day.year, day.month, day.day, 0, 0, 0, tzinfo=tz).astimezone(UTC)


def _unit_timedelta(qty: int, unit: str) -> timedelta:
    if unit == "m":
        return timedelta(minutes=qty)
    if unit == "h":
        return timedelta(hours=qty)
    return timedelta(days=qty)


def _parse_relative(raw: str, tz: tzinfo, end_of_period: bool) -> datetime | None:
    low = raw.lower()
    now = datetime.now(tz=tz)
    if low == "now":
        return now.astimezone(UTC)
    if low == "today":
        return _day_bounds(now.date(), tz, end_of_period)
    if low == "yesterday":
        return _day_bounds(now.date() - timedelta(days=1), tz, end_of_period)
    match = _REL_AGO_RE.match(low)
    if not match:
        return None
    delta = _unit_timedelta(int(match.group(1)), match.group(2)[0])
    return (now - delta).astimezone(UTC)


def _resolve_hour(hour: int, ampm: str | None) -> int | None:
    if not ampm:
        return hour if 0 <= hour <= 23 else None
    if not 1 <= hour <= 12:
        return None
    low = ampm.lower()
    if low == "pm":
        return 12 if hour == 12 else hour + 12
    return 0 if hour == 12 else hour


def _resolve_subpart(part: str | None, end_of_period: bool) -> int:
    if part is not None:
        return int(part)
    return 59 if end_of_period else 0


def _parse_time_component(text: str, end_of_period: bool) -> tuple[int, int, int] | None:
    match = _TIME_PART_RE.match(text.strip())
    if not match:
        return None
    hour = _resolve_hour(int(match.group(1)), match.group(4))
    if hour is None:
        return None
    minute = _resolve_subpart(match.group(2), end_of_period)
    second = _resolve_subpart(match.group(3), end_of_period)
    if minute > 59 or second > 59:
        return None
    return hour, minute, second


def _optional_year(tokens: list[str], now_year: int) -> int:
    if len(tokens) == 3 and tokens[2].isdigit() and len(tokens[2]) == 4:
        return int(tokens[2])
    return now_year


def _month_first_date(month: int, second: str, year: int, count: int) -> tuple[date, str]:
    num = int(second)
    if count == 2 and len(second) == 4:
        return date(num, month, 1), "month"
    return date(year, month, num), "day"


def _parse_named_date(text: str, now_year: int) -> tuple[date, str] | None:
    """Parse month-name forms like 'Dec 2026', 'Dec 31', 'Dec 31 2026', or '31 Dec 2026'."""
    tokens = text.replace(",", " ").split()
    if len(tokens) not in (2, 3):
        return None
    year = _optional_year(tokens, now_year)
    m0 = _MONTH_NAMES.get(tokens[0].lower())
    if m0 is not None and tokens[1].isdigit():
        return _month_first_date(m0, tokens[1], year, len(tokens))
    m1 = _MONTH_NAMES.get(tokens[1].lower())
    if m1 is not None and tokens[0].isdigit():
        return date(year, m1, int(tokens[0])), "day"
    return None


def _parse_numeric_date(norm: str, now_year: int) -> tuple[date, str] | None:
    result: tuple[date, str] | None = None
    if m := _YEAR_RE.match(norm):
        result = (date(int(m.group(1)), 1, 1), "year")
    elif m := _YEAR_MONTH_RE.match(norm):
        result = (date(int(m.group(1)), int(m.group(2)), 1), "month")
    elif m := _MONTH_YEAR_RE.match(norm):
        result = (date(int(m.group(2)), int(m.group(1)), 1), "month")
    elif m := _YEAR_DOY_RE.match(norm):
        year, doy = int(m.group(1)), int(m.group(2))
        max_doy = 366 if calendar.isleap(year) else 365
        if 1 <= doy <= max_doy:
            result = (date(year, 1, 1) + timedelta(days=doy - 1), "day")
    elif m := _YMD_RE.match(norm):
        result = (date(int(m.group(1)), int(m.group(2)), int(m.group(3))), "day")
    elif m := _MDY_RE.match(norm):
        result = (date(int(m.group(3)), int(m.group(1)), int(m.group(2))), "day")
    elif m := _MD_RE.match(norm):
        result = (date(now_year, int(m.group(1)), int(m.group(2))), "day")
    return result


def _parse_partial_date(raw: str, tz: tzinfo, end_of_period: bool) -> datetime | None:
    now_year = datetime.now(tz=tz).year
    norm = raw.replace("/", "-").strip()
    try:
        parsed = _parse_numeric_date(norm, now_year) or _parse_named_date(raw, now_year)
    except ValueError:
        return None
    if parsed is None:
        return None
    base, precision = parsed
    if precision == "year":
        target = date(base.year, 12, 31) if end_of_period else date(base.year, 1, 1)
        return _day_bounds(target, tz, end_of_period)
    if precision == "month":
        last_day = calendar.monthrange(base.year, base.month)[1]
        target = date(base.year, base.month, last_day) if end_of_period else date(base.year, base.month, 1)
        return _day_bounds(target, tz, end_of_period)
    return _day_bounds(base, tz, end_of_period)


def _split_date_and_time(raw: str) -> tuple[str, str] | None:
    """Split a combined date + time string such as '2026-12-31 2:30pm' or 'Dec 31 14:00'."""
    if "T" in raw:
        parts = raw.split("T", 1)
        return parts[0].strip(), parts[1].strip()
    tokens = raw.split()
    if len(tokens) < 2:
        return None
    if tokens[-1].lower() in ("am", "pm") and len(tokens) >= 3:
        return " ".join(tokens[:-2]), f"{tokens[-2]} {tokens[-1]}"
    return " ".join(tokens[:-1]), tokens[-1]


def _parse_iso_or_combined(raw: str, tz: tzinfo, end_of_period: bool) -> datetime | None:
    normalized = raw.replace("Z", "+00:00").replace("/", "-")
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=tz)
        if end_of_period:
            if len(normalized) == 13 and ":" not in normalized:
                dt = dt.replace(minute=59, second=59)
            elif len(normalized) <= 16 and ":" in normalized:
                dt = dt.replace(second=59)
        return dt.astimezone(UTC)
    except ValueError:
        pass
    split = _split_date_and_time(raw)
    if split is None:
        return None
    parsed_day = _parse_partial_date(split[0], tz, False)
    parsed_time = _parse_time_component(split[1], end_of_period)
    if parsed_day is None or parsed_time is None:
        return None
    local_day = parsed_day.astimezone(tz).date()
    return datetime(local_day.year, local_day.month, local_day.day, *parsed_time, tzinfo=tz).astimezone(UTC)


def parse_user_timestamp(
    text: str,
    *,
    default_tz: tzinfo | None = None,
    end_of_period: bool = False,
) -> datetime | None:
    """Parse a full or partial user-entered incident timestamp into UTC.

    Accepts ISO-8601, full date/time, partial dates ('2026', '2026-12', '2026-12-31',
    '12/31', 'Dec 31', '2026-365'), time-only ('14:30', '2pm'), or relative ('today',
    'yesterday', '2h ago'). When ``end_of_period=True``, partial inputs expand to the
    end of that year/month/day/hour/minute so an end filter includes the full period.
    """
    raw = text.strip()
    if not raw:
        return None
    tz = default_tz or local_timezone()
    direct = _parse_relative(raw, tz, end_of_period) or _parse_partial_date(raw, tz, end_of_period)
    if direct is not None:
        return direct
    if (":" in raw or raw.lower().endswith(("am", "pm"))) and (
        time_only := _parse_time_component(raw, end_of_period)
    ):
        today = datetime.now(tz=tz).date()
        return datetime(today.year, today.month, today.day, *time_only, tzinfo=tz).astimezone(UTC)
    return _parse_iso_or_combined(raw, tz, end_of_period)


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
