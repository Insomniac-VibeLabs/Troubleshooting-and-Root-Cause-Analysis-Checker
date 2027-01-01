# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Incident time-window prompt, UTC/local timezone correlation bar, and clickable metric cards."""

from __future__ import annotations

import functools
from collections.abc import Callable
from datetime import datetime

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from tarcac.core.time_utils import (
    IncidentWindow,
    local_offset_label,
    local_timezone,
    parse_timezone_spec,
    parse_user_timestamp,
)

TIMEZONE_CHOICES = (
    f"Local ({local_offset_label()})",
    "UTC",
    "UTC-08:00",
    "UTC-07:00",
    "UTC-06:00",
    "UTC-05:00",
    "UTC-04:00",
    "UTC+00:00",
    "UTC+01:00",
    "UTC+02:00",
    "UTC+05:30",
    "UTC+08:00",
    "UTC+09:00",
)


@functools.total_ordering
class NumericTableItem(QTableWidgetItem):
    """QTableWidgetItem that sorts numerically instead of lexicographically."""

    def __init__(self, value: int):
        super().__init__(str(value))
        self._num = value

    __hash__ = None  # type: ignore[assignment]

    def __eq__(self, other: object) -> bool:
        if isinstance(other, NumericTableItem):
            return self._num == other._num
        return NotImplemented

    def __lt__(self, other: QTableWidgetItem) -> bool:
        if isinstance(other, NumericTableItem):
            return self._num < other._num
        return super().__lt__(other)


class ClickableMetricCard(QPushButton):
    """Clickable overview KPI card that jumps straight to a filtered/sorted view."""

    def __init__(self, title: str, tooltip: str, on_click: Callable[[], None], parent: QWidget | None = None):
        super().__init__(parent)
        self._title = title
        self.setProperty("role", "metric")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip(tooltip)
        self.setMinimumHeight(74)
        self.clicked.connect(on_click)
        self.set_value(0)

    def set_value(self, value: int, *, alert: bool = False) -> None:
        self.setText(f"{value}\n{self._title}")
        role = "metric_critical" if alert and value > 0 else "metric"
        if self.property("role") != role:
            self.setProperty("role", role)
            self.style().unpolish(self)
            self.style().polish(self)


class TimeWindowBar(QFrame):
    """Compact top bar for Incident Start/End timestamps and UTC vs Local timezone correlation."""

    window_changed = Signal(object)
    timezone_changed = Signal(object)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setProperty("role", "card")
        row = QHBoxLayout(self)
        row.setContentsMargins(10, 6, 10, 6)
        row.setSpacing(8)

        row.addWidget(QLabel("Issue Started:"))
        self.start_edit = QLineEdit()
        self.start_edit.setPlaceholderText("YYYY-MM-DD HH:MM (local)")
        self.start_edit.setFixedWidth(165)
        row.addWidget(self.start_edit)

        row.addWidget(QLabel("Resolved:"))
        self.end_edit = QLineEdit()
        self.end_edit.setPlaceholderText("blank = ongoing")
        self.end_edit.setFixedWidth(145)
        row.addWidget(self.end_edit)

        row.addWidget(QLabel("±min:"))
        self.pad_spin = QSpinBox()
        self.pad_spin.setRange(0, 240)
        self.pad_spin.setValue(15)
        self.pad_spin.setFixedWidth(62)
        row.addWidget(self.pad_spin)

        apply_btn = QPushButton("Apply Window")
        apply_btn.clicked.connect(self._emit_window)
        row.addWidget(apply_btn)

        clear_btn = QPushButton("All")
        clear_btn.setToolTip("Clear incident time filter")
        clear_btn.clicked.connect(self._clear_window)
        row.addWidget(clear_btn)

        row.addWidget(QLabel("Source Log TZ:"))
        self.tz_combo = QComboBox()
        self.tz_combo.addItems(list(TIMEZONE_CHOICES))
        self.tz_combo.setToolTip("Timezone used to convert naive machine-local logs to UTC for correlation")
        self.tz_combo.currentTextChanged.connect(self._emit_tz)
        row.addWidget(self.tz_combo)

        self.tz_status = QLabel("UTC + Local auto-aligned")
        self.tz_status.setProperty("role", "muted")
        row.addWidget(self.tz_status, 1)

    def current_tz_spec(self) -> str:
        text = self.tz_combo.currentText()
        return "local" if text.startswith("Local") else text

    def set_window_fields(self, start_text: str, end_text: str, padding: int) -> None:
        self.start_edit.setText(start_text)
        self.end_edit.setText(end_text)
        self.pad_spin.setValue(padding)

    def set_tz_summary(self, summary: dict[str, object]) -> None:
        utc_cnt = summary.get("explicit_utc_or_offset_events", 0)
        loc_cnt = summary.get("assumed_local_events", 0)
        offset = summary.get("source_tz_offset", "")
        if summary.get("mixed_timezones"):
            self.tz_status.setText(f"Correlated {utc_cnt} UTC + {loc_cnt} local ({offset}) events")
        else:
            self.tz_status.setText(f"Aligned using {offset}")

    def build_window(self) -> IncidentWindow:
        tz = parse_timezone_spec(self.current_tz_spec())
        start_dt = parse_user_timestamp(self.start_edit.text(), default_tz=tz)
        end_dt = parse_user_timestamp(self.end_edit.text(), default_tz=tz)
        return IncidentWindow(start_utc=start_dt, end_utc=end_dt, padding_minutes=self.pad_spin.value())

    def _emit_window(self) -> None:
        self.window_changed.emit(self.build_window())

    def _clear_window(self) -> None:
        self.start_edit.clear()
        self.end_edit.clear()
        self.window_changed.emit(IncidentWindow())

    def _emit_tz(self, _text: str) -> None:
        tz = parse_timezone_spec(self.current_tz_spec())
        self.timezone_changed.emit(tz)


class ScanWindowDialog(QDialog):
    """Quick prompt asking when the issue started/resolved before running a live system scan."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("When Did the Issue Happen?")
        self.resize(480, 230)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(10)

        intro = QLabel(
            "Optionally narrow the scan to when the problem started and resolved (in your local time "
            f"{local_offset_label()}). Leave blank to inspect the last 24 hours."
        )
        intro.setWordWrap(True)
        intro.setProperty("role", "muted")
        layout.addWidget(intro)

        now_hint = datetime.now(tz=local_timezone()).strftime("%Y-%m-%d %H:%M")

        row1 = QHBoxLayout()
        row1.addWidget(QLabel("Started (optional):"))
        self.start_edit = QLineEdit()
        self.start_edit.setPlaceholderText(f"e.g. {now_hint}")
        row1.addWidget(self.start_edit, 1)
        layout.addLayout(row1)

        row2 = QHBoxLayout()
        row2.addWidget(QLabel("Resolved (optional):"))
        self.end_edit = QLineEdit()
        self.end_edit.setPlaceholderText("Leave blank if ongoing")
        row2.addWidget(self.end_edit, 1)
        layout.addLayout(row2)

        row3 = QHBoxLayout()
        row3.addWidget(QLabel("Lookback hours:"))
        self.hours_spin = QSpinBox()
        self.hours_spin.setRange(1, 336)
        self.hours_spin.setValue(24)
        row3.addWidget(self.hours_spin)
        row3.addWidget(QLabel("Context buffer (±min):"))
        self.pad_spin = QSpinBox()
        self.pad_spin.setRange(0, 240)
        self.pad_spin.setValue(15)
        row3.addWidget(self.pad_spin)
        row3.addStretch(1)
        layout.addLayout(row3)

        btns = QHBoxLayout()
        btns.addStretch(1)
        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(self.reject)
        go_btn = QPushButton("Scan System")
        go_btn.setProperty("role", "primary")
        go_btn.clicked.connect(self.accept)
        btns.addWidget(cancel_btn)
        btns.addWidget(go_btn)
        layout.addLayout(btns)
