# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Reusable calendar date/time picker with toggleable time and optional manual partial input."""

from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import QDate, QEvent, QObject, QPoint, Qt, QTime, Signal
from PySide6.QtWidgets import (
    QCalendarWidget,
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTimeEdit,
    QVBoxLayout,
    QWidget,
)

from tarcac.core.time_utils import local_timezone, parse_user_timestamp


class _CalendarPopup(QFrame):
    """Floating calendar popup with a toggleable time picker and quick actions."""

    picked = Signal(str)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent, Qt.WindowType.Popup)
        self.setProperty("role", "card")
        self.calendar = QCalendarWidget(self)
        self.calendar.setGridVisible(True)
        self.calendar.setVerticalHeaderFormat(QCalendarWidget.VerticalHeaderFormat.NoVerticalHeader)
        self.calendar.activated.connect(self._apply_selection)

        self.include_time = QCheckBox("Include time", self)
        self.include_time.toggled.connect(self._on_time_toggled)
        self.time_edit = QTimeEdit(self)
        self.time_edit.setDisplayFormat("HH:mm")
        self.time_edit.setEnabled(False)

        self._assemble()

    def _assemble(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)
        layout.addWidget(self.calendar)

        time_row = QHBoxLayout()
        time_row.setSpacing(8)
        time_row.addWidget(self.include_time)
        time_row.addWidget(self.time_edit)
        time_row.addStretch(1)
        layout.addLayout(time_row)

        tip = QLabel("Tip: You can also type partial dates like 2026, 2026-12, Dec 31, or 2h ago.")
        tip.setProperty("role", "muted")
        tip.setWordWrap(True)
        layout.addWidget(tip)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(6)
        today_btn = QPushButton("Today")
        today_btn.setProperty("role", "subtle")
        today_btn.clicked.connect(self._pick_today)
        now_btn = QPushButton("Now")
        now_btn.setProperty("role", "subtle")
        now_btn.clicked.connect(self._pick_now)
        clear_btn = QPushButton("Clear")
        clear_btn.setProperty("role", "subtle")
        clear_btn.clicked.connect(self._pick_clear)
        apply_btn = QPushButton("Apply")
        apply_btn.setProperty("role", "primary")
        apply_btn.clicked.connect(self._apply_selection)
        btn_row.addWidget(today_btn)
        btn_row.addWidget(now_btn)
        btn_row.addWidget(clear_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(apply_btn)
        layout.addLayout(btn_row)

    def sync_from_text(self, text: str) -> None:
        """Pre-select the calendar date/time from ``text`` if it parses, else today."""
        now = datetime.now(tz=local_timezone())
        parsed = parse_user_timestamp(text) if text.strip() else None
        local_dt = parsed.astimezone(local_timezone()) if parsed is not None else now
        self.calendar.setSelectedDate(QDate(local_dt.year, local_dt.month, local_dt.day))
        self.time_edit.setTime(QTime(local_dt.hour, local_dt.minute))
        has_time = ":" in text or text.strip().lower().endswith(("am", "pm", "now"))
        self.include_time.setChecked(has_time)
        self.time_edit.setEnabled(has_time)

    def _on_time_toggled(self, checked: bool) -> None:
        self.time_edit.setEnabled(checked)

    def _pick_today(self) -> None:
        today = datetime.now(tz=local_timezone()).date()
        self.calendar.setSelectedDate(QDate(today.year, today.month, today.day))
        self.include_time.setChecked(False)
        self._apply_selection()

    def _pick_now(self) -> None:
        now = datetime.now(tz=local_timezone())
        self.calendar.setSelectedDate(QDate(now.year, now.month, now.day))
        self.time_edit.setTime(QTime(now.hour, now.minute))
        self.include_time.setChecked(True)
        self._apply_selection()

    def _pick_clear(self) -> None:
        self.picked.emit("")
        self.hide()

    def _apply_selection(self) -> None:
        qdate = self.calendar.selectedDate()
        date_str = qdate.toString("yyyy-MM-dd")
        if self.include_time.isChecked():
            date_str = f"{date_str} {self.time_edit.time().toString('HH:mm')}"
        self.picked.emit(date_str)
        self.hide()


class DateTimePicker(QWidget):
    """Editable date/time input that opens a calendar popup on click (with toggleable time)."""

    value_changed = Signal(str)

    def __init__(self, placeholder: str = "Click for calendar or type date", parent: QWidget | None = None):
        super().__init__(parent)
        self.edit = QLineEdit(self)
        self.edit.setPlaceholderText(placeholder)
        self.edit.setToolTip(
            "Click to pick from calendar, or type manually (e.g. 2026, 2026-12, Dec 31, 2026-12-31 14:30, 2h ago)"
        )
        self.edit.installEventFilter(self)
        self.edit.editingFinished.connect(lambda: self.value_changed.emit(self.edit.text()))

        self.cal_btn = QPushButton("Cal", self)
        self.cal_btn.setProperty("role", "subtle")
        self.cal_btn.setToolTip("Open calendar & optional time picker")
        self.cal_btn.setFixedWidth(40)
        self.cal_btn.clicked.connect(self.open_popup)

        self.popup = _CalendarPopup(self)
        self.popup.picked.connect(self._on_picked)

        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(4)
        row.addWidget(self.edit, 1)
        row.addWidget(self.cal_btn)

    def text(self) -> str:
        return self.edit.text()

    def setText(self, text: str) -> None:
        self.edit.setText(text)

    def clear(self) -> None:
        self.edit.clear()

    def setPlaceholderText(self, text: str) -> None:
        self.edit.setPlaceholderText(text)

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        if (
            watched is self.edit
            and event.type() == QEvent.Type.MouseButtonRelease
            and not self.edit.hasSelectedText()
        ):
            self.open_popup()
        return super().eventFilter(watched, event)

    def open_popup(self) -> None:
        """Show the calendar popup anchored directly beneath this input."""
        self.popup.sync_from_text(self.edit.text())
        anchor = self.mapToGlobal(QPoint(0, self.height() + 2))
        self.popup.move(anchor)
        self.popup.show()

    def _on_picked(self, value: str) -> None:
        self.edit.setText(value)
        self.value_changed.emit(value)
