# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""User-facing error feedback dialog and live Diagnostic Log window (Ctrl+L).

Designed so any error gives immediate, plain-language user feedback AND a one-click
redacted diagnostic report formatted for feeding back to AI or a developer.
"""

from __future__ import annotations

import time
from pathlib import Path

from PySide6.QtCore import QTimer, qVersion
from PySide6.QtGui import QGuiApplication, QHideEvent, QShowEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from tarcac import log
from tarcac.gui.theme import mono

_REFRESH_MS = 500
_LOG_ABOUT = (
    "What TARCAC did, how long each step took, and what failed. Kept in memory only unless you "
    "copy or save it. Secrets, API keys, passwords, and home usernames are automatically redacted."
)


def _qt_summary() -> str:
    screen = QGuiApplication.primaryScreen()
    if screen is None:
        return f"Qt {qVersion()}"
    size = screen.size()
    return f"Qt {qVersion()}, screen {size.width()}x{size.height()} ({screen.devicePixelRatio():.0%})"


class ErrorFeedbackDialog(QDialog):
    """Structured error dialog with one-click 'Copy for AI / Dev' and 'Save Report' actions."""

    def __init__(
        self,
        title: str,
        message: str,
        exc: BaseException | None = None,
        *,
        hint: str = "",
        parent: QWidget | None = None,
        open_log_cb: object = None,
    ):
        super().__init__(parent)
        self.setWindowTitle(f"TARCAC Error — {title}")
        self.resize(760, 480)
        self._report = log.format_ai_bug_report(
            title,
            message,
            exc,
            extra_context=[_qt_summary(), *([f"Hint: {hint}"] if hint else [])],
        )

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)

        banner = QLabel(message)
        banner.setWordWrap(True)
        banner.setProperty("role", "error")
        layout.addWidget(banner)

        if hint:
            hint_lbl = QLabel(f"Suggested next step: {hint}")
            hint_lbl.setWordWrap(True)
            hint_lbl.setProperty("role", "caution")
            layout.addWidget(hint_lbl)

        desc = QLabel("Detailed diagnostic report (redacted — safe to paste into AI or a GitHub issue):")
        desc.setProperty("role", "muted")
        layout.addWidget(desc)

        self.preview = QPlainTextEdit(self._report)
        self.preview.setReadOnly(True)
        self.preview.setFont(mono(9))
        layout.addWidget(self.preview, 1)

        self.status = QLabel("")
        self.status.setProperty("role", "muted")

        buttons = QHBoxLayout()
        copy_btn = QPushButton("Copy Error Report for AI / Dev")
        copy_btn.setProperty("role", "primary")
        copy_btn.clicked.connect(self._copy)
        save_btn = QPushButton("Save Report...")
        save_btn.clicked.connect(self._save)
        buttons.addWidget(copy_btn)
        buttons.addWidget(save_btn)

        if callable(open_log_cb):
            log_btn = QPushButton("Open Full Log (Ctrl+L)")
            log_btn.clicked.connect(open_log_cb)  # type: ignore[arg-type]
            buttons.addWidget(log_btn)

        buttons.addWidget(self.status, 1)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        buttons.addWidget(close_btn)
        layout.addLayout(buttons)

    def _copy(self) -> None:
        QGuiApplication.clipboard().setText(self._report)
        self.status.setText("Copied redacted error report to clipboard.")

    def _save(self) -> None:
        name = time.strftime("tarcac-error-%Y%m%d-%H%M.md")
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Error Report", name, "Markdown (*.md);;Text (*.txt)"
        )
        if not path:
            return
        try:
            Path(path).write_text(self._report, "utf-8")
        except OSError as exc:
            self.status.setText(f"Could not save report: {exc.strerror or exc}")
        else:
            self.status.setText("Saved error report.")


class LogWindow(QDialog):
    """Live diagnostic log viewer with problem filter, copy-for-AI/dev, and save buttons."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("TARCAC Diagnostic Log")
        self.resize(980, 580)
        self._last_num = 0
        self._rows: list[log.Entry] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        about = QLabel(_LOG_ABOUT)
        about.setWordWrap(True)
        about.setProperty("role", "muted")
        layout.addWidget(about)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Time", "Status", "Area", "Took", "Details"])
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self._show_selected)
        layout.addWidget(self.table, 1)

        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setFont(mono(9))
        self.detail.setFixedHeight(110)
        self.detail.setPlaceholderText("Select an entry to inspect full details and stack frames.")
        layout.addWidget(self.detail)

        self.only_problems = QCheckBox("Only problems")
        self.only_problems.toggled.connect(self._rebuild_table)
        self.state = QLabel("")
        self.state.setProperty("role", "muted")

        bar = QHBoxLayout()
        copy_ai = QPushButton("Copy for AI / Dev")
        copy_ai.setProperty("role", "primary")
        copy_ai.clicked.connect(self._copy_for_ai)
        copy_all = QPushButton("Copy Raw Log")
        copy_all.clicked.connect(self._copy_raw)
        save_btn = QPushButton("Save...")
        save_btn.clicked.connect(self._save)
        clear_btn = QPushButton("Clear")
        clear_btn.clicked.connect(self._clear)
        for btn in (copy_ai, copy_all, save_btn, clear_btn):
            bar.addWidget(btn)
        bar.addWidget(self.only_problems)
        bar.addWidget(self.state, 1)
        layout.addLayout(bar)

        self._timer = QTimer(self)
        self._timer.setInterval(_REFRESH_MS)
        self._timer.timeout.connect(self.follow)

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        self.follow()
        self._timer.start()

    def hideEvent(self, event: QHideEvent) -> None:
        self._timer.stop()
        super().hideEvent(event)

    def follow(self) -> None:
        new_entries = log.entries(self._last_num)
        if not new_entries:
            return
        self._last_num = new_entries[-1].number
        self._rows.extend(new_entries)
        self._rebuild_table()

    def _rebuild_table(self) -> None:
        only_bad = self.only_problems.isChecked()
        visible = [e for e in self._rows if e.problem or not only_bad]
        self.table.setRowCount(len(visible))
        for row_idx, entry in enumerate(visible):
            clock = time.strftime("%H:%M:%S", time.localtime(entry.when))
            vals = (
                clock,
                "PROBLEM" if entry.problem else "ok",
                entry.area,
                log.took_text(entry.seconds),
                entry.text,
            )
            for col_idx, text in enumerate(vals):
                self.table.setItem(row_idx, col_idx, QTableWidgetItem(text))
        self.table.scrollToBottom()

    def _show_selected(self) -> None:
        only_bad = self.only_problems.isChecked()
        visible = [e for e in self._rows if e.problem or not only_bad]
        selected_rows = sorted({idx.row() for idx in self.table.selectedIndexes()})
        parts: list[str] = []
        for row_idx in selected_rows:
            if 0 <= row_idx < len(visible):
                e = visible[row_idx]
                parts.append(e.line())
                if e.detail:
                    parts.append(f"  Stack/Detail:\n  {e.detail}")
        self.detail.setPlainText("\n".join(parts))

    def _copy_for_ai(self) -> None:
        report = log.format_ai_bug_report(
            "Diagnostic Log Export",
            "User-exported TARCAC diagnostic log for troubleshooting or developer review.",
            extra_context=[_qt_summary()],
            tail_entries=120,
        )
        QGuiApplication.clipboard().setText(report)
        self.state.setText("Copied AI/dev Markdown report to clipboard.")

    def _copy_raw(self) -> None:
        QGuiApplication.clipboard().setText(log.written([_qt_summary()]))
        self.state.setText("Copied raw diagnostic log.")

    def _save(self) -> None:
        name = time.strftime("tarcac-log-%Y%m%d-%H%M.txt")
        path, _ = QFileDialog.getSaveFileName(self, "Save Diagnostic Log", name, "Text (*.txt);;All (*)")
        if not path:
            return
        try:
            Path(path).write_text(log.written([_qt_summary()]), "utf-8")
        except OSError as exc:
            self.state.setText(f"Could not save log: {exc.strerror or exc}")
        else:
            self.state.setText("Saved diagnostic log.")

    def _clear(self) -> None:
        log.clear()
        self._rows.clear()
        self._last_num = 0
        self.table.setRowCount(0)
        self.detail.clear()
        self.state.setText("")
