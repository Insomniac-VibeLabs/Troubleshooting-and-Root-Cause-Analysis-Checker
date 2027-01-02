# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Main PySide6 desktop window for TARCAC (Troubleshooting and Root Cause Analysis Checker)."""

from __future__ import annotations

import html
import json
import sys
import tempfile
import time
from datetime import tzinfo
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QAction, QDragEnterEvent, QDropEvent, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from tarcac import __version__, credits, log, paths
from tarcac.core import privilege
from tarcac.core.models import clean_text
from tarcac.core.pivot import AFTER_WINDOW_SECONDS, BEFORE_WINDOW_SECONDS, PivotReport, StoryNode
from tarcac.core.session import Session
from tarcac.core.time_utils import IncidentWindow, local_timezone, parse_user_timestamp
from tarcac.gui.ai_panel import AiPanel
from tarcac.gui.feedback import ErrorFeedbackDialog, LogWindow
from tarcac.gui.overview_pane import OverviewPane
from tarcac.gui.story_graph import StoryGraphWidget
from tarcac.gui.story_inspector import StoryInspector
from tarcac.gui.theme import (
    app_icon,
    app_logo_pixmap,
    apply_theme,
    load_theme_name,
    mono,
    save_theme_name,
)
from tarcac.gui.window_bar import NumericTableItem, ScanWindowDialog, TimeWindowBar

_TAB_OVERVIEW = 0
_TAB_STORY = 1
_TAB_SOURCES = 2
_TAB_EXPLORER = 3
_TOOLBAR_LOGO_PX = 38
_STORY_HELP = (
    "The Story Graph is built from the event you are investigating, called the FOCUS EVENT "
    "(the red box). TARCAC then searches every collected log in four passes:\n\n"
    f"1. BEFORE (amber): warnings/errors in the {BEFORE_WINDOW_SECONDS // 60} minutes before the focus event. "
    "These are candidate causes or early warning signs. The earliest one is marked EARLIEST CLUE.\n"
    f"2. AFTER (blue): warnings/errors in the {AFTER_WINDOW_SECONDS} seconds after it. These are usually "
    "knock-on effects (symptoms), not causes.\n"
    "3. SAME COMPONENT (purple, bottom row): events at any time that name the same driver, device, "
    "executable, or service as the focus event.\n"
    "4. SAME EVENT, OTHER TIMES (Related events list): repeats of the same program and event ID, so you can "
    "tell a one-off from a recurring fault.\n\n"
    "Arrows follow time order and the labels show the gap between events (e.g. +1.7s).\n\n"
    "'Pivot' means building a story around one event. 'Make This the Focus Event' (or double-clicking a box "
    "or a Related event) re-pivots: the story is rebuilt so that event becomes the new red FOCUS EVENT, "
    "and everything else is re-sorted into before/after/same component around it. Use '◀ Back' to return.\n\n"
    "Timing alone does not prove cause. Treat BEFORE events as leads to check, and use 'Ask AI About This "
    "Chain' to have your AI agent read the raw logs around them."
)


class _ScanWorker(QThread):
    finished_ok = Signal()
    failed_err = Signal(str, object)

    def __init__(self, session: Session, mode: str, target_paths: list[Path] | None = None, hours: int = 24):
        super().__init__()
        self._session = session
        self._mode = mode
        self._paths = target_paths or []
        self._hours = hours

    def run(self) -> None:
        try:
            if self._mode == "live":
                self._session.scan_live(hours=self._hours)
            elif self._mode == "upload":
                self._session.add_paths(self._paths)
            elif self._mode == "privileged":
                bundle = Path(tempfile.gettempdir()) / f"tarcac-collect-{int(time.time())}.zip"
                out = privilege.run_scoped_privileged_collect(bundle, hours=self._hours)
                self._session.add_paths([out])
            self.finished_ok.emit()
        except Exception as exc:  # noqa: BLE001
            log.failed("gui", f"Background task '{self._mode}' failed", exc)
            self.failed_err.emit(str(exc), exc)


class MainWindow(QMainWindow):
    """TARCAC main desktop application window with multi-pane drill-down and docked AI pane."""

    def __init__(self, app: QApplication):
        super().__init__()
        self._app = app
        self._theme_name = load_theme_name()
        apply_theme(self._app, self._theme_name)
        self.setWindowTitle(f"TARCAC {__version__} — Troubleshooting & Root Cause Analysis Checker")
        self.setWindowIcon(app_icon())
        self.resize(1340, 860)
        self.setAcceptDrops(True)

        self.session = Session()
        self._log_window = LogWindow(self)
        self._worker: _ScanWorker | None = None
        self._current_pivot: PivotReport | None = None
        self._pivot_history: list[PivotReport] = []

        self.ai_toolbar_btn = QPushButton("Investigate with AI")
        self.priv_banner = QLabel("")
        self.gaps_jump_btn = QPushButton("View Access Gaps")
        self.time_bar = TimeWindowBar(self)
        self.main_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.tabs = QTabWidget()
        self.overview_pane = OverviewPane(self.session, self)
        self.ai_panel = AiPanel(self.session, self.show_error, self._refresh_views, self)
        self.why_banner = QLabel(
            "Select any problem in Overview and click 'Pivot & Open Story Graph' (or pick a cluster below) "
            "to see what happened before it, what it set off, and what else mentions the same component."
        )
        self.story_back_btn = QPushButton("◀ Back")
        self.story_path_lbl = QLabel("")
        self.story_graph = StoryGraphWidget(self._theme_name, self)
        self.story_inspector = StoryInspector(self)
        self.timeline_table = QTableWidget(0, 5)
        self.timeline_detail = QPlainTextEdit()
        self.sources_sub = QTabWidget()
        self.sources_table = QTableWidget(0, 6)
        self.software_table = QTableWidget(0, 4)
        self.gaps_table = QTableWidget(0, 3)
        self.search_input = QLineEdit()
        self.regex_check = QCheckBox("Regex")
        self.search_results = QPlainTextEdit()

        self._build_toolbar()
        self._build_body()
        self._refresh_privilege_banner()
        self.statusBar().showMessage("Ready. Scan this system or drag & drop log files / archives.")

    def _build_toolbar(self) -> None:
        bar = QToolBar("Main")
        bar.setMovable(False)
        self.addToolBar(bar)

        brand_box = QWidget(self)
        brand_row = QHBoxLayout(brand_box)
        brand_row.setContentsMargins(4, 0, 12, 0)
        brand_row.setSpacing(8)
        logo_pm = app_logo_pixmap(_TOOLBAR_LOGO_PX)
        if not logo_pm.isNull():
            logo_lbl = QLabel(brand_box)
            logo_lbl.setPixmap(logo_pm)
            logo_lbl.setFixedSize(_TOOLBAR_LOGO_PX, _TOOLBAR_LOGO_PX)
            logo_lbl.setToolTip("TARCAC — Troubleshooting & Root Cause Analysis Checker")
            brand_row.addWidget(logo_lbl)
        brand = QLabel("TARCAC", brand_box)
        brand.setProperty("role", "heading")
        brand_row.addWidget(brand)
        bar.addWidget(brand_box)

        self._add_action(bar, "Scan System", self._start_live_scan)
        self._add_action(bar, "Upload Logs...", self._upload_files)
        self._add_action(bar, "Upload Folder...", self._upload_folder)
        self._add_action(bar, "Privileged Collect...", self._start_privileged_collect)
        bar.addSeparator()

        self.ai_toolbar_btn.setProperty("role", "ai")
        self.ai_toolbar_btn.setCheckable(True)
        self.ai_toolbar_btn.setToolTip(
            "Open or hide the docked AI Investigator pane (runs directly on RAW logs — local GGUF, Ollama, LM Studio, HTTPS, or MCP)"
        )
        self.ai_toolbar_btn.toggled.connect(self._set_ai_pane_visible)
        bar.addWidget(self.ai_toolbar_btn)

        bar.addSeparator()
        self._add_action(bar, "Export...", self._export_report)

        log_act = self._add_action(bar, "Diagnostic Log", self.open_log)
        log_act.setShortcut(QKeySequence("Ctrl+L"))
        self._add_action(bar, "Theme", self._toggle_theme)
        self._add_action(bar, "About", self._show_about)

    def _add_action(self, bar: QToolBar, label: str, slot: object) -> QAction:
        action = QAction(label, self)
        action.triggered.connect(slot)  # type: ignore[arg-type]
        bar.addAction(action)
        return action

    def _build_body(self) -> None:
        central = QWidget()
        root = QVBoxLayout(central)
        root.setContentsMargins(12, 8, 12, 8)
        root.setSpacing(8)

        priv_row = QHBoxLayout()
        priv_row.setContentsMargins(0, 0, 0, 0)
        priv_row.setSpacing(8)
        self.priv_banner.setWordWrap(True)
        priv_row.addWidget(self.priv_banner, 1)
        self.gaps_jump_btn.setProperty("role", "subtle")
        self.gaps_jump_btn.setVisible(False)
        self.gaps_jump_btn.clicked.connect(lambda: self._jump_sources(2))
        priv_row.addWidget(self.gaps_jump_btn)
        root.addLayout(priv_row)

        self.time_bar.window_changed.connect(self._on_window_changed)
        self.time_bar.timezone_changed.connect(self._on_tz_changed)
        root.addWidget(self.time_bar)

        self.overview_pane.pivot_requested.connect(self.open_story_for_finding)
        self.overview_pane.raw_log_requested.connect(self._jump_to_log_line)
        self.overview_pane.ai_finding_requested.connect(self._ask_ai_finding)
        self.overview_pane.ai_raw_requested.connect(self._open_ai_raw)
        self.overview_pane.open_story_tab.connect(lambda: self.tabs.setCurrentIndex(_TAB_STORY))
        self.overview_pane.open_sources_tab.connect(self._jump_sources)
        self.tabs.addTab(self.overview_pane, "Overview")
        self.tabs.addTab(self._build_story_tab(), "Story Graph && Timeline")
        self.tabs.addTab(self._build_sources_tab(), "Sources && Software")
        self.tabs.addTab(self._build_explorer_tab(), "Log Explorer")
        self.main_splitter.addWidget(self.tabs)

        self.ai_panel.close_requested.connect(lambda: self.ai_toolbar_btn.setChecked(False))
        self.ai_panel.setVisible(False)
        self.main_splitter.addWidget(self.ai_panel)
        self.main_splitter.setSizes([860, 460])

        root.addWidget(self.main_splitter, 1)
        self.setCentralWidget(central)

    def _build_story_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        self.why_banner.setWordWrap(True)
        self.why_banner.setTextFormat(Qt.TextFormat.PlainText)
        self.why_banner.setProperty("role", "caution")
        layout.addWidget(self.why_banner)
        layout.addLayout(self._build_story_nav())

        splitter = QSplitter(Qt.Orientation.Vertical)
        graph_split = QSplitter(Qt.Orientation.Horizontal)
        self.story_graph.node_selected.connect(self._on_story_node_selected)
        self.story_graph.node_activated.connect(self._on_story_node_activated)
        self.story_inspector.recenter_requested.connect(self._recenter_story)
        self.story_inspector.open_log_requested.connect(self._jump_to_log_line)
        self.story_inspector.ask_ai_requested.connect(self._ask_ai_story)
        self.story_inspector.event_highlighted.connect(self.story_graph.select_event)
        graph_split.addWidget(self.story_graph)
        graph_split.addWidget(self.story_inspector)
        graph_split.setStretchFactor(0, 3)
        graph_split.setStretchFactor(1, 2)
        graph_split.setSizes([820, 480])
        splitter.addWidget(graph_split)

        bottom = QWidget()
        b_layout = QVBoxLayout(bottom)
        b_layout.setContentsMargins(0, 0, 0, 0)
        clusters_lbl = QLabel("INCIDENT CLUSTERS — bursts of related errors; select one to build its story")
        clusters_lbl.setProperty("role", "section")
        b_layout.addWidget(clusters_lbl)

        sub_split = QSplitter(Qt.Orientation.Horizontal)
        self.timeline_table.setHorizontalHeaderLabels(
            ["Cluster", "Severity", "Start (UTC)", "Events", "Cascade Summary"]
        )
        self.timeline_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.timeline_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.timeline_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.timeline_table.setSortingEnabled(True)
        self.timeline_table.itemSelectionChanged.connect(self._show_selected_cluster)
        sub_split.addWidget(self.timeline_table)

        self.timeline_detail.setReadOnly(True)
        self.timeline_detail.setFont(mono(9))
        sub_split.addWidget(self.timeline_detail)
        sub_split.setSizes([580, 460])
        b_layout.addWidget(sub_split, 1)

        splitter.addWidget(bottom)
        splitter.setSizes([520, 170])
        layout.addWidget(splitter, 1)
        return page

    def _build_story_nav(self) -> QHBoxLayout:
        nav = QHBoxLayout()
        nav.setSpacing(8)
        self.story_back_btn.setProperty("role", "subtle")
        self.story_back_btn.setToolTip("Return to the previous focus event")
        self.story_back_btn.setEnabled(False)
        self.story_back_btn.clicked.connect(self._story_back)
        nav.addWidget(self.story_back_btn)
        self.story_path_lbl.setProperty("role", "muted")
        self.story_path_lbl.setWordWrap(True)
        self.story_path_lbl.setTextFormat(Qt.TextFormat.RichText)
        nav.addWidget(self.story_path_lbl, 1)
        help_btn = QPushButton("How is this graph built?")
        help_btn.setProperty("role", "subtle")
        help_btn.clicked.connect(self._show_story_help)
        nav.addWidget(help_btn)
        return nav

    def _build_sources_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)

        self.sources_table.setHorizontalHeaderLabels(["ID", "Name", "Kind", "Software", "Events", "Errors"])
        self.sources_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.sources_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.sources_table.setSortingEnabled(True)
        self.sources_sub.addTab(self.sources_table, "Ingested Log Sources")

        self.software_table.setHorizontalHeaderLabels(["Name", "Version", "Kind", "Status"])
        self.software_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.software_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.software_table.setSortingEnabled(True)
        self.sources_sub.addTab(self.software_table, "Installed Software && Services")

        self.gaps_table.setHorizontalHeaderLabels(["Target", "Reason", "Least-Privilege Recommendation"])
        self.gaps_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.gaps_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.gaps_table.setSortingEnabled(True)
        self.sources_sub.addTab(self.gaps_table, "Skipped / Access Gaps")

        layout.addWidget(self.sources_sub, 1)
        return page

    def _build_explorer_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)

        bar = QHBoxLayout()
        self.search_input.setPlaceholderText("Search across all collected raw logs (text or regex)...")
        self.search_input.returnPressed.connect(self._run_search)
        search_btn = QPushButton("Search")
        search_btn.setProperty("role", "primary")
        search_btn.clicked.connect(self._run_search)
        bar.addWidget(self.search_input, 1)
        bar.addWidget(self.regex_check)
        bar.addWidget(search_btn)
        layout.addLayout(bar)

        self.search_results.setReadOnly(True)
        self.search_results.setFont(mono(10))
        layout.addWidget(self.search_results, 1)
        return page

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent) -> None:
        dropped = [Path(u.toLocalFile()) for u in event.mimeData().urls() if u.isLocalFile()]
        if dropped:
            self._run_worker("upload", target_paths=dropped)

    def _set_ai_pane_visible(self, visible: bool) -> None:
        self.ai_panel.setVisible(visible)
        if visible:
            total = max(self.width(), 1200)
            self.main_splitter.setSizes([int(total * 0.62), int(total * 0.38)])
            self.ai_panel.prompt_edit.setFocus()

    def _open_ai_pane(self) -> None:
        if not self.ai_toolbar_btn.isChecked():
            self.ai_toolbar_btn.setChecked(True)
        else:
            self._set_ai_pane_visible(True)

    def _open_ai_raw(self) -> None:
        self._open_ai_pane()
        self.ai_panel.raw_data_check.setChecked(True)
        self.ai_panel.focus_with_prompt(
            "Inspect the RAW collected logs directly using get_raw_events and get_raw_log_tails "
            "(do not rely only on TARCAC's rules). Explain in plain English what issues exist, why they "
            "occurred, what to do next, cite exact log lines, and call save_rca."
        )

    def _ask_ai_finding(self, finding_id: str) -> None:
        finding = next((f for f in self.session.findings if f.finding_id == finding_id), None)
        if finding is None:
            self._open_ai_raw()
            return
        self._open_ai_pane()
        self.ai_panel.raw_data_check.setChecked(True)
        self.ai_panel.focus_with_prompt(
            f"Investigate '{finding.title}' ({finding.finding_id}) using BOTH raw logs "
            f"(get_raw_events / read_log_chunk) AND pivot_finding('{finding.finding_id}'). "
            "Verify from raw log lines WHY this happened (check crash dumps, storage health, recent updates, "
            "or drivers if live inspection is enabled). Explain clearly in plain English first, then cite exact "
            "raw evidence lines and call save_rca."
        )

    def _ask_ai_story(self) -> None:
        if self._current_pivot is None:
            self._open_ai_raw()
            return
        ev = self._current_pivot.pivot_event
        self._open_ai_pane()
        self.ai_panel.raw_data_check.setChecked(True)
        self.ai_panel.focus_with_prompt(
            f"Inspect the RAW log context around {ev.source_name}:{ev.line_number} ({ev.program}) using "
            f"read_log_chunk('{ev.source_id}', {max(1, ev.line_number - 25)}, 60) and "
            f"pivot_event('{ev.source_id}', {ev.line_number}). Return a clear plain-English answer with: "
            "1) Root Cause ('Why' it happened), 2) Cited raw log evidence, and 3) Concrete step-by-step Fix. "
            "Verify with read-only live inspection if enabled, and call save_rca."
        )

    def _jump_sources(self, sub_index: int) -> None:
        self.tabs.setCurrentIndex(_TAB_SOURCES)
        self.sources_sub.setCurrentIndex(sub_index)
        if sub_index == 0:
            self.sources_table.sortItems(5, Qt.SortOrder.DescendingOrder)

    def _on_window_changed(self, window: object) -> None:
        if isinstance(window, IncidentWindow):
            self.session.set_incident_window(window)
            self._refresh_views()
            self.statusBar().showMessage(
                f"Incident window updated: {window.describe(display_tz=self.session.source_tz)}"
            )

    def _on_tz_changed(self, tz: object) -> None:
        if isinstance(tz, tzinfo):
            self.session.set_source_timezone(tz)
            self._refresh_views()
            self.statusBar().showMessage(
                "Re-correlated naive machine-local logs against UTC/Zulu timestamps."
            )

    def _refresh_privilege_banner(self) -> None:
        priv = privilege.inspect_privileges()
        gaps = len(self.session.access_gaps)
        text = f"Privilege posture: {priv.summary}"
        if gaps:
            text += (
                f" | {gaps} protected log(s) skipped — click 'View Access Gaps' for least-privilege fixes."
            )
            self.priv_banner.setProperty("role", "caution")
        else:
            self.priv_banner.setProperty("role", "ok")
        self.gaps_jump_btn.setVisible(gaps > 0)
        self.priv_banner.setText(text)
        self.priv_banner.style().unpolish(self.priv_banner)
        self.priv_banner.style().polish(self.priv_banner)

    def _start_live_scan(self) -> None:
        dlg = ScanWindowDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        start_txt = dlg.start_edit.text().strip()
        end_txt = dlg.end_edit.text().strip()
        pad = dlg.pad_spin.value()
        tz = local_timezone()
        self.session.incident_window = IncidentWindow(
            start_utc=parse_user_timestamp(start_txt, default_tz=tz, end_of_period=False),
            end_utc=parse_user_timestamp(end_txt, default_tz=tz, end_of_period=True),
            padding_minutes=pad,
        )
        self.time_bar.set_window_fields(start_txt, end_txt, pad)
        self._run_worker("live", hours=dlg.hours_spin.value())

    def _upload_files(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(
            self,
            "Select Log Files or Archives",
            "",
            "Logs & Archives (*.log *.txt *.json *.jsonl *.xml *.csv *.zip *.tar *.tar.gz *.tgz *.gz);;All (*)",
        )
        if files:
            self._run_worker("upload", target_paths=[Path(f) for f in files])

    def _upload_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Select Log Folder")
        if folder:
            self._run_worker("upload", target_paths=[Path(folder)])

    def _start_privileged_collect(self) -> None:
        reply = QMessageBox.question(
            self,
            "Scoped Read-Only Privileged Collection",
            "TARCAC will launch a single, read-only `tarcac collect` step with elevated privileges to "
            "capture protected system logs into a temporary ZIP bundle, then analyze it unprivileged.\n\n"
            "No system settings or logs will be modified. Continue?",
        )
        if reply == QMessageBox.StandardButton.Yes:
            self._run_worker("privileged")

    def _run_worker(self, mode: str, target_paths: list[Path] | None = None, hours: int = 24) -> None:
        if self._worker and self._worker.isRunning():
            return
        self.statusBar().showMessage(f"Running {mode}...")
        self._worker = _ScanWorker(self.session, mode, target_paths=target_paths, hours=hours)
        self._worker.finished_ok.connect(self._on_worker_done)
        self._worker.failed_err.connect(self._on_worker_failed)
        self._worker.start()

    def _on_worker_done(self) -> None:
        self._refresh_views()
        if self.session.findings:
            top = self.session.pivot_finding(self.session.findings[0].finding_id)
            if top:
                self._display_pivot(top)
        counts = self.session.summary_counts()
        self.statusBar().showMessage(
            f"Done: {counts['sources']} sources, {counts['events']} active events, {counts['findings']} findings."
        )

    def _on_worker_failed(self, msg: str, exc: object) -> None:
        self.statusBar().showMessage("Operation failed — see error report.")
        err = exc if isinstance(exc, BaseException) else None
        self.show_error("Collection / Analysis Failed", msg, err, getattr(err, "hint", ""))

    def _refresh_views(self) -> None:
        self.time_bar.set_tz_summary(self.session.timezone_summary())
        self._refresh_privilege_banner()
        self.overview_pane.refresh()
        self._refresh_timeline_table()
        self._refresh_sources_tables()

    @property
    def current_story(self) -> PivotReport | None:
        """The Story Graph currently shown (``None`` until a problem has been pivoted)."""
        return self._current_pivot

    def open_story_for_finding(self, fid: str) -> None:
        """Build a fresh Story Graph for finding ``fid`` and switch to the Story Graph tab."""
        if not fid:
            return
        pivot = self.session.pivot_finding(fid)
        if pivot is None:
            self.statusBar().showMessage(
                "This item comes from live system metrics (no individual log line to pivot)."
            )
            return
        self._display_pivot(pivot)
        self.tabs.setCurrentIndex(_TAB_STORY)

    def _display_pivot(self, pivot: PivotReport) -> None:
        """Start a fresh story centered on ``pivot`` (clears the Back history)."""
        self._pivot_history = [pivot]
        self._render_story(pivot)

    def _recenter_story(self, source_id: str, line_number: int) -> None:
        """Make another event the focus: rebuild the story around it and remember the path for Back."""
        pivot = self.session.pivot_event(source_id, line_number)
        if pivot is None:
            self.statusBar().showMessage("That event is no longer in the collected logs.")
            return
        self._pivot_history.append(pivot)
        self._render_story(pivot)
        self.statusBar().showMessage(
            f"Story re-centered on {pivot.pivot_event.program}. Boxes now show what happened before/after "
            "THIS event. Use '◀ Back' to return."
        )

    def _story_back(self) -> None:
        if len(self._pivot_history) < 2:
            return
        self._pivot_history.pop()
        self._render_story(self._pivot_history[-1])
        self.statusBar().showMessage("Returned to the previous focus event.")

    def _render_story(self, pivot: PivotReport) -> None:
        self._current_pivot = pivot
        self.why_banner.setText(f"What TARCAC found around the focus event: {pivot.why_summary}")
        self.story_graph.render_report(pivot)
        self.story_inspector.set_report(pivot)
        self.story_back_btn.setEnabled(len(self._pivot_history) > 1)
        self.story_path_lbl.setText(self._story_path_html())
        self.timeline_detail.setPlainText(self._story_text(pivot))

    def _story_path_html(self) -> str:
        steps = []
        for idx, report in enumerate(self._pivot_history):
            ev = report.pivot_event
            when = ev.timestamp.strftime("%H:%M:%S") if ev.timestamp else "?"
            text = html.escape(f"{clean_text(ev.program, 36)} @ {when}")  # log text is never rendered as HTML
            steps.append(f"<b>{text}</b>" if idx == len(self._pivot_history) - 1 else text)
        return "Investigation path: " + " &nbsp;&rarr;&nbsp; ".join(steps)

    @staticmethod
    def _story_text(pivot: PivotReport) -> str:
        sections = [
            (f"Before (last {BEFORE_WINDOW_SECONDS // 60} min)", pivot.preceding_events),
            (f"After (next {AFTER_WINDOW_SECONDS} s)", pivot.following_events),
            ("Same component", pivot.entity_matches),
            ("Same event, other times", pivot.recurrences),
        ]
        lines = [
            f"Focus event: [{pivot.pivot_event.source_name}:{pivot.pivot_event.line_number}] {pivot.pivot_event.program}",
            pivot.pivot_event.message,
        ]
        for title, events in sections:
            lines += ["", f"{title} ({len(events)}):"]
            lines += [f"  [{e.source_name}:{e.line_number}] {e.program}: {e.message[:200]}" for e in events]
        return "\n".join(lines)

    def _on_story_node_selected(self, node: object) -> None:
        if isinstance(node, StoryNode):
            self.story_inspector.show_node(node)

    def _on_story_node_activated(self, node: object) -> None:
        if isinstance(node, StoryNode) and node.role != "pivot":
            self._recenter_story(node.source_id, node.line_number)

    def _show_story_help(self) -> None:
        QMessageBox.information(self, "How the Story Graph is built", _STORY_HELP)

    def _jump_to_log_line(self, source_id: str, line_number: int) -> None:
        try:
            src, lines = self.session.read_chunk(source_id, start_line=max(1, line_number - 15), count=40)
        except Exception as exc:  # noqa: BLE001
            self.show_error("Log Lookup Failed", str(exc), exc, "")
            return
        rendered = [f"=== {src.name} (around line {line_number}) ==="]
        for num, text in lines:
            prefix = ">>>" if num == line_number else "   "
            rendered.append(f"{prefix} {num:>6}: {text}")
        self.search_results.setPlainText("\n".join(rendered))
        self.tabs.setCurrentIndex(_TAB_EXPLORER)

    def _refresh_timeline_table(self) -> None:
        self.timeline_table.setSortingEnabled(False)
        self.timeline_table.setRowCount(len(self.session.timeline))
        for idx, c in enumerate(self.session.timeline):
            self.timeline_table.setItem(idx, 0, QTableWidgetItem(c.cluster_id))
            self.timeline_table.setItem(idx, 1, QTableWidgetItem(c.severity.value.upper()))
            self.timeline_table.setItem(idx, 2, QTableWidgetItem(c.start_time))
            self.timeline_table.setItem(idx, 3, NumericTableItem(c.event_count))
            self.timeline_table.setItem(idx, 4, QTableWidgetItem(c.cascade_summary))
        self.timeline_table.setSortingEnabled(True)

    def _show_selected_cluster(self) -> None:
        row = self.timeline_table.currentRow()
        if row < 0:
            return
        cid_item = self.timeline_table.item(row, 0)
        if not cid_item:
            return
        cluster = next((c for c in self.session.timeline if c.cluster_id == cid_item.text()), None)
        if cluster is None:
            return
        pivot = self.session.pivot_event(cluster.trigger_event.source_id, cluster.trigger_event.line_number)
        if pivot:
            self._display_pivot(pivot)

    def _refresh_sources_tables(self) -> None:
        sources = self.session.sources()
        self.sources_table.setSortingEnabled(False)
        self.sources_table.setRowCount(len(sources))
        for idx, s in enumerate(sources):
            self.sources_table.setItem(idx, 0, QTableWidgetItem(s.source_id))
            self.sources_table.setItem(idx, 1, QTableWidgetItem(s.name))
            self.sources_table.setItem(idx, 2, QTableWidgetItem(s.kind))
            self.sources_table.setItem(idx, 3, QTableWidgetItem(s.software))
            self.sources_table.setItem(idx, 4, NumericTableItem(s.event_count))
            self.sources_table.setItem(idx, 5, NumericTableItem(s.error_count))
        self.sources_table.setSortingEnabled(True)

        self.software_table.setSortingEnabled(False)
        self.software_table.setRowCount(len(self.session.software))
        for idx, sw in enumerate(self.session.software):
            for col, text in enumerate((sw.name, sw.version, sw.kind, sw.status)):
                self.software_table.setItem(idx, col, QTableWidgetItem(text))
        self.software_table.setSortingEnabled(True)

        self.gaps_table.setSortingEnabled(False)
        self.gaps_table.setRowCount(len(self.session.access_gaps))
        for idx, gap in enumerate(self.session.access_gaps):
            for col, text in enumerate((gap.target, gap.reason, gap.least_privilege_hint)):
                self.gaps_table.setItem(idx, col, QTableWidgetItem(text))
        self.gaps_table.setSortingEnabled(True)

    def _run_search(self) -> None:
        query = self.search_input.text().strip()
        if not query:
            return
        try:
            hits = self.session.search(query, use_regex=self.regex_check.isChecked(), context_lines=2)
        except Exception as exc:  # noqa: BLE001
            self.show_error("Search Error", str(exc), exc, "Check your regular expression syntax.")
            return
        if not hits:
            self.search_results.setPlainText("No matches found.")
            return
        blocks: list[str] = []
        for hit in hits:
            block = [f"=== {hit.source_name}:{hit.line_number} ==="]
            block.extend(f"  {b}" for b in hit.context_before)
            block.append(f"> {hit.line}")
            block.extend(f"  {a}" for a in hit.context_after)
            blocks.append("\n".join(block))
        self.search_results.setPlainText("\n\n".join(blocks))

    def _export_report(self) -> None:
        name = time.strftime("tarcac-report-%Y%m%d-%H%M.md")
        path, selected = QFileDialog.getSaveFileName(
            self,
            "Export Troubleshooting Report",
            name,
            "Markdown (*.md);;JSON (*.json)",
        )
        if not path:
            return
        try:
            target = Path(path)
            if selected.startswith("JSON") or target.suffix.lower() == ".json":
                target.write_text(json.dumps(self.session.to_dict(redact=True), indent=2), "utf-8")
            else:
                target.write_text(self.session.export_markdown(redact=True), "utf-8")
        except OSError as exc:
            self.show_error("Export Failed", f"Could not write report: {exc}", exc, "")
        else:
            self.statusBar().showMessage(f"Exported redacted report to {target.name}")

    def _toggle_theme(self) -> None:
        self._theme_name = "light" if self._theme_name == "dark" else "dark"
        save_theme_name(self._theme_name)
        apply_theme(self._app, self._theme_name)
        self.story_graph.set_theme(self._theme_name)
        self._refresh_privilege_banner()
        self.overview_pane.refresh()

    def _show_about(self) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("About TARCAC")
        dialog.resize(820, 520)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(10)

        title = QLabel(f"TARCAC {__version__} — Troubleshooting and Root Cause Analysis Checker")
        title.setProperty("role", "heading")
        layout.addWidget(title)

        meta = QLabel(f"{credits.COPYRIGHT} | MIT License | Data folder: {paths.find_folder()[0]}")
        meta.setWordWrap(True)
        meta.setProperty("role", "muted")
        layout.addWidget(meta)

        intro = QLabel("Open-source projects and libraries credited in TARCAC:")
        intro.setProperty("role", "muted")
        layout.addWidget(intro)

        table = QTableWidget(len(credits.CREDITS), 4)
        table.setHorizontalHeaderLabels(["Project", "Authors", "License", "Role"])
        table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        for idx, item in enumerate(credits.CREDITS):
            for col, text in enumerate((item.name, item.by, item.license, item.use)):
                table.setItem(idx, col, QTableWidgetItem(text))
        layout.addWidget(table, 1)

        buttons = QHBoxLayout()
        lic_btn = QPushButton("Licenses...")
        lic_btn.clicked.connect(self._show_licenses)
        buttons.addWidget(lic_btn)
        buttons.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(dialog.accept)
        buttons.addWidget(close_btn)
        layout.addLayout(buttons)
        dialog.exec()

    def _show_licenses(self) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("TARCAC Licenses & Notices")
        dialog.resize(780, 540)
        layout = QVBoxLayout(dialog)
        viewer = QPlainTextEdit(paths.licenses_text())
        viewer.setReadOnly(True)
        viewer.setFont(mono(9))
        layout.addWidget(viewer, 1)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(dialog.accept)
        layout.addWidget(close_btn)
        dialog.exec()

    def open_log(self) -> None:
        self._log_window.show()
        self._log_window.raise_()
        self._log_window.activateWindow()

    def show_error(self, title: str, message: str, exc: BaseException | None = None, hint: str = "") -> None:
        dialog = ErrorFeedbackDialog(title, message, exc, hint=hint, parent=self, open_log_cb=self.open_log)
        dialog.exec()


def launch() -> int:
    """Start the PySide6 desktop GUI."""
    log.catch_everything()
    log.note("gui", f"Starting TARCAC {__version__}")
    app = QApplication(sys.argv)
    app.setApplicationName("TARCAC")
    app.setApplicationVersion(__version__)
    window = MainWindow(app)
    window.show()
    return app.exec()
