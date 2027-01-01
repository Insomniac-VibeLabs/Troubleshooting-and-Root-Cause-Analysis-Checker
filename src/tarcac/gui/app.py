# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Main PySide6 desktop window for TARCAC (Troubleshooting and Root Cause Analysis Checker)."""

from __future__ import annotations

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
    QComboBox,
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
from tarcac.core.pivot import PivotReport, StoryNode
from tarcac.core.session import Session
from tarcac.core.time_utils import IncidentWindow, local_timezone, parse_user_timestamp
from tarcac.gui.ai_panel import AiPanel
from tarcac.gui.feedback import ErrorFeedbackDialog, LogWindow
from tarcac.gui.story_graph import StoryGraphWidget
from tarcac.gui.theme import app_icon, apply_theme, load_theme_name, mono, save_theme_name
from tarcac.gui.window_bar import ClickableMetricCard, NumericTableItem, ScanWindowDialog, TimeWindowBar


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
    """TARCAC main desktop application window."""

    def __init__(self, app: QApplication):
        super().__init__()
        self._app = app
        self._theme_name = load_theme_name()
        apply_theme(self._app, self._theme_name)
        self.setWindowTitle(f"TARCAC {__version__} — Troubleshooting & Root Cause Analysis Checker")
        self.setWindowIcon(app_icon())
        self.resize(1300, 840)
        self.setAcceptDrops(True)

        self.session = Session()
        self._log_window = LogWindow(self)
        self._worker: _ScanWorker | None = None
        self._selected_story_node: StoryNode | None = None
        self._current_pivot: PivotReport | None = None

        self._build_toolbar()
        self._build_body()
        self._refresh_privilege_banner()
        self.statusBar().showMessage("Ready. Scan this system or drag & drop log files / archives.")

    def _build_toolbar(self) -> None:
        bar = QToolBar("Main")
        bar.setMovable(False)
        self.addToolBar(bar)

        brand = QLabel("TARCAC")
        brand.setProperty("role", "heading")
        brand.setContentsMargins(6, 0, 14, 0)
        bar.addWidget(brand)

        self._add_action(bar, "Scan This System", self._start_live_scan)
        self._add_action(bar, "Upload Logs / Archive...", self._upload_files)
        self._add_action(bar, "Upload Folder...", self._upload_folder)
        self._add_action(bar, "Scoped Privileged Collect...", self._start_privileged_collect)
        bar.addSeparator()

        ai_btn = QPushButton("Investigate with AI")
        ai_btn.setProperty("role", "ai")
        ai_btn.setToolTip("Open AI Root Cause Investigation (local GGUF, Ollama, LM Studio, HTTPS, or MCP)")
        ai_btn.clicked.connect(self._open_ai_general)
        bar.addWidget(ai_btn)

        bar.addSeparator()
        self._add_action(bar, "Export Report...", self._export_report)

        log_act = self._add_action(bar, "Diagnostic Log", self.open_log)
        log_act.setShortcut(QKeySequence("Ctrl+L"))
        self._add_action(bar, "Switch Theme", self._toggle_theme)
        self._add_action(bar, "About", self._show_about)

    def _add_action(self, bar: QToolBar, label: str, slot: object) -> QAction:
        action = QAction(label, self)
        action.triggered.connect(slot)  # type: ignore[arg-type]
        bar.addAction(action)
        return action

    def _build_body(self) -> None:
        central = QWidget()
        root = QVBoxLayout(central)
        root.setContentsMargins(14, 10, 14, 10)
        root.setSpacing(8)

        self.priv_banner = QLabel("")
        self.priv_banner.setWordWrap(True)
        root.addWidget(self.priv_banner)

        self.time_bar = TimeWindowBar(self)
        self.time_bar.window_changed.connect(self._on_window_changed)
        self.time_bar.timezone_changed.connect(self._on_tz_changed)
        root.addWidget(self.time_bar)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_overview_tab(), "Overview")
        self.tabs.addTab(self._build_findings_tab(), "Low-Hanging Fruit")
        self.tabs.addTab(self._build_story_tab(), "Story Graph & Timeline")
        self.tabs.addTab(self._build_sources_tab(), "Sources & Software")
        self.tabs.addTab(self._build_explorer_tab(), "Log Explorer")
        self.ai_panel = AiPanel(self.session, self.show_error, self._refresh_views)
        self.tabs.addTab(self.ai_panel, "AI Investigation")
        root.addWidget(self.tabs, 1)
        self.setCentralWidget(central)

    def _build_overview_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        hint = QLabel("Click any metric card below to jump straight to those items sorted by impact:")
        hint.setProperty("role", "muted")
        layout.addWidget(hint)

        cards_row = QHBoxLayout()
        self._cards: dict[str, ClickableMetricCard] = {}
        card_specs = (
            (
                "critical",
                "Critical",
                "Filter Low-Hanging Fruit to Critical issues",
                lambda: self._jump_findings("critical"),
            ),
            ("errors", "Errors", "Filter Low-Hanging Fruit to Errors", lambda: self._jump_findings("error")),
            (
                "warnings",
                "Warnings",
                "Filter Low-Hanging Fruit to Warnings",
                lambda: self._jump_findings("warning"),
            ),
            (
                "clusters",
                "Incident Clusters",
                "Open Story Graph & Correlated Timeline",
                lambda: self.tabs.setCurrentIndex(2),
            ),
            ("sources", "Log Sources", "Open Sources sorted by error count", lambda: self._jump_sources(0)),
            (
                "access_gaps",
                "Access Gaps",
                "Open skipped protected logs & least-privilege fixes",
                lambda: self._jump_sources(2),
            ),
        )
        for key, title, tip, cb in card_specs:
            card = ClickableMetricCard(title, tip, cb, self)
            self._cards[key] = card
            cards_row.addWidget(card)
        layout.addLayout(cards_row)

        self.overview_text = QPlainTextEdit()
        self.overview_text.setReadOnly(True)
        self.overview_text.setFont(mono(10))
        self.overview_text.setPlaceholderText(
            "Click 'Scan This System' for a least-privilege read-only scan, or upload/drop log files or ZIP/tar archives."
        )
        layout.addWidget(self.overview_text, 1)
        return page

    def _build_findings_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)

        filter_row = QHBoxLayout()
        filter_row.addWidget(QLabel("Severity:"))
        self.sev_filter = QComboBox()
        self.sev_filter.addItems(["All", "critical", "error", "warning"])
        self.sev_filter.currentTextChanged.connect(self._refresh_findings_table)
        filter_row.addWidget(self.sev_filter)
        filter_row.addStretch(1)

        self.pivot_btn = QPushButton("Pivot Across Logs & Show Story Graph")
        self.pivot_btn.setProperty("role", "primary")
        self.pivot_btn.clicked.connect(self._pivot_selected_finding)
        filter_row.addWidget(self.pivot_btn)

        self.ai_finding_btn = QPushButton("Investigate Selected with AI")
        self.ai_finding_btn.setProperty("role", "ai")
        self.ai_finding_btn.clicked.connect(self._ask_ai_selected_finding)
        filter_row.addWidget(self.ai_finding_btn)
        layout.addLayout(filter_row)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.findings_table = QTableWidget(0, 6)
        self.findings_table.setHorizontalHeaderLabels(
            ["ID", "Severity", "Category", "Rule", "Count", "Title"]
        )
        self.findings_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.findings_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.findings_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.findings_table.setSortingEnabled(True)
        self.findings_table.itemSelectionChanged.connect(self._show_selected_finding)
        self.findings_table.doubleClicked.connect(self._pivot_selected_finding)
        splitter.addWidget(self.findings_table)

        self.finding_detail = QPlainTextEdit()
        self.finding_detail.setReadOnly(True)
        self.finding_detail.setFont(mono(10))
        splitter.addWidget(self.finding_detail)
        splitter.setSizes([340, 260])
        layout.addWidget(splitter, 1)
        return page

    def _build_story_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        self.why_banner = QLabel(
            "Select any Finding and click 'Pivot Across Logs & Show Story Graph' (or select a Timeline cluster below) "
            "to trace preceding causes and cascading symptoms across all logs."
        )
        self.why_banner.setWordWrap(True)
        self.why_banner.setProperty("role", "caution")
        layout.addWidget(self.why_banner)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.story_graph = StoryGraphWidget(self._theme_name, self)
        self.story_graph.node_selected.connect(self._on_story_node_selected)
        splitter.addWidget(self.story_graph)

        bottom = QWidget()
        b_layout = QVBoxLayout(bottom)
        b_layout.setContentsMargins(0, 0, 0, 0)

        node_actions = QHBoxLayout()
        self.repivot_btn = QPushButton("Re-Pivot on Selected Node")
        self.repivot_btn.clicked.connect(self._repivot_selected_node)
        self.jump_log_btn = QPushButton("Inspect Node in Log Explorer")
        self.jump_log_btn.clicked.connect(self._jump_selected_node_to_log)
        self.ai_story_btn = QPushButton("Hand Story Chain to AI")
        self.ai_story_btn.setProperty("role", "ai")
        self.ai_story_btn.clicked.connect(self._ask_ai_story)
        node_actions.addWidget(self.repivot_btn)
        node_actions.addWidget(self.jump_log_btn)
        node_actions.addWidget(self.ai_story_btn)
        node_actions.addStretch(1)
        b_layout.addLayout(node_actions)

        sub_split = QSplitter(Qt.Orientation.Horizontal)
        self.timeline_table = QTableWidget(0, 5)
        self.timeline_table.setHorizontalHeaderLabels(
            ["Cluster", "Severity", "Start (UTC)", "Events", "Cascade Summary"]
        )
        self.timeline_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.timeline_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.timeline_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.timeline_table.setSortingEnabled(True)
        self.timeline_table.itemSelectionChanged.connect(self._show_selected_cluster)
        sub_split.addWidget(self.timeline_table)

        self.timeline_detail = QPlainTextEdit()
        self.timeline_detail.setReadOnly(True)
        self.timeline_detail.setFont(mono(9))
        sub_split.addWidget(self.timeline_detail)
        sub_split.setSizes([580, 460])
        b_layout.addWidget(sub_split, 1)

        splitter.addWidget(bottom)
        splitter.setSizes([310, 290])
        layout.addWidget(splitter, 1)
        return page

    def _build_sources_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)

        self.sources_sub = QTabWidget()
        self.sources_table = QTableWidget(0, 6)
        self.sources_table.setHorizontalHeaderLabels(["ID", "Name", "Kind", "Software", "Events", "Errors"])
        self.sources_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.sources_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.sources_table.setSortingEnabled(True)
        self.sources_sub.addTab(self.sources_table, "Ingested Log Sources")

        self.software_table = QTableWidget(0, 4)
        self.software_table.setHorizontalHeaderLabels(["Name", "Version", "Kind", "Status"])
        self.software_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.software_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.software_table.setSortingEnabled(True)
        self.sources_sub.addTab(self.software_table, "Installed Software & Services")

        self.gaps_table = QTableWidget(0, 3)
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
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search across all collected logs (text or regex)...")
        self.search_input.returnPressed.connect(self._run_search)
        self.regex_check = QCheckBox("Regex")
        search_btn = QPushButton("Search")
        search_btn.setProperty("role", "primary")
        search_btn.clicked.connect(self._run_search)
        bar.addWidget(self.search_input, 1)
        bar.addWidget(self.regex_check)
        bar.addWidget(search_btn)
        layout.addLayout(bar)

        self.search_results = QPlainTextEdit()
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

    def _jump_findings(self, severity: str) -> None:
        self.sev_filter.setCurrentText(severity)
        self.tabs.setCurrentIndex(1)
        self.findings_table.sortItems(4, Qt.SortOrder.DescendingOrder)

    def _jump_sources(self, sub_index: int) -> None:
        self.tabs.setCurrentIndex(3)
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
            text += f" | {gaps} protected log(s) skipped — click the 'Access Gaps' card for least-privilege fixes."
            self.priv_banner.setProperty("role", "caution")
        else:
            self.priv_banner.setProperty("role", "ok")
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
            start_utc=parse_user_timestamp(start_txt, default_tz=tz),
            end_utc=parse_user_timestamp(end_txt, default_tz=tz),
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
        counts = self.session.summary_counts()
        for key, card in self._cards.items():
            card.set_value(counts.get(key, 0), alert=key == "critical")
        self.time_bar.set_tz_summary(self.session.timezone_summary())
        self._refresh_privilege_banner()
        self.overview_text.setPlainText(self.session.export_markdown(redact=False))
        self._refresh_findings_table()
        self._refresh_timeline_table()
        self._refresh_sources_tables()

    def _selected_finding_id(self) -> str:
        row = self.findings_table.currentRow()
        if row < 0:
            return ""
        item = self.findings_table.item(row, 0)
        return item.text() if item else ""

    def _refresh_findings_table(self) -> None:
        want = self.sev_filter.currentText()
        rows = [f for f in self.session.findings if want in ("All", f.severity.value)]
        self.findings_table.setSortingEnabled(False)
        self.findings_table.setRowCount(len(rows))
        for idx, f in enumerate(rows):
            self.findings_table.setItem(idx, 0, QTableWidgetItem(f.finding_id))
            self.findings_table.setItem(idx, 1, QTableWidgetItem(f.severity.value.upper()))
            self.findings_table.setItem(idx, 2, QTableWidgetItem(f.category))
            self.findings_table.setItem(idx, 3, QTableWidgetItem(f.rule_id))
            self.findings_table.setItem(idx, 4, NumericTableItem(f.occurrences))
            self.findings_table.setItem(idx, 5, QTableWidgetItem(f.title))
        self.findings_table.setSortingEnabled(True)

    def _show_selected_finding(self) -> None:
        fid = self._selected_finding_id()
        finding = next((f for f in self.session.findings if f.finding_id == fid), None)
        if finding is None:
            return
        pivot = self.session.pivot_finding(fid)
        lines = [
            f"[{finding.severity.value.upper()}] {finding.title} ({finding.rule_id})",
            f"Category: {finding.category} | Occurrences: {finding.occurrences} | Window: {finding.first_seen} -> {finding.last_seen}",
            "",
            f"Diagnosis / Why: {finding.likely_cause}",
        ]
        if pivot:
            lines.extend(["", f"Cross-Log Pivot: {pivot.why_summary}"])
            if pivot.extracted_entities:
                lines.append(f"Linked Entities: {', '.join(pivot.extracted_entities)}")
        lines.extend(
            [
                "",
                "Suggested next steps:",
                *(f"  - {step}" for step in finding.next_steps),
                "",
                "Sample evidence:",
                *(
                    f"  [{ev.source_name}:{ev.line_number}] ({ev.timestamp}) {ev.excerpt}"
                    for ev in finding.evidence
                ),
            ]
        )
        self.finding_detail.setPlainText("\n".join(lines))

    def _pivot_selected_finding(self) -> None:
        fid = self._selected_finding_id()
        if not fid:
            return
        pivot = self.session.pivot_finding(fid)
        if pivot is None:
            self.statusBar().showMessage(
                "This finding comes from the system snapshot (no individual log line to pivot)."
            )
            return
        self._display_pivot(pivot)
        self.tabs.setCurrentIndex(2)

    def _display_pivot(self, pivot: PivotReport) -> None:
        self._current_pivot = pivot
        self._selected_story_node = None
        self.why_banner.setText(f"Root-Cause Chain: {pivot.why_summary}")
        self.story_graph.render_report(pivot)
        lines = [
            f"Pivot Event: [{pivot.pivot_event.source_name}:{pivot.pivot_event.line_number}] "
            f"{pivot.pivot_event.program}",
            pivot.pivot_event.message,
            "",
            f"Preceding warning/error events ({len(pivot.preceding_events)}):",
            *(
                f"  [{e.source_name}:{e.line_number}] {e.program}: {e.message[:200]}"
                for e in pivot.preceding_events
            ),
            "",
            f"Related cross-log entity matches ({len(pivot.entity_matches)}):",
            *(
                f"  [{e.source_name}:{e.line_number}] {e.program}: {e.message[:200]}"
                for e in pivot.entity_matches
            ),
        ]
        self.timeline_detail.setPlainText("\n".join(lines))

    def _on_story_node_selected(self, node: object) -> None:
        if not isinstance(node, StoryNode):
            return
        self._selected_story_node = node
        self.timeline_detail.setPlainText(
            f"Selected Story Node [{node.role.upper()}]\n"
            f"Source: {node.source_name}:{node.line_number} ({node.program})\n"
            f"Timestamp: {node.timestamp}\n"
            f"Event ID: {node.event_id or 'n/a'}\n\n"
            f"{node.detail}"
        )

    def _repivot_selected_node(self) -> None:
        if self._selected_story_node is None:
            return
        node = self._selected_story_node
        pivot = self.session.pivot_event(node.source_id, node.line_number)
        if pivot:
            self._display_pivot(pivot)

    def _jump_selected_node_to_log(self) -> None:
        if self._selected_story_node is None:
            return
        node = self._selected_story_node
        try:
            src, lines = self.session.read_chunk(
                node.source_id, start_line=max(1, node.line_number - 15), count=40
            )
        except Exception as exc:  # noqa: BLE001
            self.show_error("Log Lookup Failed", str(exc), exc, "")
            return
        rendered = [f"=== {src.name} (around line {node.line_number}) ==="]
        for num, text in lines:
            prefix = ">>>" if num == node.line_number else "   "
            rendered.append(f"{prefix} {num:>6}: {text}")
        self.search_results.setPlainText("\n".join(rendered))
        self.tabs.setCurrentIndex(4)

    def _open_ai_general(self) -> None:
        self.tabs.setCurrentIndex(5)
        self.ai_panel.prompt_edit.setFocus()

    def _ask_ai_selected_finding(self) -> None:
        fid = self._selected_finding_id()
        finding = next((f for f in self.session.findings if f.finding_id == fid), None)
        if finding is None:
            self._open_ai_general()
            return
        prompt = (
            f"Investigate finding {finding.finding_id} ({finding.rule_id}: {finding.title}). "
            f"Call pivot_finding('{finding.finding_id}') first, inspect preceding events and cross-log entities, "
            "and if live host inspection is enabled, check crash dumps, storage health, recent updates, and drivers "
            "to determine WHY this occurred. Cite exact evidence and call save_rca."
        )
        self.ai_panel.focus_with_prompt(prompt)
        self.tabs.setCurrentIndex(5)

    def _ask_ai_story(self) -> None:
        if self._current_pivot is None:
            self._open_ai_general()
            return
        ev = self._current_pivot.pivot_event
        prompt = (
            f"Investigate the Story Graph around {ev.source_name}:{ev.line_number} ({ev.program}). "
            f"Call pivot_event('{ev.source_id}', {ev.line_number}), trace why this event occurred across logs, "
            "and use read-only live host inspection tools (if enabled) to verify hardware/driver/update causes. "
            "Call save_rca with your conclusion."
        )
        self.ai_panel.focus_with_prompt(prompt)
        self.tabs.setCurrentIndex(5)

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
