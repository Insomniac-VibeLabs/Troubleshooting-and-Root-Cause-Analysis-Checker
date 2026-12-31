# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Main PySide6 desktop window for TARCAC (Troubleshooting and Root Cause Analysis Checker)."""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QAction, QDragEnterEvent, QDropEvent, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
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
from tarcac.core.session import Session
from tarcac.gui.ai_panel import AiPanel
from tarcac.gui.feedback import ErrorFeedbackDialog, LogWindow
from tarcac.gui.theme import app_icon, apply_theme, load_theme_name, mono, save_theme_name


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


def _stat_card(title: str) -> tuple[QFrame, QLabel]:
    frame = QFrame()
    frame.setProperty("role", "card")
    vbox = QVBoxLayout(frame)
    vbox.setContentsMargins(12, 10, 12, 10)
    num = QLabel("0")
    num.setProperty("role", "number")
    lbl = QLabel(title)
    lbl.setProperty("role", "muted")
    vbox.addWidget(num)
    vbox.addWidget(lbl)
    return frame, num


class MainWindow(QMainWindow):
    """TARCAC main desktop application window."""

    def __init__(self, app: QApplication):
        super().__init__()
        self._app = app
        self._theme_name = load_theme_name()
        apply_theme(self._app, self._theme_name)
        self.setWindowTitle(f"TARCAC {__version__} — Troubleshooting & Root Cause Analysis Checker")
        self.setWindowIcon(app_icon())
        self.resize(1240, 800)
        self.setAcceptDrops(True)

        self.session = Session()
        self._log_window = LogWindow(self)
        self._worker: _ScanWorker | None = None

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
        root.setSpacing(10)

        self.priv_banner = QLabel("")
        self.priv_banner.setWordWrap(True)
        root.addWidget(self.priv_banner)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_overview_tab(), "Overview")
        self.tabs.addTab(self._build_findings_tab(), "Low-Hanging Fruit")
        self.tabs.addTab(self._build_timeline_tab(), "Correlated Timeline")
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
        layout.setSpacing(12)

        cards_row = QHBoxLayout()
        self._card_vals: dict[str, QLabel] = {}
        for key, title in (
            ("critical", "Critical"),
            ("errors", "Errors"),
            ("warnings", "Warnings"),
            ("clusters", "Incident Clusters"),
            ("sources", "Log Sources"),
            ("access_gaps", "Access Gaps"),
        ):
            card, num = _stat_card(title)
            self._card_vals[key] = num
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
        layout.addLayout(filter_row)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.findings_table = QTableWidget(0, 6)
        self.findings_table.setHorizontalHeaderLabels(
            ["ID", "Severity", "Category", "Rule", "Count", "Title"]
        )
        self.findings_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.findings_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.findings_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.findings_table.itemSelectionChanged.connect(self._show_selected_finding)
        splitter.addWidget(self.findings_table)

        self.finding_detail = QPlainTextEdit()
        self.finding_detail.setReadOnly(True)
        self.finding_detail.setFont(mono(10))
        splitter.addWidget(self.finding_detail)
        splitter.setSizes([380, 220])
        layout.addWidget(splitter, 1)
        return page

    def _build_timeline_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.timeline_table = QTableWidget(0, 5)
        self.timeline_table.setHorizontalHeaderLabels(
            ["Cluster", "Severity", "Start (UTC)", "Events", "Cascade Summary"]
        )
        self.timeline_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.timeline_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.timeline_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.timeline_table.itemSelectionChanged.connect(self._show_selected_cluster)
        splitter.addWidget(self.timeline_table)

        self.timeline_detail = QPlainTextEdit()
        self.timeline_detail.setReadOnly(True)
        self.timeline_detail.setFont(mono(10))
        splitter.addWidget(self.timeline_detail)
        splitter.setSizes([340, 260])
        layout.addWidget(splitter, 1)
        return page

    def _build_sources_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)

        sub = QTabWidget()
        self.sources_table = QTableWidget(0, 6)
        self.sources_table.setHorizontalHeaderLabels(["ID", "Name", "Kind", "Software", "Events", "Errors"])
        self.sources_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.sources_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        sub.addTab(self.sources_table, "Ingested Log Sources")

        self.software_table = QTableWidget(0, 4)
        self.software_table.setHorizontalHeaderLabels(["Name", "Version", "Kind", "Status"])
        self.software_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.software_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        sub.addTab(self.software_table, "Installed Software & Services")

        self.gaps_table = QTableWidget(0, 3)
        self.gaps_table.setHorizontalHeaderLabels(["Target", "Reason", "Least-Privilege Recommendation"])
        self.gaps_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.gaps_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        sub.addTab(self.gaps_table, "Skipped / Access Gaps")

        layout.addWidget(sub, 1)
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

    def _refresh_privilege_banner(self) -> None:
        priv = privilege.inspect_privileges()
        gaps = len(self.session.access_gaps)
        text = f"Privilege posture: {priv.summary}"
        if gaps:
            text += f" | {gaps} protected log(s) skipped — see 'Sources & Software -> Skipped / Access Gaps'."
            self.priv_banner.setProperty("role", "caution")
        else:
            self.priv_banner.setProperty("role", "ok")
        self.priv_banner.setText(text)
        self.priv_banner.style().unpolish(self.priv_banner)
        self.priv_banner.style().polish(self.priv_banner)

    def _start_live_scan(self) -> None:
        self._run_worker("live")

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

    def _run_worker(self, mode: str, target_paths: list[Path] | None = None) -> None:
        if self._worker and self._worker.isRunning():
            return
        self.statusBar().showMessage(f"Running {mode}...")
        self._worker = _ScanWorker(self.session, mode, target_paths=target_paths)
        self._worker.finished_ok.connect(self._on_worker_done)
        self._worker.failed_err.connect(self._on_worker_failed)
        self._worker.start()

    def _on_worker_done(self) -> None:
        self._refresh_views()
        counts = self.session.summary_counts()
        self.statusBar().showMessage(
            f"Done: {counts['sources']} sources, {counts['events']} events, {counts['findings']} findings."
        )

    def _on_worker_failed(self, msg: str, exc: object) -> None:
        self.statusBar().showMessage("Operation failed — see error report.")
        err = exc if isinstance(exc, BaseException) else None
        self.show_error("Collection / Analysis Failed", msg, err, getattr(err, "hint", ""))

    def _refresh_views(self) -> None:
        counts = self.session.summary_counts()
        for key, lbl in self._card_vals.items():
            lbl.setText(str(counts.get(key, 0)))
        self._refresh_privilege_banner()
        self.overview_text.setPlainText(self.session.export_markdown(redact=False))
        self._refresh_findings_table()
        self._refresh_timeline_table()
        self._refresh_sources_tables()

    def _refresh_findings_table(self) -> None:
        want = self.sev_filter.currentText()
        rows = [f for f in self.session.findings if want in ("All", f.severity.value)]
        self.findings_table.setRowCount(len(rows))
        for idx, f in enumerate(rows):
            vals = (
                f.finding_id,
                f.severity.value.upper(),
                f.category,
                f.rule_id,
                str(f.occurrences),
                f.title,
            )
            for col, text in enumerate(vals):
                self.findings_table.setItem(idx, col, QTableWidgetItem(text))

    def _show_selected_finding(self) -> None:
        selected = self.findings_table.currentRow()
        want = self.sev_filter.currentText()
        rows = [f for f in self.session.findings if want in ("All", f.severity.value)]
        if not (0 <= selected < len(rows)):
            return
        f = rows[selected]
        lines = [
            f"[{f.severity.value.upper()}] {f.title} ({f.rule_id})",
            f"Category: {f.category} | Occurrences: {f.occurrences} | Window: {f.first_seen} -> {f.last_seen}",
            "",
            f"Summary: {f.summary}",
            f"Likely cause: {f.likely_cause}",
            "",
            "Suggested next steps:",
            *(f"  - {step}" for step in f.next_steps),
            "",
            "Sample evidence:",
            *(f"  [{ev.source_name}:{ev.line_number}] ({ev.timestamp}) {ev.excerpt}" for ev in f.evidence),
        ]
        self.finding_detail.setPlainText("\n".join(lines))

    def _refresh_timeline_table(self) -> None:
        self.timeline_table.setRowCount(len(self.session.timeline))
        for idx, c in enumerate(self.session.timeline):
            vals = (
                c.cluster_id,
                c.severity.value.upper(),
                c.start_time,
                str(c.event_count),
                c.cascade_summary,
            )
            for col, text in enumerate(vals):
                self.timeline_table.setItem(idx, col, QTableWidgetItem(text))

    def _show_selected_cluster(self) -> None:
        row = self.timeline_table.currentRow()
        if not (0 <= row < len(self.session.timeline)):
            return
        c = self.session.timeline[row]
        lines = [
            f"Cluster {c.cluster_id} [{c.severity.value.upper()}] ({c.start_time} -> {c.end_time})",
            f"Cascade: {c.cascade_summary}",
            f"Earliest Trigger: [{c.trigger_event.source_name}:{c.trigger_event.line_number}] {c.trigger_event.excerpt}",
            "",
            "Sample events in window:",
            *(f"  [{e.timestamp}] {e.source_name}:{e.line_number} — {e.excerpt}" for e in c.sample_events),
        ]
        self.timeline_detail.setPlainText("\n".join(lines))

    def _refresh_sources_tables(self) -> None:
        sources = self.session.sources()
        self.sources_table.setRowCount(len(sources))
        for idx, s in enumerate(sources):
            vals = (s.source_id, s.name, s.kind, s.software, str(s.event_count), str(s.error_count))
            for col, text in enumerate(vals):
                self.sources_table.setItem(idx, col, QTableWidgetItem(text))

        self.software_table.setRowCount(len(self.session.software))
        for idx, sw in enumerate(self.session.software):
            for col, text in enumerate((sw.name, sw.version, sw.kind, sw.status)):
                self.software_table.setItem(idx, col, QTableWidgetItem(text))

        self.gaps_table.setRowCount(len(self.session.access_gaps))
        for idx, gap in enumerate(self.session.access_gaps):
            for col, text in enumerate((gap.target, gap.reason, gap.least_privilege_hint)):
                self.gaps_table.setItem(idx, col, QTableWidgetItem(text))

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
