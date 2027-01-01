# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Clean, guided multi-pane Overview tab for TARCAC.

Replaces the noisy raw Markdown dump with:
1. Clickable KPI metric strip (filters problems in-place or jumps to Story Graph / Sources)
2. Left pane: Scannable, sortable Problems Found list with severity & keyword filters
3. Right pane: Plain-English guided drill-down (What happened, Why, Mini Story Chain,
   Next Steps, direct Pivot / View Raw Log / Ask AI actions) + collapsible Technical Details.
"""

from __future__ import annotations

import functools

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from tarcac.core.models import Finding
from tarcac.core.session import Session
from tarcac.core.summary import HumanFindingBrief, build_finding_brief, build_overview_headline
from tarcac.gui.theme import mono
from tarcac.gui.window_bar import ClickableMetricCard, NumericTableItem

_TECH_SHOW = "Show Technical Details (Rule ID, timestamps, raw evidence)"
_TECH_HIDE = "Hide Technical Details"
_SEV_ORDER = {"critical": 4, "error": 3, "warning": 2, "info": 1, "debug": 0}


@functools.total_ordering
class _SeverityTableItem(QTableWidgetItem):
    """QTableWidgetItem that sorts by real severity rank (CRITICAL > ERROR > WARNING)."""

    def __init__(self, severity_value: str, finding_id: str):
        super().__init__(severity_value.upper())
        self._rank = _SEV_ORDER.get(severity_value.lower(), 0)
        self.setData(Qt.ItemDataRole.UserRole, finding_id)

    __hash__ = None  # type: ignore[assignment]

    def __eq__(self, other: object) -> bool:
        if isinstance(other, _SeverityTableItem):
            return self._rank == other._rank
        return NotImplemented

    def __lt__(self, other: QTableWidgetItem) -> bool:
        if isinstance(other, _SeverityTableItem):
            return self._rank < other._rank
        return super().__lt__(other)


class OverviewPane(QWidget):
    """Multi-pane human-readable Overview and guided problem drill-down."""

    pivot_requested = Signal(str)  # finding_id
    raw_log_requested = Signal(str, int)  # source_id, line_number
    ai_finding_requested = Signal(str)  # finding_id
    ai_raw_requested = Signal()
    open_story_tab = Signal()
    open_sources_tab = Signal(int)  # sub-tab index for sources or access gaps

    def __init__(self, session: Session, parent: QWidget | None = None):
        super().__init__(parent)
        self._session = session
        self._active_brief: HumanFindingBrief | None = None
        self._cards: dict[str, ClickableMetricCard] = {}

        self.health_banner = QLabel("")
        self.sev_filter = QComboBox()
        self.search_edit = QLineEdit()
        self.table = QTableWidget(0, 4)
        self.sev_badge = QLabel("READY")
        self.headline_lbl = QLabel("Select a problem to begin guided investigation")
        self.pivot_btn = QPushButton("Pivot && Open Story Graph")
        self.raw_log_btn = QPushButton("View Raw Log")
        self.ai_btn = QPushButton("Ask AI About This")
        self.what_lbl = QLabel("")
        self.why_lbl = QLabel("")
        self.story_lbl = QLabel("")
        self.steps_lbl = QLabel("")
        self.tech_toggle = QPushButton(_TECH_SHOW)
        self.tech_box = QPlainTextEdit()

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(10)
        root.addLayout(self._build_metric_strip())

        self.health_banner.setWordWrap(True)
        root.addWidget(self.health_banner)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._build_problems_pane())
        splitter.addWidget(self._build_drilldown_pane())
        splitter.setSizes([460, 740])
        root.addWidget(splitter, 1)

        self.refresh()

    def _build_metric_strip(self) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(8)
        specs = (
            (
                "critical",
                "Critical",
                "Filter problems to Critical only",
                lambda: self.filter_severity("critical"),
            ),
            ("errors", "Errors", "Filter problems to Errors only", lambda: self.filter_severity("error")),
            (
                "warnings",
                "Warnings",
                "Filter problems to Warnings only",
                lambda: self.filter_severity("warning"),
            ),
            (
                "clusters",
                "Incident Clusters",
                "Open Story Graph & Correlated Timeline",
                self.open_story_tab.emit,
            ),
            (
                "sources",
                "Log Sources",
                "Open Sources sorted by error count",
                lambda: self.open_sources_tab.emit(0),
            ),
            (
                "access_gaps",
                "Access Gaps",
                "Open skipped protected logs & least-privilege fixes",
                lambda: self.open_sources_tab.emit(2),
            ),
        )
        for key, title, tip, cb in specs:
            card = ClickableMetricCard(title, tip, cb, self)
            self._cards[key] = card
            row.addWidget(card)
        return row

    def _build_problems_pane(self) -> QWidget:
        pane = QFrame()
        pane.setProperty("role", "card")
        layout = QVBoxLayout(pane)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)

        hdr = QLabel("Problems Found")
        hdr.setProperty("role", "heading")
        layout.addWidget(hdr)

        controls = QHBoxLayout()
        self.sev_filter.addItems(["All", "critical", "error", "warning"])
        self.sev_filter.currentTextChanged.connect(self._populate_table)
        controls.addWidget(self.sev_filter)

        self.search_edit.setPlaceholderText("Filter problems...")
        self.search_edit.textChanged.connect(self._populate_table)
        controls.addWidget(self.search_edit, 1)
        layout.addLayout(controls)

        self.table.setHorizontalHeaderLabels(["Severity", "Problem", "Hits", "Source"])
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSortingEnabled(True)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.doubleClicked.connect(self._emit_pivot)
        layout.addWidget(self.table, 1)

        tip = QLabel("Click a problem to inspect it on the right. Double-click to open its Story Graph.")
        tip.setProperty("role", "muted")
        tip.setWordWrap(True)
        layout.addWidget(tip)
        return pane

    def _build_drilldown_pane(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        container = QFrame()
        container.setProperty("role", "card")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        top_row = QHBoxLayout()
        self.sev_badge.setProperty("role", "badge_ok")
        top_row.addWidget(self.sev_badge)
        self.headline_lbl.setProperty("role", "heading")
        self.headline_lbl.setWordWrap(True)
        top_row.addWidget(self.headline_lbl, 1)
        layout.addLayout(top_row)

        actions = QHBoxLayout()
        self.pivot_btn.setProperty("role", "primary")
        self.pivot_btn.clicked.connect(self._emit_pivot)
        actions.addWidget(self.pivot_btn)

        self.raw_log_btn.clicked.connect(self._emit_raw_log)
        actions.addWidget(self.raw_log_btn)

        self.ai_btn.setProperty("role", "ai")
        self.ai_btn.clicked.connect(self._emit_ai)
        actions.addWidget(self.ai_btn)
        actions.addStretch(1)
        layout.addLayout(actions)

        self._attach_section(layout, "WHAT HAPPENED", self.what_lbl)
        self._attach_section(layout, "WHY IT LIKELY HAPPENED", self.why_lbl)
        self._attach_section(layout, "CAUSAL CHAIN (WHAT LED HERE)", self.story_lbl)
        self._attach_section(layout, "RECOMMENDED NEXT STEPS", self.steps_lbl)

        self.tech_toggle.setProperty("role", "subtle")
        self.tech_toggle.setCheckable(True)
        self.tech_toggle.toggled.connect(self._toggle_technical)
        layout.addWidget(self.tech_toggle)

        self.tech_box.setReadOnly(True)
        self.tech_box.setFont(mono(9))
        self.tech_box.setMinimumHeight(180)
        self.tech_box.setVisible(False)
        layout.addWidget(self.tech_box)

        layout.addStretch(1)
        scroll.setWidget(container)
        return scroll

    @staticmethod
    def _attach_section(parent: QVBoxLayout, title: str, body: QLabel) -> None:
        heading = QLabel(title)
        heading.setProperty("role", "section")
        parent.addWidget(heading)
        body.setWordWrap(True)
        body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        parent.addWidget(body)

    def filter_severity(self, severity: str) -> None:
        """Filter the Problems Found table in-place (clicking same severity resets to All)."""
        target = "All" if self.sev_filter.currentText() == severity else severity
        self.sev_filter.setCurrentText(target)
        self.table.sortItems(2, Qt.SortOrder.DescendingOrder)

    def refresh(self) -> None:
        """Refresh KPI cards, plain-English health banner, problem table, and drill-down pane."""
        counts = self._session.summary_counts()
        for key, card in self._cards.items():
            card.set_value(counts.get(key, 0), alert=key == "critical")

        role, message = build_overview_headline(self._session)
        self.health_banner.setProperty("role", role)
        self.health_banner.setText(message)
        self.health_banner.style().unpolish(self.health_banner)
        self.health_banner.style().polish(self.health_banner)

        self._populate_table()

    def _filtered_findings(self) -> list[Finding]:
        want_sev = self.sev_filter.currentText()
        needle = self.search_edit.text().strip().lower()
        result: list[Finding] = []
        for finding in self._session.findings:
            if want_sev not in ("All", finding.severity.value):
                continue
            if needle and needle not in f"{finding.title} {finding.likely_cause} {finding.category}".lower():
                continue
            result.append(finding)
        return result

    def _populate_table(self) -> None:
        rows = self._filtered_findings()
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(rows))
        for idx, finding in enumerate(rows):
            sev_item = _SeverityTableItem(finding.severity.value, finding.finding_id)
            title_item = QTableWidgetItem(finding.title)
            title_item.setData(Qt.ItemDataRole.UserRole, finding.finding_id)
            where = finding.affected_sources[0] if finding.affected_sources else "System Snapshot"
            self.table.setItem(idx, 0, sev_item)
            self.table.setItem(idx, 1, title_item)
            self.table.setItem(idx, 2, NumericTableItem(finding.occurrences))
            self.table.setItem(idx, 3, QTableWidgetItem(where))
        self.table.setSortingEnabled(True)
        self.table.sortItems(0, Qt.SortOrder.DescendingOrder)

        if rows:
            self.table.selectRow(0)
            first_id = self._selected_finding_id() or rows[0].finding_id
            self._show_finding(first_id)
        else:
            self._show_empty_state()

    def _selected_finding_id(self) -> str:
        row = self.table.currentRow()
        if row < 0:
            return ""
        item = self.table.item(row, 0)
        if item is None:
            return ""
        return str(item.data(Qt.ItemDataRole.UserRole) or "")

    def _on_selection_changed(self) -> None:
        fid = self._selected_finding_id()
        if fid:
            self._show_finding(fid)

    def _show_finding(self, finding_id: str) -> None:
        finding = next((f for f in self._session.findings if f.finding_id == finding_id), None)
        if finding is None:
            self._show_empty_state()
            return
        pivot = self._session.pivot_finding(finding_id)
        brief = build_finding_brief(finding, pivot)
        self._active_brief = brief

        self._set_badge(brief.severity.value.upper(), f"badge_{brief.severity.value}")
        self.headline_lbl.setText(brief.headline)
        self.what_lbl.setText(brief.what_happened)
        self.why_lbl.setText(brief.why_it_happened)
        self.story_lbl.setText("\n".join(brief.story_preview))
        self.steps_lbl.setText("\n".join(f"{i}. {step}" for i, step in enumerate(brief.next_steps, start=1)))
        self.tech_box.setPlainText(brief.technical_details)

        has_log_line = bool(brief.primary_source_id and brief.primary_line_number > 0)
        self.pivot_btn.setEnabled(has_log_line)
        self.raw_log_btn.setEnabled(has_log_line)
        self.ai_btn.setEnabled(True)
        self.ai_btn.setText("Ask AI About This")
        self.tech_toggle.setVisible(True)

    def _show_empty_state(self) -> None:
        self._active_brief = None
        has_data = bool(self._session.ingested or self._session.snapshot)
        self._set_badge("ALL CLEAR" if has_data else "READY", "badge_ok")
        if has_data:
            self.headline_lbl.setText("No matching problems in this filter")
            self.what_lbl.setText(
                "TARCAC's built-in rules did not flag any problems matching your current severity/search filter."
            )
            self.why_lbl.setText(
                "Subtle application bugs or vendor-specific faults may not match generic rules. "
                "Let the AI agent inspect your RAW logs directly or search in Log Explorer."
            )
            self.story_lbl.setText("No causal error chain selected.")
            self.steps_lbl.setText(
                "1. Reset the severity filter to 'All' or clear the search box.\n"
                "2. Click 'Ask AI (Inspect Raw Logs)' to have your AI model read the raw log data directly.\n"
                "3. Check Sources & Software -> Access Gaps to see if protected logs were skipped."
            )
            self.tech_box.setPlainText(self._session.export_markdown(redact=False))
            self.tech_toggle.setVisible(True)
            self.ai_btn.setEnabled(True)
            self.ai_btn.setText("Ask AI (Inspect Raw Logs)")
        else:
            self.headline_lbl.setText("Ready to troubleshoot this system or uploaded logs")
            self.what_lbl.setText(
                "Click 'Scan This System' in the toolbar for a read-only check, or drag & drop log files / ZIP archives."
            )
            self.why_lbl.setText(
                "Once logs are loaded, TARCAC highlights the root problem in plain English here."
            )
            self.story_lbl.setText("Related events across logs will chain together automatically.")
            self.steps_lbl.setText(
                "1. Click 'Scan This System' (or upload logs).\n"
                "2. Optionally set the Incident Window for when the issue started.\n"
                "3. Click any problem to drill down, pivot to Story Graph, or launch AI on raw logs."
            )
            self.tech_box.setPlainText("")
            self.tech_toggle.setVisible(False)
            self.tech_box.setVisible(False)
            self.ai_btn.setEnabled(False)
        self.pivot_btn.setEnabled(False)
        self.raw_log_btn.setEnabled(False)

    def _set_badge(self, text: str, role: str) -> None:
        self.sev_badge.setText(text)
        self.sev_badge.setProperty("role", role)
        self.sev_badge.style().unpolish(self.sev_badge)
        self.sev_badge.style().polish(self.sev_badge)

    def _toggle_technical(self, checked: bool) -> None:
        self.tech_box.setVisible(checked)
        self.tech_toggle.setText(_TECH_HIDE if checked else _TECH_SHOW)

    def _emit_pivot(self) -> None:
        if self._active_brief:
            self.pivot_requested.emit(self._active_brief.finding_id)

    def _emit_raw_log(self) -> None:
        if self._active_brief and self._active_brief.primary_source_id:
            self.raw_log_requested.emit(
                self._active_brief.primary_source_id,
                self._active_brief.primary_line_number,
            )

    def _emit_ai(self) -> None:
        if self._active_brief:
            self.ai_finding_requested.emit(self._active_brief.finding_id)
        else:
            self.ai_raw_requested.emit()
