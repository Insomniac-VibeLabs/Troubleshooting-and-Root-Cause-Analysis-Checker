# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Story Graph inspector: shows probable Root Cause & Fix, explains the selected event, and lists related events."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from tarcac.core.models import LogEvent, clean_text
from tarcac.core.pivot import ROLE_HELP, PivotReport, StoryNode, describe_offset, make_story_node, role_label
from tarcac.gui.theme import mono

_GROUPS: tuple[tuple[str, str], ...] = (
    ("preceding", "BEFORE — possible causes"),
    ("cascade", "AFTER — knock-on effects"),
    ("entity_link", "SAME COMPONENT — mentioned elsewhere"),
    ("recurrence", "SAME EVENT, OTHER TIMES — repeats"),
)
_FOCUS_HINT = (
    "This is the event you are investigating. Every other event is placed relative to it. "
    "Use 'Related events' below to jump to its possible causes, knock-on effects, and repeats."
)
_RECENTER_TIP = (
    "Rebuild the whole story around this event: TARCAC re-runs the Before / After / Same component / "
    "Same event searches with THIS event as the new focus. Use '◀ Back' above the graph to return."
)


def _compact_offset(offset_seconds: float | None) -> str:
    """Signed, compact offset from the focus event, e.g. ``-1.8 s``, ``+3.5 min``, ``-1.2 days``."""
    if offset_seconds is None:
        return "?"
    amount = describe_offset(abs(offset_seconds)).split(" after")[0]
    return f"{'-' if offset_seconds < 0 else '+'}{amount}"


class StoryInspector(QWidget):
    """Right-hand pane of the Story Graph tab: Root Cause & Fix, selected event, and related events."""

    recenter_requested = Signal(str, int)
    open_log_requested = Signal(str, int)
    ask_ai_requested = Signal()
    event_highlighted = Signal(str, int)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._report: PivotReport | None = None
        self._selected: StoryNode | None = None
        self._related: list[tuple[str, LogEvent]] = []

        self.rca_card = QFrame(self)
        self.rca_text = QPlainTextEdit(self)
        self.why_lbl = QLabel("Build a story from Overview to see the probable root cause and fix.")
        self.fix_lbl = QLabel("")
        self.guide_lbl = QLabel("")

        self.title_lbl = QLabel("SELECTED EVENT")
        self.role_lbl = QLabel("Nothing selected")
        self.relation_lbl = QLabel("Build a story from Overview, then click any box on the graph.")
        self.where_lbl = QLabel("")
        self.message_box = QPlainTextEdit()
        self.recenter_btn = QPushButton("Make This the Focus Event")
        self.open_log_btn = QPushButton("Open in Log Explorer")
        self.ask_ai_btn = QPushButton("Ask AI for Root Cause && Fix")
        self.related_lbl = QLabel("RELATED EVENTS")
        self.related_hint = QLabel("Click to inspect  ·  double-click to make it the focus event")
        self.related_tree = QTreeWidget()
        self._build_layout()

    def _build_rca_card(self) -> QFrame:
        self.rca_card.setProperty("role", "card")
        card_layout = QVBoxLayout(self.rca_card)
        card_layout.setContentsMargins(10, 8, 10, 8)
        card_layout.setSpacing(4)

        hdr = QLabel("ROOT CAUSE (WHY) & HOW TO FIX")
        hdr.setProperty("role", "section")
        hdr.setTextFormat(Qt.TextFormat.PlainText)
        card_layout.addWidget(hdr)

        self.rca_text.setReadOnly(True)
        self.rca_text.setMinimumHeight(110)
        self.rca_text.setMaximumHeight(165)
        self.rca_text.setPlaceholderText(
            "Build a story from Overview to see the probable root cause and fix."
        )
        card_layout.addWidget(self.rca_text)
        return self.rca_card

    def _build_layout(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 0, 0, 0)
        layout.setSpacing(6)

        layout.addWidget(self._build_rca_card())

        self.title_lbl.setProperty("role", "section")
        self.role_lbl.setProperty("role", "heading")
        for lbl in (self.relation_lbl, self.where_lbl, self.related_hint):
            lbl.setWordWrap(True)
            lbl.setProperty("role", "muted")
        for lbl in (self.role_lbl, self.relation_lbl, self.where_lbl):
            lbl.setTextFormat(Qt.TextFormat.PlainText)  # log text is never rendered as HTML
        self.message_box.setReadOnly(True)
        self.message_box.setFont(mono(9))
        self.message_box.setMaximumHeight(58)

        self.recenter_btn.setProperty("role", "primary")
        self.recenter_btn.setToolTip(_RECENTER_TIP)
        self.recenter_btn.setEnabled(False)
        self.recenter_btn.clicked.connect(self._emit_recenter)
        self.open_log_btn.setEnabled(False)
        self.open_log_btn.clicked.connect(self._emit_open_log)
        self.ask_ai_btn.setProperty("role", "ai")
        self.ask_ai_btn.clicked.connect(self.ask_ai_requested.emit)

        actions = QHBoxLayout()
        actions.setSpacing(6)
        actions.addWidget(self.recenter_btn)
        actions.addWidget(self.open_log_btn)

        self.related_lbl.setProperty("role", "section")
        self.related_tree.setColumnCount(3)
        self.related_tree.setHeaderLabels(["Offset", "Program", "What happened"])
        self.related_tree.setRootIsDecorated(True)
        self.related_tree.setUniformRowHeights(True)
        self.related_tree.setColumnWidth(0, 110)
        self.related_tree.setColumnWidth(1, 170)
        self.related_tree.setMinimumHeight(130)
        self.related_tree.itemSelectionChanged.connect(self._on_related_selected)
        self.related_tree.itemDoubleClicked.connect(self._on_related_activated)

        for widget in (self.title_lbl, self.role_lbl, self.relation_lbl, self.where_lbl, self.message_box):
            layout.addWidget(widget)
        layout.addLayout(actions)
        layout.addWidget(self.ask_ai_btn)
        layout.addWidget(self.related_lbl)
        layout.addWidget(self.related_hint)
        layout.addWidget(self.related_tree, 1)

    # ------------------------------------------------------------------ public API
    def set_report(self, report: PivotReport) -> None:
        """Load a new story: show its Root Cause & Fix guidance, list related events, and select focus."""
        self._report = report
        self._related = report.related_events()
        why_txt = f"Why: {report.probable_cause or report.why_summary}"
        self.why_lbl.setText(why_txt)
        parts = [why_txt]
        if report.recommended_fixes:
            fixes = "\n".join(f"  {i}. {step}" for i, step in enumerate(report.recommended_fixes, start=1))
            fix_txt = f"How to fix / verify:\n{fixes}"
            self.fix_lbl.setText(fix_txt)
            parts.append(fix_txt)
        else:
            self.fix_lbl.setText("")
        if report.investigation_steps:
            steps = "\n".join(f"  • {step}" for step in report.investigation_steps)
            guide_txt = f"Lead the investigation:\n{steps}"
            self.guide_lbl.setText(guide_txt)
            parts.append(guide_txt)
        else:
            self.guide_lbl.setText("")
        self.rca_text.setPlainText("\n\n".join(parts))
        self._fill_related_tree()
        focus = report.pivot_event
        self.show_node(make_story_node("PIVOT", "pivot", focus, focus))

    def show_node(self, node: StoryNode) -> None:
        """Explain ``node`` in plain English and enable the matching actions."""
        self._selected = node
        is_focus = self._is_focus(node)
        self.role_lbl.setText(role_label("pivot" if is_focus else node.role))
        if is_focus:
            self.relation_lbl.setText(_FOCUS_HINT)
        else:
            self.relation_lbl.setText(
                f"{describe_offset(node.offset_seconds).capitalize()}. {ROLE_HELP.get(node.role, '')}"
            )
        event_id = f"  ·  Event ID {node.event_id}" if node.event_id else ""
        self.where_lbl.setText(
            f"{node.timestamp}  ·  {node.program}{event_id}  ·  {node.source_name} line {node.line_number}"
        )
        self.message_box.setPlainText(node.detail)
        self.recenter_btn.setEnabled(not is_focus)
        self.recenter_btn.setText("Already the Focus Event" if is_focus else "Make This the Focus Event")
        self.open_log_btn.setEnabled(True)

    # ------------------------------------------------------------------ internals
    def _is_focus(self, node: StoryNode) -> bool:
        if self._report is None:
            return node.role == "pivot"
        focus = self._report.pivot_event
        return node.source_id == focus.source_id and node.line_number == focus.line_number

    def _fill_related_tree(self) -> None:
        self.related_tree.clear()
        for role, title in _GROUPS:
            indices = [i for i, (r, _ev) in enumerate(self._related) if r == role]
            group = QTreeWidgetItem([f"{title} ({len(indices)})", "", ""])
            group.setToolTip(0, ROLE_HELP[role])
            group.setFlags(Qt.ItemFlag.ItemIsEnabled)
            self.related_tree.addTopLevelItem(group)
            group.setFirstColumnSpanned(True)
            for idx in indices:
                group.addChild(self._related_item(idx))
            if not indices:
                empty = QTreeWidgetItem(["(none found)", "", ""])
                empty.setFlags(Qt.ItemFlag.NoItemFlags)
                group.addChild(empty)
            group.setExpanded(bool(indices))

    def _related_item(self, idx: int) -> QTreeWidgetItem:
        role, ev = self._related[idx]
        focus = self._report.pivot_event if self._report else None
        node = make_story_node(f"R{idx}", role, ev, focus)
        item = QTreeWidgetItem(
            [_compact_offset(node.offset_seconds), ev.program, clean_text(ev.message, 160)]
        )
        item.setData(0, Qt.ItemDataRole.UserRole, idx)
        when = ev.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if ev.timestamp else "unknown time"
        item.setToolTip(0, f"{when} ({describe_offset(node.offset_seconds)})")
        item.setToolTip(1, ev.program)
        item.setToolTip(2, clean_text(ev.message, 600))
        return item

    def _node_for_item(self, item: QTreeWidgetItem | None) -> StoryNode | None:
        if item is None:
            return None
        idx = item.data(0, Qt.ItemDataRole.UserRole)
        if not isinstance(idx, int) or not 0 <= idx < len(self._related):
            return None
        role, ev = self._related[idx]
        focus = self._report.pivot_event if self._report else None
        return make_story_node(f"R{idx}", role, ev, focus)

    def _on_related_selected(self) -> None:
        node = self._node_for_item(self.related_tree.currentItem())
        if node is not None:
            self.show_node(node)
            self.event_highlighted.emit(node.source_id, node.line_number)

    def _on_related_activated(self, item: QTreeWidgetItem, _column: int) -> None:
        node = self._node_for_item(item)
        if node is not None:
            self.recenter_requested.emit(node.source_id, node.line_number)

    def _emit_recenter(self) -> None:
        if self._selected is not None and not self._is_focus(self._selected):
            self.recenter_requested.emit(self._selected.source_id, self._selected.line_number)

    def _emit_open_log(self) -> None:
        if self._selected is not None:
            self.open_log_requested.emit(self._selected.source_id, self._selected.line_number)
