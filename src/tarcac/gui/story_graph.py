# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Interactive visual Story Graph widget chaining related events across logs."""

from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QPainter, QPainterPath, QPen, QPolygonF
from PySide6.QtWidgets import (
    QGraphicsItem,
    QGraphicsPathItem,
    QGraphicsPolygonItem,
    QGraphicsRectItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsTextItem,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tarcac.core.models import clean_text
from tarcac.core.pivot import ROLE_HELP, PivotReport, StoryNode, role_label
from tarcac.gui.theme import story_chip_style, story_colors

_NODE_W = 250.0
_NODE_H = 104.0
_X_GAP = 72.0
_Y_GAP = 36.0


class _StoryNodeItem(QGraphicsRectItem):
    """Clickable rounded node representing one log event in the causal Story Graph."""

    def __init__(
        self, node: StoryNode, palette: dict[str, str], on_click: object, on_double_click: object = None
    ):
        super().__init__(0, 0, _NODE_W, _NODE_H)
        self.node = node
        self._on_click = on_click
        self._on_double_click = on_double_click
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        border = QColor(palette.get(node.role, palette["edge"]))
        fill = QColor(palette["node_bg"])
        self.setPen(QPen(border, 2.5 if node.role == "pivot" else 1.8))
        self.setBrush(QBrush(fill))

        self._selected_pen = QPen(QColor(palette["selected"]), 3.0, Qt.PenStyle.DashLine)
        self.setToolTip(ROLE_HELP.get(node.role, ""))

        badge = QGraphicsSimpleTextItem(_badge_text(node), self)
        badge_font = QFont()
        badge_font.setPointSize(8)
        badge_font.setBold(True)
        badge.setFont(badge_font)
        badge.setBrush(QBrush(border))
        badge.setPos(10, 8)

        src = QGraphicsSimpleTextItem(clean_text(f"{node.timestamp}  ·  {node.program}", 40), self)
        src_font = QFont()
        src_font.setPointSize(8)
        src.setFont(src_font)
        src.setBrush(QBrush(QColor(palette["muted"])))
        src.setPos(10, 26)

        # Keep a Python reference: PySide does not transfer ownership of QGraphicsTextItem (a QObject)
        # to its parent item, so a local-only wrapper is garbage-collected and the message vanishes.
        self._body = QGraphicsTextItem(clean_text(node.detail, 95), self)
        self._body.setDefaultTextColor(QColor(palette["text"]))
        self._body.setTextWidth(_NODE_W - 20)
        body_font = QFont()
        body_font.setPointSize(8)
        self._body.setFont(body_font)
        self._body.setPos(8, 44)

    def paint(self, painter: QPainter, option: object, widget: object = None) -> None:
        painter.setPen(self.pen())
        painter.setBrush(self.brush())
        painter.drawRoundedRect(self.rect(), 10, 10)
        if self.isSelected():
            painter.setPen(self._selected_pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(self.rect().adjusted(-5, -5, 5, 5), 13, 13)

    def mousePressEvent(self, event: object) -> None:
        super().mousePressEvent(event)  # type: ignore[arg-type]
        if callable(self._on_click):
            self._on_click(self.node)

    def mouseDoubleClickEvent(self, event: object) -> None:
        super().mouseDoubleClickEvent(event)  # type: ignore[arg-type]
        if callable(self._on_double_click):
            self._on_double_click(self.node)


def _badge_text(node: StoryNode) -> str:
    """Role badge plus compact offset from the focus event, e.g. ``BEFORE  ·  -2.0 s``."""
    label = role_label(node.role)
    if node.role == "pivot" or node.offset_seconds is None:
        return label
    secs = node.offset_seconds
    amount = f"{abs(secs):.1f} s" if abs(secs) < 60 else f"{abs(secs) / 60:.1f} min"
    return f"{label}  ·  {'-' if secs < 0 else '+'}{amount}"


_LEGEND_ROLES = ("preceding", "pivot", "cascade", "entity_link")


class StoryGraphWidget(QWidget):
    """Displays a visual causal Story Graph with node click selection and Mermaid copy."""

    node_selected = Signal(object)
    node_activated = Signal(object)

    _EMPTY_HINT = (
        "No story yet. In Overview, select a problem and click 'Pivot & Open Story Graph' "
        "(or pick an incident cluster below)."
    )

    def __init__(self, theme_name: str = "dark", parent: QWidget | None = None):
        super().__init__(parent)
        self._theme_name = theme_name
        self._report: PivotReport | None = None
        self._items: dict[tuple[str, int], _StoryNodeItem] = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        top = QHBoxLayout()
        self.header = QLabel(self._EMPTY_HINT)
        self.header.setProperty("role", "muted")
        self.header.setWordWrap(True)
        self.header.setTextFormat(Qt.TextFormat.PlainText)
        top.addWidget(self.header, 1)

        self.copy_mermaid_btn = QPushButton("Copy Graph as Mermaid")
        self.copy_mermaid_btn.setProperty("role", "subtle")
        self.copy_mermaid_btn.setEnabled(False)
        self.copy_mermaid_btn.clicked.connect(self._copy_mermaid)
        top.addWidget(self.copy_mermaid_btn)
        layout.addLayout(top)

        self.legend_row = QHBoxLayout()
        self.legend_row.setSpacing(6)
        self.legend_chips: list[QLabel] = []
        for role in _LEGEND_ROLES:
            chip = QLabel(role_label(role))
            chip.setToolTip(ROLE_HELP[role])
            self.legend_chips.append(chip)
            self.legend_row.addWidget(chip)
        self.legend_hint = QLabel(
            "Hover a colour for its meaning  ·  click a box to inspect  ·  double-click to re-center"
        )
        self.legend_hint.setProperty("role", "muted")
        self.legend_row.addWidget(self.legend_hint)
        self.legend_row.addStretch(1)
        layout.addLayout(self.legend_row)
        self._style_legend()

        self.scene = QGraphicsScene(self)
        self.view = QGraphicsView(self.scene)
        self.view.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.view.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.view.setMinimumHeight(250)
        layout.addWidget(self.view, 1)

    def _style_legend(self) -> None:
        for role, chip in zip(_LEGEND_ROLES, self.legend_chips, strict=True):
            chip.setStyleSheet(story_chip_style(role, self._theme_name))

    def set_theme(self, theme_name: str) -> None:
        self._theme_name = theme_name
        self._style_legend()
        if self._report is not None:
            self.render_report(self._report)

    def clear_graph(self) -> None:
        self._report = None
        self._items = {}
        self.scene.clear()
        self.copy_mermaid_btn.setEnabled(False)
        self.header.setText(self._EMPTY_HINT)

    def select_event(self, source_id: str, line_number: int) -> None:
        """Highlight the node for a given log line (if it is on the graph) and scroll it into view."""
        self.scene.clearSelection()
        item = self._items.get((source_id, line_number))
        if item is not None:
            item.setSelected(True)
            self.view.ensureVisible(item)

    def render_report(self, report: PivotReport) -> None:
        """Render ``report``'s nodes and edges as an interactive left-to-right causal chain."""
        self._report = report
        self.scene.clear()
        palette = story_colors(self._theme_name)
        self.scene.setBackgroundBrush(QBrush(QColor(palette["canvas"])))
        self.copy_mermaid_btn.setEnabled(bool(report.nodes))
        focus = report.pivot_event
        lanes = "Top row, left to right: BEFORE → FOCUS EVENT → AFTER"
        if report.entity_matches:
            lanes += "  ·  bottom row: SAME COMPONENT"
        self.header.setText(
            f"Focus event: {clean_text(focus.program, 48)} at "
            f"{focus.timestamp.strftime('%H:%M:%S UTC') if focus.timestamp else 'unknown time'}  ·  {lanes}."
        )

        positions = _compute_layout(list(report.nodes))
        self._items = {}
        items: dict[str, _StoryNodeItem] = {}
        for node in report.nodes:
            item = _StoryNodeItem(node, palette, self.node_selected.emit, self.node_activated.emit)
            x, y = positions[node.node_id]
            item.setPos(x, y)
            self.scene.addItem(item)
            items[node.node_id] = item
            self._items[(node.source_id, node.line_number)] = item

        for edge in report.edges:
            src_item = items.get(edge.from_id)
            dst_item = items.get(edge.to_id)
            if src_item and dst_item:
                self._draw_edge(src_item, dst_item, edge.label, palette)

        bounds = self.scene.itemsBoundingRect().adjusted(-30, -30, 30, 30)
        self.scene.setSceneRect(bounds if not bounds.isEmpty() else QRectF(0, 0, 600, 260))
        pivot_item = items.get("PIVOT")
        if pivot_item is not None:
            pivot_item.setSelected(True)
            self.view.centerOn(pivot_item)

    def _draw_edge(
        self,
        src: _StoryNodeItem,
        dst: _StoryNodeItem,
        label: str,
        palette: dict[str, str],
    ) -> None:
        sr = src.sceneBoundingRect()
        dr = dst.sceneBoundingRect()
        if sr.center().y() > dr.bottom() + 10:
            p1 = QPointF(sr.center().x(), sr.top())
            p2 = QPointF(dr.center().x(), dr.bottom())
        else:
            p1 = QPointF(sr.right(), sr.center().y())
            p2 = QPointF(dr.left(), dr.center().y())

        edge_color = QColor(palette["edge"])
        path = QPainterPath(p1)
        mid_x = (p1.x() + p2.x()) / 2.0
        path.cubicTo(QPointF(mid_x, p1.y()), QPointF(mid_x, p2.y()), p2)
        path_item = QGraphicsPathItem(path)
        path_item.setPen(QPen(edge_color, 2.0))
        path_item.setZValue(-1)
        self.scene.addItem(path_item)

        angle = math.atan2(p2.y() - p1.y(), p2.x() - p1.x())
        arrow_len = 10.0
        a1 = QPointF(
            p2.x() - arrow_len * math.cos(angle - math.pi / 6),
            p2.y() - arrow_len * math.sin(angle - math.pi / 6),
        )
        a2 = QPointF(
            p2.x() - arrow_len * math.cos(angle + math.pi / 6),
            p2.y() - arrow_len * math.sin(angle + math.pi / 6),
        )
        arrow = QGraphicsPolygonItem(QPolygonF([p2, a1, a2]))
        arrow.setBrush(QBrush(edge_color))
        arrow.setPen(QPen(edge_color))
        self.scene.addItem(arrow)

        if label:
            lbl = QGraphicsSimpleTextItem(clean_text(label, 24))
            font = QFont()
            font.setPointSize(8)
            lbl.setFont(font)
            lbl.setBrush(QBrush(QColor(palette["muted"])))
            lbl.setPos((p1.x() + p2.x()) / 2.0 - 24, (p1.y() + p2.y()) / 2.0 - 16)
            self.scene.addItem(lbl)

    def _copy_mermaid(self) -> None:
        if self._report is None:
            return
        from PySide6.QtGui import QGuiApplication

        QGuiApplication.clipboard().setText(self._report.to_mermaid())
        self.header.setText("Copied Story Graph as Mermaid Markdown to clipboard.")


def _compute_layout(nodes: list[StoryNode]) -> dict[str, tuple[float, float]]:
    """Arrange causal chain left-to-right on the top lane, with entity links underneath."""
    main_lane = [n for n in nodes if n.role != "entity_link"]
    entity_lane = [n for n in nodes if n.role == "entity_link"]
    positions: dict[str, tuple[float, float]] = {}
    for idx, node in enumerate(main_lane):
        positions[node.node_id] = (idx * (_NODE_W + _X_GAP), 20.0)
    pivot_x = positions.get("PIVOT", (0.0, 20.0))[0]
    start_x = max(0.0, pivot_x - ((len(entity_lane) - 1) * (_NODE_W + _X_GAP)) / 2.0)
    for idx, node in enumerate(entity_lane):
        positions[node.node_id] = (start_x + idx * (_NODE_W + _X_GAP), 20.0 + _NODE_H + _Y_GAP + 24.0)
    return positions
