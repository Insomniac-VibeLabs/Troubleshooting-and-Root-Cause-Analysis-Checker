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
from tarcac.core.pivot import PivotReport, StoryNode
from tarcac.gui.theme import story_colors

_NODE_W = 240.0
_NODE_H = 104.0
_X_GAP = 72.0
_Y_GAP = 36.0


class _StoryNodeItem(QGraphicsRectItem):
    """Clickable rounded node representing one log event in the causal Story Graph."""

    def __init__(self, node: StoryNode, palette: dict[str, str], on_click: object):
        super().__init__(0, 0, _NODE_W, _NODE_H)
        self.node = node
        self._on_click = on_click
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        border = QColor(palette.get(node.role, palette["edge"]))
        fill = QColor(palette["node_bg"])
        self.setPen(QPen(border, 2.5 if node.role == "pivot" else 1.8))
        self.setBrush(QBrush(fill))

        badge = QGraphicsSimpleTextItem(f"{node.role.upper()}  •  {node.timestamp}", self)
        badge_font = QFont()
        badge_font.setPointSize(8)
        badge_font.setBold(True)
        badge.setFont(badge_font)
        badge.setBrush(QBrush(border))
        badge.setPos(10, 8)

        src = QGraphicsSimpleTextItem(
            clean_text(f"{node.program} ({node.source_name}:{node.line_number})", 34), self
        )
        src_font = QFont()
        src_font.setPointSize(8)
        src.setFont(src_font)
        src.setBrush(QBrush(QColor(palette["muted"])))
        src.setPos(10, 26)

        body = QGraphicsTextItem(clean_text(node.detail, 95), self)
        body.setDefaultTextColor(QColor(palette["text"]))
        body.setTextWidth(_NODE_W - 20)
        body_font = QFont()
        body_font.setPointSize(8)
        body.setFont(body_font)
        body.setPos(8, 44)

    def paint(self, painter: QPainter, option: object, widget: object = None) -> None:
        painter.setPen(self.pen())
        painter.setBrush(self.brush())
        painter.drawRoundedRect(self.rect(), 10, 10)

    def mousePressEvent(self, event: object) -> None:
        super().mousePressEvent(event)  # type: ignore[arg-type]
        if callable(self._on_click):
            self._on_click(self.node)


class StoryGraphWidget(QWidget):
    """Displays a visual causal Story Graph with node click selection and Mermaid copy."""

    node_selected = Signal(object)

    def __init__(self, theme_name: str = "dark", parent: QWidget | None = None):
        super().__init__(parent)
        self._theme_name = theme_name
        self._report: PivotReport | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        top = QHBoxLayout()
        self.header = QLabel("Story Graph: click any Finding or Timeline cluster to chain related events.")
        self.header.setProperty("role", "muted")
        self.header.setWordWrap(True)
        top.addWidget(self.header, 1)

        self.copy_mermaid_btn = QPushButton("Copy Mermaid Graph")
        self.copy_mermaid_btn.setEnabled(False)
        self.copy_mermaid_btn.clicked.connect(self._copy_mermaid)
        top.addWidget(self.copy_mermaid_btn)
        layout.addLayout(top)

        self.scene = QGraphicsScene(self)
        self.view = QGraphicsView(self.scene)
        self.view.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.view.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.view.setMinimumHeight(250)
        layout.addWidget(self.view, 1)

    def set_theme(self, theme_name: str) -> None:
        self._theme_name = theme_name
        if self._report is not None:
            self.render_report(self._report)

    def clear_graph(self) -> None:
        self._report = None
        self.scene.clear()
        self.copy_mermaid_btn.setEnabled(False)
        self.header.setText("Story Graph: click any Finding or Timeline cluster to chain related events.")

    def render_report(self, report: PivotReport) -> None:
        """Render ``report``'s nodes and edges as an interactive left-to-right causal chain."""
        self._report = report
        self.scene.clear()
        palette = story_colors(self._theme_name)
        self.scene.setBackgroundBrush(QBrush(QColor(palette["canvas"])))
        self.copy_mermaid_btn.setEnabled(bool(report.nodes))
        self.header.setText(
            f"Story Graph ({len(report.nodes)} events, {len(report.edges)} links) — "
            "click any node to inspect its full log line or re-pivot."
        )

        positions = _compute_layout(list(report.nodes))
        items: dict[str, _StoryNodeItem] = {}
        for node in report.nodes:
            item = _StoryNodeItem(node, palette, self.node_selected.emit)
            x, y = positions[node.node_id]
            item.setPos(x, y)
            self.scene.addItem(item)
            items[node.node_id] = item

        for edge in report.edges:
            src_item = items.get(edge.from_id)
            dst_item = items.get(edge.to_id)
            if src_item and dst_item:
                self._draw_edge(src_item, dst_item, edge.label, palette)

        bounds = self.scene.itemsBoundingRect().adjusted(-30, -30, 30, 30)
        self.scene.setSceneRect(bounds if not bounds.isEmpty() else QRectF(0, 0, 600, 260))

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
