# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Colours, fonts, and QSS stylesheets for TARCAC (dark by default, light optional).

All colour values live strictly in this module; widgets set semantic ``role`` properties
or query ``story_colors()`` for Story Graph rendering.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from string import Template

from PySide6.QtCore import QRectF
from PySide6.QtGui import QColor, QFont, QGuiApplication, QIcon, QPainter, QPalette, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QApplication

from tarcac import paths


@dataclass(frozen=True)
class Theme:
    name: str
    window: str
    surface: str
    raised: str
    hover: str
    line: str
    text: str
    muted: str
    accent: str
    on_accent: str
    accent_hover: str
    selected: str
    danger: str
    danger_back: str
    warning: str
    warning_back: str
    ok: str
    ok_back: str
    error: str
    error_back: str
    ai_accent: str
    ai_hover: str
    on_ai: str


DARK = Theme(
    name="dark",
    window="#0c1017",
    surface="#131924",
    raised="#1c2433",
    hover="#263145",
    line="#273044",
    text="#e4e9f2",
    muted="#9aa7be",
    accent="#5ab8ff",
    on_accent="#06131f",
    accent_hover="#86cbff",
    selected="#1d3b57",
    danger="#ff5c77",
    danger_back="#34181c",
    warning="#fbbf24",
    warning_back="#2c2416",
    ok="#3fd4b6",
    ok_back="#122b26",
    error="#8f0000",
    error_back="#ffad47",
    ai_accent="#a855f7",
    ai_hover="#c084fc",
    on_ai="#ffffff",
)

LIGHT = Theme(
    name="light",
    window="#eef1f6",
    surface="#ffffff",
    raised="#f3f5f9",
    hover="#e2e8f1",
    line="#d3dae6",
    text="#182132",
    muted="#56627a",
    accent="#0b63b8",
    on_accent="#ffffff",
    accent_hover="#084f94",
    selected="#cfe5fb",
    danger="#b3261e",
    danger_back="#fdeaea",
    warning="#8a5200",
    warning_back="#fff3da",
    ok="#0e7a62",
    ok_back="#e4f7f2",
    error="#8f0000",
    error_back="#ffad47",
    ai_accent="#7c3aed",
    ai_hover="#6d28d9",
    on_ai="#ffffff",
)

THEMES = {t.name: t for t in (DARK, LIGHT)}

_STYLE = Template("""
* { outline: none; }
QMainWindow, QDialog, QMessageBox { background: $window; color: $text; }
QWidget { color: $text; }
QLabel { background: transparent; }
QLabel[role="muted"] { color: $muted; }
QLabel[role="title"] { font-size: 20px; font-weight: 600; }
QLabel[role="heading"] { font-size: 14px; font-weight: 600; }
QLabel[role="section"] { font-size: 12px; font-weight: 700; color: $accent; padding-top: 4px; }
QLabel[role="number"] { font-size: 24px; font-weight: 700; }
QLabel[role="badge_critical"] {
    background: $danger_back; color: $danger; border: 1px solid $danger;
    border-radius: 6px; padding: 3px 9px; font-weight: 700;
}
QLabel[role="badge_error"] {
    background: $warning_back; color: $danger; border: 1px solid $danger;
    border-radius: 6px; padding: 3px 9px; font-weight: 700;
}
QLabel[role="badge_warning"] {
    background: $warning_back; color: $warning; border: 1px solid $warning;
    border-radius: 6px; padding: 3px 9px; font-weight: 700;
}
QLabel[role="badge_ok"] {
    background: $ok_back; color: $ok; border: 1px solid $ok;
    border-radius: 6px; padding: 3px 9px; font-weight: 700;
}
QLabel[role="caution"] {
    background: $warning_back; color: $warning; padding: 10px 14px;
    border: 1px solid $warning; border-radius: 8px;
}
QLabel[role="ok"] {
    background: $ok_back; color: $ok; padding: 8px 12px;
    border: 1px solid $ok; border-radius: 8px;
}
QLabel[role="error"], QPlainTextEdit[role="error"] {
    background: $error_back; color: $error; font-weight: 600;
    border: 1px solid $error; border-radius: 8px; padding: 10px 14px;
}
QFrame[role="card"] {
    background: $surface; border: 1px solid $line; border-radius: 10px; padding: 10px;
}
QPushButton[role="metric"] {
    background: $surface; color: $text; border: 1px solid $line; border-radius: 10px;
    padding: 10px 14px; text-align: left;
}
QPushButton[role="metric"]:hover {
    background: $hover; border-color: $accent;
}
QPushButton[role="metric_critical"] {
    background: $danger_back; color: $danger; border: 1px solid $danger; border-radius: 10px;
    padding: 10px 14px; text-align: left;
}
QPushButton[role="metric_critical"]:hover {
    background: $hover; border-color: $accent;
}
QToolBar { background: $surface; border: none; border-bottom: 1px solid $line; padding: 6px 10px; spacing: 4px; }
QToolButton { background: transparent; border: 1px solid transparent; border-radius: 7px; padding: 5px 9px; color: $text; }
QToolButton:hover { background: $hover; }
QToolButton:focus { border-color: $accent; }
QPushButton {
    background: $raised; color: $text; border: 1px solid $line; border-radius: 7px; padding: 6px 14px;
}
QPushButton:hover { background: $hover; }
QPushButton[role="subtle"] {
    background: transparent; color: $muted; border: 1px dashed $line; border-radius: 6px; padding: 5px 10px;
    text-align: left;
}
QPushButton[role="subtle"]:hover { color: $text; border-color: $accent; }
QPushButton[role="primary"] {
    background: $accent; color: $on_accent; border-color: $accent; font-weight: 600;
}
QPushButton[role="primary"]:hover { background: $accent_hover; }
QPushButton[role="ai"] {
    background: $ai_accent; color: $on_ai; border-color: $ai_accent; font-weight: 700; padding: 6px 14px;
}
QPushButton[role="ai"]:hover { background: $ai_hover; }
QPushButton[role="ai"]:checked { background: $ai_hover; border: 2px solid $text; }
QLineEdit, QPlainTextEdit, QComboBox, QSpinBox, QTimeEdit {
    background: $surface; color: $text; border: 1px solid $line; border-radius: 6px; padding: 5px 8px;
}
QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QTimeEdit:focus { border-color: $accent; }
QCalendarWidget QWidget { alternate-background-color: $raised; background-color: $surface; color: $text; }
QCalendarWidget QToolButton { color: $text; background-color: $raised; border-radius: 4px; padding: 4px 8px; }
QCalendarWidget QToolButton:hover { background-color: $hover; }
QCalendarWidget QAbstractItemView:enabled {
    color: $text; background-color: $surface; selection-background-color: $accent; selection-color: $window;
}
QTabWidget::pane { border: 1px solid $line; background: $window; border-radius: 6px; }
QTabBar::tab {
    background: $surface; color: $muted; padding: 9px 16px; border: none;
    border-bottom: 2px solid transparent;
}
QTabBar::tab:hover { background: $hover; color: $text; }
QTabBar::tab:selected { color: $text; border-bottom-color: $accent; font-weight: 600; }
QTableWidget, QTreeWidget {
    background: $surface; color: $text; border: 1px solid $line; border-radius: 6px;
    gridline-color: $line; selection-background-color: $selected; selection-color: $text;
}
QHeaderView::section {
    background: $raised; color: $muted; padding: 6px 8px; border: none; border-bottom: 1px solid $line;
    font-weight: 600;
}
QStatusBar { background: $surface; border-top: 1px solid $line; color: $muted; }
QProgressBar { background: $raised; border: none; border-radius: 3px; max-height: 6px; }
QProgressBar::chunk { background: $accent; border-radius: 3px; }
""")


def story_colors(theme_name: str = "dark") -> dict[str, str]:
    """Semantic palette for Story Graph nodes, edges, and canvas."""
    t = THEMES.get(theme_name, DARK)
    return {
        "canvas": t.window,
        "node_bg": t.surface,
        "text": t.text,
        "muted": t.muted,
        "edge": t.accent,
        "trigger": t.warning,
        "preceding": t.warning,
        "pivot": t.danger,
        "cascade": t.accent,
        "entity_link": t.ai_accent,
        "recurrence": t.muted,
        "selected": t.text,
    }


def story_chip_style(role: str, theme_name: str = "dark") -> str:
    """Stylesheet for a Story Graph legend chip matching ``role``'s node border colour."""
    palette = story_colors(theme_name)
    color = palette.get(role, palette["edge"])
    return (
        f"QLabel {{ color: {color}; border: 1.5px solid {color}; border-radius: 9px; "
        f"padding: 2px 9px; font-size: 11px; font-weight: 700; background: {palette['node_bg']}; }}"
    )


def mono(size: int = 10) -> QFont:
    font = QFont("Consolas")
    font.setStyleHint(QFont.StyleHint.Monospace)
    font.setPointSize(size)
    return font


def load_theme_name() -> str:
    target = paths.user_dir() / "appearance.json"
    try:
        data = json.loads(target.read_text("utf-8"))
        name = str(data.get("theme", "dark"))
        return name if name in THEMES else "dark"
    except (OSError, ValueError):
        return "dark"


def save_theme_name(name: str) -> None:
    if name not in THEMES:
        return
    try:
        (paths.user_dir() / "appearance.json").write_text(json.dumps({"theme": name}), "utf-8")
    except OSError:
        return


def apply_theme(app: QApplication, name: str = "dark") -> Theme:
    theme = THEMES.get(name, DARK)
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor(theme.window))
    palette.setColor(QPalette.ColorRole.WindowText, QColor(theme.text))
    palette.setColor(QPalette.ColorRole.Base, QColor(theme.surface))
    palette.setColor(QPalette.ColorRole.Text, QColor(theme.text))
    palette.setColor(QPalette.ColorRole.Button, QColor(theme.raised))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor(theme.text))
    palette.setColor(QPalette.ColorRole.Highlight, QColor(theme.selected))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor(theme.text))
    app.setPalette(palette)
    app.setStyleSheet(_STYLE.substitute(theme.__dict__))
    return theme


_SMALL_LOGO_MAX = 48  # logical px; at or below this the bold small-size artwork stays crisp


def _screen_scale() -> int:
    """Return an integer oversampling factor matching the primary screen's pixel density (min 2x)."""
    screen = QGuiApplication.primaryScreen() if QGuiApplication.instance() else None
    ratio = screen.devicePixelRatio() if screen is not None else 1.0
    return max(2, min(4, math.ceil(ratio * 2)))


def app_logo_pixmap(size: int = 36) -> QPixmap:
    """Render TARCAC's SVG icon into a crisp HiDPI QPixmap sized to ``size`` logical pixels.

    Sizes up to 48 px use ``logo_small.svg`` (bold strokes, no fine detail) so the icon stays
    legible in the toolbar; larger sizes use the full-detail ``logo.svg``.
    """
    name = "logo_small.svg" if size <= _SMALL_LOGO_MAX else "logo.svg"
    svg = paths.icons_dir() / name
    if not svg.is_file():
        svg = paths.icons_dir() / "logo.svg"
    if not svg.is_file():
        return QPixmap()
    renderer = QSvgRenderer(str(svg))
    if not renderer.isValid():
        return QPixmap()
    scale = _screen_scale()
    px = size * scale
    pixmap = QPixmap(px, px)
    pixmap.fill(QColor(0, 0, 0, 0))
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
    renderer.render(painter, QRectF(0, 0, px, px))
    painter.end()
    pixmap.setDevicePixelRatio(scale)
    return pixmap


def app_icon() -> QIcon:
    """Multi-resolution window/taskbar icon: bold artwork for small sizes, full detail for large."""
    icon = QIcon()
    for size in (16, 24, 32, 48, 64, 128, 256):
        pixmap = app_logo_pixmap(size)
        if not pixmap.isNull():
            icon.addPixmap(pixmap)
    return icon
