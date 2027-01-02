# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

"""Generate Windows .ico from src/tarcac/data/icons/logo.svg during packaging."""

from __future__ import annotations

import struct
from pathlib import Path

from PySide6.QtCore import QBuffer, QIODevice, Qt
from PySide6.QtGui import QImage, QPainter
from PySide6.QtSvg import QSvgRenderer

SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)


def _png(logo: QSvgRenderer, size: int) -> bytes:
    image = QImage(size, size, QImage.Format.Format_ARGB32)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
    logo.render(painter)
    painter.end()
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG")  # type: ignore[call-overload]
    return bytes(buffer.data().data())


SMALL_MAX = 32  # sizes at or below this use the bold small-size artwork (logo_small.svg)


def write(svg: Path, target: Path) -> Path:
    logo = QSvgRenderer(str(svg))
    if not logo.isValid():
        raise ValueError(f"cannot render {svg}")
    small_svg = svg.with_name("logo_small.svg")
    small = QSvgRenderer(str(small_svg)) if small_svg.is_file() else logo
    if not small.isValid():
        small = logo
    pictures = [_png(small if size <= SMALL_MAX else logo, size) for size in SIZES]
    table, offset = struct.pack("<HHH", 0, 1, len(SIZES)), 6 + 16 * len(SIZES)
    for size, data in zip(SIZES, pictures, strict=True):
        side = size % 256
        table += struct.pack("<BBBBHHII", side, side, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(table + b"".join(pictures))
    return target
