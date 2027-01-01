"""Draw the application icon. Run after changing the design: python packaging/make_icon.py"""

import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QGuiApplication, QImage, QPainter, QPainterPath, QPen

ROOT = Path(__file__).resolve().parents[1]


def draw(size: int) -> QImage:
    image = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    p = QPainter(image)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.scale(size / 512, size / 512)
    tile = QPainterPath()
    tile.addRoundedRect(QRectF(50, 50, 412, 412), 92, 92)
    p.fillPath(tile, QColor("#1f2b2d"))
    # A quill whose shaft is a probe line ending in a node.
    vane = QPainterPath(QPointF(372, 122))
    vane.cubicTo(250, 130, 176, 212, 186, 322)
    vane.cubicTo(292, 326, 366, 246, 372, 122)
    p.fillPath(vane, QColor("#5fb3a6"))
    p.setPen(QPen(QColor("#1f2b2d"), 13, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    p.drawLine(QPointF(318, 184), QPointF(206, 302))
    p.setPen(QPen(QColor("#e8eceb"), 15, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    p.drawLine(QPointF(202, 306), QPointF(160, 350))
    p.setBrush(QColor("#1f2b2d"))
    p.drawEllipse(QPointF(146, 366), 21, 21)
    p.end()
    return image


if __name__ == "__main__":
    app = QGuiApplication(sys.argv)
    draw(512).save(str(ROOT / "src/probequill/gui/icon.png"))
    iconset = ROOT / "build/ProbeQuill.iconset"
    iconset.mkdir(parents=True, exist_ok=True)
    for size in (16, 32, 128, 256, 512):
        draw(size).save(str(iconset / f"icon_{size}x{size}.png"))
        draw(size * 2).save(str(iconset / f"icon_{size}x{size}@2x.png"))
    draw(256).save(str(ROOT / "packaging/ProbeQuill.ico"))
