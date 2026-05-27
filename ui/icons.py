"""
ui/icons.py — programmatic icon helpers and the ComboBox check-delegate.
"""
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap
from PyQt6.QtWidgets import QComboBox, QStyleOptionViewItem, QStyledItemDelegate


def check_icon(color: str = "#3b82f6") -> QIcon:
    px = QPixmap(16, 16)
    px.fill(Qt.GlobalColor.transparent)
    p = QPainter(px)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(color))
    pen.setWidthF(2.0)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.drawLine(2, 8, 6, 12)
    p.drawLine(6, 12, 14, 3)
    p.end()
    return QIcon(px)


def empty_icon() -> QIcon:
    px = QPixmap(16, 16)
    px.fill(Qt.GlobalColor.transparent)
    return QIcon(px)


class CheckDelegate(QStyledItemDelegate):
    def paint(self, painter, option, index):
        combo = self.parent()
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        is_selected = isinstance(combo, QComboBox) and index.row() == combo.currentIndex()
        opt.text = ("✓   " if is_selected else "      ") + opt.text
        super().paint(painter, opt, index)

    def sizeHint(self, option, index):
        sh = super().sizeHint(option, index)
        return sh.__class__(sh.width() + 24, sh.height())
