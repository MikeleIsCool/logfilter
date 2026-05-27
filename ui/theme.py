"""
ui/theme.py — QSS stylesheet, light QPalette, checkmark PNG helper.
"""
import os
import tempfile

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QPainter, QPalette, QPen, QPixmap

# ── Checkmark PNG ─────────────────────────────────────────────

def _write_check_png(stroke: str = "white") -> str:
    """Renders a ✓ via QPainter, saves as PNG, returns the path.

    QSS image: url(...) does not support SVG without the QtSvg plugin,
    so we generate a PNG programmatically instead.
    """
    px = QPixmap(16, 16)
    px.fill(Qt.GlobalColor.transparent)
    p = QPainter(px)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(stroke))
    pen.setWidthF(2.2)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.drawLine(2, 9, 6, 13)   # left leg of ✓
    p.drawLine(6, 13, 14, 3)  # right leg of ✓
    p.end()
    path = os.path.join(tempfile.gettempdir(), "logfilter_check.png")
    px.save(path, "PNG")
    return path.replace("\\", "/")


# ── Light palette ─────────────────────────────────────────────

def build_palette() -> QPalette:
    W   = QColor("#ffffff")
    BG  = QColor("#f1f5f9")
    TX  = QColor("#0f172a")
    HL  = QColor("#eff6ff")
    HT  = QColor("#2563eb")
    DIS = QColor("#94a3b8")

    pal = QPalette()
    for role, color in (
        (QPalette.ColorRole.Window,          BG),
        (QPalette.ColorRole.WindowText,      TX),
        (QPalette.ColorRole.Base,            W),
        (QPalette.ColorRole.AlternateBase,   QColor("#f8fafc")),
        (QPalette.ColorRole.Text,            TX),
        (QPalette.ColorRole.BrightText,      W),
        (QPalette.ColorRole.Button,          W),
        (QPalette.ColorRole.ButtonText,      TX),
        (QPalette.ColorRole.Highlight,       HL),
        (QPalette.ColorRole.HighlightedText, HT),
        (QPalette.ColorRole.ToolTipBase,     W),
        (QPalette.ColorRole.ToolTipText,     TX),
        (QPalette.ColorRole.Link,            HT),
        (QPalette.ColorRole.PlaceholderText, QColor("#94a3b8")),
    ):
        pal.setColor(role, color)

    for role, color in (
        (QPalette.ColorRole.Text,       DIS),
        (QPalette.ColorRole.ButtonText, DIS),
        (QPalette.ColorRole.WindowText, DIS),
    ):
        pal.setColor(QPalette.ColorGroup.Disabled, role, color)

    return pal


# ── Stylesheet ────────────────────────────────────────────────

def build_stylesheet() -> str:
    """Returns the full QSS with the checkmark PNG path substituted."""
    check_path = _write_check_png(stroke="white")
    return _APP_STYLE.replace("@@CHECK@@", check_path)


_APP_STYLE = """
/* ── Base ───────────────────────────────────────────────────── */
QMainWindow, QWidget {
    background-color: #f1f5f9;
    color: #0f172a;
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 12px;
}

/* ── Tabs ───────────────────────────────────────────────────── */
QTabWidget::pane {
    border: 1px solid #e2e8f0;
    border-radius: 0 8px 8px 8px;
    background-color: #f1f5f9;
    top: -1px;
}
QTabBar::tab {
    background-color: #e9eef5;
    color: #64748b;
    padding: 7px 24px;
    border: 1px solid #e2e8f0;
    border-bottom: none;
    border-radius: 6px 6px 0 0;
    margin-right: 3px;
}
QTabBar::tab:selected {
    background-color: #f1f5f9;
    color: #0f172a;
    font-weight: 600;
    border-bottom: 2px solid #3b82f6;
}
QTabBar::tab:hover:!selected {
    background-color: #f8fafc;
    color: #334155;
}

/* ── Group Box (card) ───────────────────────────────────────── */
QGroupBox {
    background-color: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 8px;
    margin-top: 14px;
    padding: 8px 12px 12px 12px;
}
QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 14px;
    padding: 0 6px;
    color: #3b82f6;
    font-size: 11px;
    font-weight: 600;
    background-color: transparent;
}

/* ── Line Edit ──────────────────────────────────────────────── */
QLineEdit {
    background-color: #ffffff;
    border: 1.5px solid #e2e8f0;
    border-radius: 6px;
    padding: 5px 10px;
    color: #0f172a;
    selection-background-color: #bfdbfe;
    selection-color: #1e40af;
}
QLineEdit:focus         { border-color: #3b82f6; background-color: #eff6ff; }
QLineEdit:disabled      { color: #94a3b8; background-color: #f8fafc; border-color: #f1f5f9; }

/* ── Buttons (default) ──────────────────────────────────────── */
QPushButton {
    background-color: #ffffff;
    color: #374151;
    border: 1.5px solid #e2e8f0;
    border-radius: 6px;
    padding: 6px 16px;
    min-width: 72px;
    min-height: 30px;
}
QPushButton:hover    { background-color: #f8fafc; border-color: #94a3b8; color: #0f172a; }
QPushButton:pressed  { background-color: #f1f5f9; border-color: #64748b; }
QPushButton:disabled { background-color: #f8fafc; color: #cbd5e1; border-color: #f1f5f9; }

/* ── Primary (Start / Listen) ───────────────────────────────── */
QPushButton#btn_start, QPushButton#btn_listen {
    background-color: #ffffff;
    color: #16a34a;
    font-weight: 600;
    border: 1.5px solid #bbf7d0;
    min-width: 140px;
}
QPushButton#btn_start:hover,    QPushButton#btn_listen:hover    { background-color: #f0fdf4; border-color: #16a34a; color: #15803d; }
QPushButton#btn_start:pressed,  QPushButton#btn_listen:pressed  { background-color: #dcfce7; border-color: #15803d; color: #15803d; }
QPushButton#btn_start:disabled, QPushButton#btn_listen:disabled { background-color: #f8fafc; color: #bbf7d0; border-color: #e2e8f0; }

/* ── Danger (Cancel / Stop) ─────────────────────────────────── */
QPushButton#btn_cancel, QPushButton#btn_stop {
    background-color: #ffffff;
    color: #ef4444;
    border: 1.5px solid #fca5a5;
    min-width: 110px;
}
QPushButton#btn_cancel:hover,    QPushButton#btn_stop:hover    { background-color: #fef2f2; border-color: #ef4444; }
QPushButton#btn_cancel:pressed,  QPushButton#btn_stop:pressed  { background-color: #fee2e2; }
QPushButton#btn_cancel:disabled, QPushButton#btn_stop:disabled { color: #fca5a5; border-color: #fecaca; }

/* ── Muted (Clear) ──────────────────────────────────────────── */
QPushButton#btn_clear {
    background-color: #f8fafc;
    color: #64748b;
    border: 1.5px solid #e2e8f0;
    min-width: 90px;
}
QPushButton#btn_clear:hover { background-color: #f1f5f9; color: #374151; border-color: #cbd5e1; }

/* ── ComboBox (web-style select) ────────────────────────────── */
QComboBox {
    background-color: #ffffff;
    border: 1.5px solid #e2e8f0;
    border-radius: 6px;
    padding: 5px 40px 5px 10px;
    color: #0f172a;
    min-width: 110px;
    min-height: 30px;
}
QComboBox:hover { border-color: #3b82f6; }
QComboBox:on    { border-color: #3b82f6; background-color: #fafcff; }

QComboBox::drop-down {
    subcontrol-origin: border;
    subcontrol-position: right center;
    width: 34px;
    border-left: 1.5px solid #e2e8f0;
    background-color: #f0f4f8;
    border-top-right-radius: 5px;
    border-bottom-right-radius: 5px;
}
QComboBox:hover::drop-down  { background-color: #dbeafe; border-left-color: #93c5fd; }
QComboBox:on::drop-down     { background-color: #bfdbfe; border-left-color: #3b82f6; }
QComboBox::down-arrow       { width: 12px; height: 12px; }

/* ── Popup list ─────────────────────────────────────────────── */
QAbstractItemView {
    background-color: #ffffff;
    color: #0f172a;
    border: 1.5px solid #e2e8f0;
    border-radius: 6px;
    outline: none;
    selection-background-color: #eff6ff;
    selection-color: #2563eb;
    padding: 3px;
}
QAbstractItemView::item {
    padding: 5px 10px;
    min-height: 28px;
    color: #0f172a;
    background-color: transparent;
    border-radius: 4px;
}
QAbstractItemView::item:hover    { background-color: #eff6ff; color: #2563eb; }
QAbstractItemView::item:selected { background-color: #3b82f6; color: #ffffff; }

/* ── CheckBox ───────────────────────────────────────────────── */
QCheckBox { color: #374151; spacing: 8px; }
QCheckBox::indicator {
    width: 16px; height: 16px;
    background-color: #ffffff;
    border: 1.5px solid #d1d5db;
    border-radius: 3px;
}
QCheckBox::indicator:checked { background-color: #3b82f6; border-color: #3b82f6; image: url(@@CHECK@@); }
QCheckBox::indicator:hover   { border-color: #3b82f6; }

/* ── RadioButton → square + checkmark ──────────────────────── */
QRadioButton { color: #374151; spacing: 7px; }
QRadioButton::indicator {
    width: 16px; height: 16px;
    background-color: #ffffff;
    border: 1.5px solid #d1d5db;
    border-radius: 3px;
}
QRadioButton::indicator:checked { background-color: #3b82f6; border-color: #3b82f6; image: url(@@CHECK@@); }
QRadioButton::indicator:hover   { border-color: #3b82f6; }

/* ── Log / Text Area ────────────────────────────────────────── */
QTextEdit {
    background-color: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    color: #374151;
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 11px;
    padding: 6px 8px;
}

/* ── Status Bar ─────────────────────────────────────────────── */
QStatusBar {
    background-color: #f8fafc;
    color: #64748b;
    border-top: 1px solid #e2e8f0;
    font-size: 11px;
    padding: 0 10px;
}
QStatusBar::item { border: none; }

/* ── Scrollbar ──────────────────────────────────────────────── */
QScrollBar:vertical {
    background: #f8fafc;
    width: 8px;
    margin: 0;
    border-radius: 4px;
}
QScrollBar::handle:vertical          { background: #cbd5e1; min-height: 24px; border-radius: 4px; }
QScrollBar::handle:vertical:hover    { background: #94a3b8; }
QScrollBar::add-line:vertical,
QScrollBar::sub-line:vertical        { height: 0; }
QScrollBar::add-page:vertical,
QScrollBar::sub-page:vertical        { background: none; }

/* ── Splitter handle ────────────────────────────────────────── */
QSplitter::handle:vertical {
    height: 5px;
    background-color: #f1f5f9;
    border-top: 1px solid #e2e8f0;
    border-bottom: 1px solid #e2e8f0;
    margin: 1px 0;
    image: none;
}
QSplitter::handle:vertical:hover   { background-color: #dbeafe; border-color: #93c5fd; }
QSplitter::handle:vertical:pressed { background-color: #bfdbfe; }

/* ── Frame separators ───────────────────────────────────────── */
QFrame[frameShape="5"] { color: #e2e8f0; }
"""
