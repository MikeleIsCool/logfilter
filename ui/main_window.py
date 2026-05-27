
from typing import Callable
from PyQt6.QtCore import Qt, QDateTime
from PyQt6.QtGui import QTextCursor
from PyQt6.QtWidgets import (
    QHBoxLayout, QLabel, QMainWindow, QPushButton,
    QSplitter, QTabWidget, QTextEdit, QVBoxLayout, QWidget,
)

import config
from ui.offline_tab import OfflineTab
from ui.online_tab import OnlineTab


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("LogFilter")
        self.setMinimumSize(config.WIN_MIN_W, config.WIN_MIN_H)
        self.resize(config.WIN_DEF_W, config.WIN_DEF_H)
        self._build_ui()

    #### UI construction ####

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setSpacing(0)
        root.setContentsMargins(0, 0, 0, 0)
        root.addWidget(self._build_header())
        root.addWidget(self._build_content(), stretch=1)

        self.statusBar().showMessage("Ready. Select a mode and configure parameters.")
        self._log(
            "<span style='color:#3b82f6; font-weight:600;'>LogFilter</span>"
            " started. Select a working mode."
        )

    def _build_header(self) -> QWidget:
        header = QWidget()
        header.setFixedHeight(46)
        header.setStyleSheet("background-color: #ffffff; border-bottom: 1px solid #e2e8f0;")

        row = QHBoxLayout(header)
        row.setContentsMargins(16, 0, 18, 0)
        row.setSpacing(0)

        name = QLabel("LogFilter")
        name.setStyleSheet("color: #0f172a; font-size: 15px; font-weight: 700;"
                           "letter-spacing: 0.3px;")

        self.dot_lbl  = QLabel("●")
        self.dot_lbl.setStyleSheet("color: #cbd5e1; font-size: 10px;")
        self.mode_lbl = QLabel("Inactive")
        self.mode_lbl.setStyleSheet("color: #94a3b8; font-size: 11px; margin-left: 5px;")

        row.addWidget(name)
        row.addStretch()
        row.addWidget(self.dot_lbl)
        row.addWidget(self.mode_lbl)
        return header

    def _build_content(self) -> QWidget:
        content = QWidget()
        content.setStyleSheet("background-color: #f1f5f9;")
        layout = QVBoxLayout(content)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(0)
        layout.addWidget(self._build_splitter())
        return content

    def _build_splitter(self) -> QSplitter:
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        splitter.setStyleSheet("background: transparent;")
        splitter.addWidget(self._build_tabs())
        splitter.addWidget(self._build_log_panel())
        splitter.setStretchFactor(0, 4)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([480, 160])
        return splitter

    def _build_tabs(self) -> QTabWidget:
        self.tabs = QTabWidget()
        self.offline_tab = OfflineTab(self._log, self._set_status)
        self.online_tab  = OnlineTab(self._log,  self._set_status)
        self.tabs.addTab(self.offline_tab, "  Offline  ")
        self.tabs.addTab(self.online_tab,  "  Online  ")
        self.tabs.currentChanged.connect(self._on_tab_changed)
        return self.tabs

    def _build_log_panel(self) -> QWidget:
        self.log_panel = QTextEdit()
        self.log_panel.setReadOnly(True)
        self.log_panel.setMinimumHeight(90)

        btn_clear = QPushButton("clear")
        btn_clear.setStyleSheet("""
            QPushButton {
                background: transparent; color: #94a3b8; border: none;
                font-size: 11px; min-width: 0; min-height: 0; padding: 0 2px;
            }
            QPushButton:hover { color: #475569; }
        """)
        btn_clear.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_clear.clicked.connect(self.log_panel.clear)

        header = QHBoxLayout()
        header.setContentsMargins(2, 8, 2, 4)
        lbl = QLabel("Event log")
        lbl.setStyleSheet("color: #94a3b8; font-size: 11px;")
        header.addWidget(lbl)
        header.addStretch()
        header.addWidget(btn_clear)

        widget = QWidget()
        widget.setStyleSheet("background: transparent;")
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addLayout(header)
        layout.addWidget(self.log_panel)
        return widget

    def _connect_signals(self):
        pass  # window-level signals go here when needed

    # ── Slots ─────────────────────────────────────────────────

    def _on_tab_changed(self, idx: int):
        tab_cfg = {0: ("Offline", "#059669"), 1: ("Online", "#d97706")}
        name, color = tab_cfg[idx]
        self.dot_lbl.setStyleSheet(f"color: {color}; font-size: 10px;")
        self.mode_lbl.setStyleSheet(f"color: {color}; font-size: 11px; margin-left: 5px;")
        self.mode_lbl.setText(name)
        self._log(f"[Mode] <span style='color:{color}; font-weight:600;'>{name}</span>")

    def _log(self, message: str):
        ts = QDateTime.currentDateTime().toString("hh:mm:ss")
        self.log_panel.append(
            f"<span style='color:#9ca3af'>[{ts}]</span>&nbsp;{message}"
        )
        self.log_panel.moveCursor(QTextCursor.MoveOperation.End)

    def _set_status(self, message: str):
        self.statusBar().showMessage(message)
