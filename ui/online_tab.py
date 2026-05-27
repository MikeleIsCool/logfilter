"""
ui/online_tab.py — Онлайн-режим: UDP syslog приймач, live-лічильники,
                   збереження snapshot'у в звіт.

Підключений до core_online.live_engine.LiveEngine — той інкапсулює
сервер, ring buffer і per-source статистику. Tab лише відмальовує
сигнали engine у лічильники й лог.
"""
from __future__ import annotations

import os
import re
from typing import Callable

from PyQt6.QtCore    import Qt
from PyQt6.QtWidgets import (
    QButtonGroup, QCheckBox, QComboBox, QFileDialog, QFrame, QGroupBox,
    QHBoxLayout, QLabel, QLineEdit, QPushButton, QSizePolicy,
    QVBoxLayout, QWidget,
)

import config
from ui.helpers import build_device_row
from ui.icons   import CheckDelegate

from core_online.live_engine import LiveEngine


# ── Mapping UI → engine ──────────────────────────────────────────
_DEVICE_HINT = {"Cisco": "cisco", "MikroTik": "mikrotik", "Both": "auto"}

_SEV_MAP = {
    "<= Notice  (5)":  5,
    "<= Warning (4)":  4,
    "<= Error   (3)":  3,
    "All  (0-7)":      7,
}

_EXT = {"XLSX": "xlsx", "JSON": "json", "CSV": "csv"}


class OnlineTab(QWidget):
    def __init__(self, log_fn: Callable, status_fn: Callable):
        super().__init__()
        self.log = log_fn
        self.set_status = status_fn

        # Кеші для UI-лічильників (оновлюються від engine.counters_changed)
        self._cnt_recv = 0
        self._cnt_drop = 0
        self._cnt_buf  = 0
        self._cnt_fwd  = 0

        # Engine — створюється при Старті, знищується при Стопі
        self._engine: LiveEngine | None = None

        self._build_ui()

    # ── UI construction ───────────────────────────────────────

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.setContentsMargins(12, 10, 12, 12)
        layout.addWidget(self._build_listener_group())
        layout.addWidget(self._build_stats_group(), stretch=1)
        layout.addWidget(self._build_split_checkbox())
        layout.addLayout(self._build_action_row())
        self._connect_signals()

    def _build_split_checkbox(self) -> QCheckBox:
        self.chk_split = QCheckBox(
            "Split by device  "
            "(XLSX — separate sheet, JSON — key by hostname, CSV — separate file)"
        )
        self.chk_split.setToolTip(
            "If enabled, events are grouped by hostname.\n"
            "The format is chosen when clicking \"Save report...\"."
        )
        return self.chk_split

    def _build_listener_group(self) -> QGroupBox:
        grp = QGroupBox("Syslog Listener")
        grp.setMinimumHeight(config.GRP_LISTEN_H)
        layout = QVBoxLayout(grp)
        layout.setSpacing(8)
        layout.setContentsMargins(12, 16, 12, 10)
        layout.addLayout(self._build_addr_row())
        layout.addLayout(self._build_device_row())
        layout.addLayout(self._build_severity_row())
        layout.addLayout(self._build_forward_row())
        return grp

    def _build_addr_row(self) -> QHBoxLayout:
        lbl_ip = QLabel("Listen on address:")
        lbl_ip.setFixedWidth(180)
        lbl_ip.setStyleSheet("color: #64748b;")

        self.le_ip = QLineEdit("0.0.0.0")
        self.le_ip.setFixedWidth(config.IP_MAX_W)
        self.le_ip.setToolTip("0.0.0.0 — all network interfaces")

        lbl_port = QLabel("Port:")
        lbl_port.setFixedWidth(config.LBL_PORT_W)
        lbl_port.setStyleSheet("color: #64748b;")

        self.le_port = QLineEdit("5140")
        self.le_port.setFixedWidth(config.PORT_W)
        self.le_port.setToolTip(
            "5140 = common alternative syslog port.\n"
            "514 = standard (requires admin privileges on Windows)."
        )

        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(lbl_ip)
        row.addWidget(self.le_ip)
        row.addSpacing(12)
        row.addWidget(lbl_port)
        row.addWidget(self.le_port)
        row.addStretch()           # тримає блок ліворуч, як у решті рядків
        return row

    def _build_device_row(self) -> QHBoxLayout:
        lbl = QLabel("Device type:")
        lbl.setFixedWidth(180)
        lbl.setStyleSheet("color: #64748b;")
        row, (self.rb_cisco_o, self.rb_mikrotik_o, self.rb_both_o), _ = build_device_row(
            self, labels=("Cisco", "MikroTik", "Both"), default_index=2,
        )
        row.insertWidget(0, lbl)
        return row

    def _build_severity_row(self) -> QHBoxLayout:
        lbl = QLabel("Severity")
        lbl.setFixedWidth(180)
        lbl.setStyleSheet("color: #64748b;")

        self.cb_severity = QComboBox()
        self.cb_severity.addItems(list(_SEV_MAP.keys()))
        self.cb_severity.setCurrentIndex(3)   # All (0-7) за замовч.
        self.cb_severity.setFixedWidth(config.FMT_COMBO_W + 16)
        self.cb_severity.setItemDelegate(CheckDelegate(self.cb_severity))
        self.cb_severity.setToolTip(
            "Records with severity above the threshold "
            "are filtered out (not included in the report)."
        )

        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(lbl)
        row.addWidget(self.cb_severity)
        row.addStretch()
        return row

    def _build_forward_row(self) -> QHBoxLayout:
        self.chk_forward = QCheckBox("Forward to:")
        self.chk_forward.setFixedWidth(180)
        self.chk_forward.setToolTip(
            "Relay records that pass the filter to an upstream\n"
            "syslog collector over UDP (host:port)."
        )

        self.le_fwd_host = QLineEdit()
        self.le_fwd_host.setPlaceholderText("192.168.0.10")
        self.le_fwd_host.setFixedWidth(config.IP_MAX_W)
        self.le_fwd_host.setEnabled(False)

        lbl_fport = QLabel("Port:")
        lbl_fport.setFixedWidth(config.LBL_PORT_W)
        lbl_fport.setStyleSheet("color: #64748b;")

        self.le_fwd_port = QLineEdit("514")
        self.le_fwd_port.setFixedWidth(config.PORT_W)
        self.le_fwd_port.setEnabled(False)

        self.chk_forward.toggled.connect(self.le_fwd_host.setEnabled)
        self.chk_forward.toggled.connect(self.le_fwd_port.setEnabled)

        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(self.chk_forward)
        row.addWidget(self.le_fwd_host)
        row.addSpacing(12)
        row.addWidget(lbl_fport)
        row.addWidget(self.le_fwd_port)
        row.addStretch()
        return row

    def _build_stats_group(self) -> QGroupBox:
        grp = QGroupBox("Statistics  (real time)")
        grp.setMinimumHeight(config.GRP_STATS_H)
        grp.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        layout = QHBoxLayout(grp)
        layout.setContentsMargins(16, 18, 16, 16)
        layout.setSpacing(0)

        vb1, self.lbl_recv = self._counter_widget("Received", "#2563eb")
        vb2, self.lbl_drop = self._counter_widget("Dropped",  "#d97706")
        vb3, self.lbl_buf  = self._counter_widget("In buffer","#059669")
        vb4, self.lbl_fwd  = self._counter_widget("Forwarded","#7c3aed")

        layout.addStretch(1)
        layout.addLayout(vb1, 2)
        layout.addSpacing(8); layout.addWidget(self._vsep()); layout.addSpacing(8)
        layout.addLayout(vb2, 2)
        layout.addSpacing(8); layout.addWidget(self._vsep()); layout.addSpacing(8)
        layout.addLayout(vb3, 2)
        layout.addSpacing(8); layout.addWidget(self._vsep()); layout.addSpacing(8)
        layout.addLayout(vb4, 2)
        layout.addStretch(1)
        return grp

    def _build_action_row(self) -> QHBoxLayout:
        self.btn_reset  = QPushButton("Reset")
        self.btn_save   = QPushButton("Save report...")
        self.btn_stop   = QPushButton("Stop")
        self.btn_listen = QPushButton("Start listener")

        self.btn_reset .setObjectName("btn_reset")
        self.btn_save  .setObjectName("btn_save")
        self.btn_stop  .setObjectName("btn_stop")
        self.btn_listen.setObjectName("btn_listen")

        self.btn_reset.setToolTip(
            "Clear counters and buffer.\n"
            "Available only when the listener is stopped."
        )

        self.btn_stop.setEnabled(False)
        self.btn_save.setEnabled(False)

        row = QHBoxLayout()
        row.setSpacing(8)
        row.addStretch()
        row.addWidget(self.btn_reset)
        row.addWidget(self.btn_save)
        row.addWidget(self.btn_stop)
        row.addWidget(self.btn_listen)
        return row

    def _connect_signals(self):
        self.btn_listen.clicked.connect(self._start_listener)
        self.btn_stop  .clicked.connect(self._stop_listener)
        self.btn_save  .clicked.connect(self._save_report)
        self.btn_reset .clicked.connect(self._reset_stats)

    # ── Helpers ───────────────────────────────────────────────

    @staticmethod
    def _counter_widget(label: str, num_color: str) -> tuple:
        lbl_val = QLabel("0")
        lbl_val.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lbl_val.setStyleSheet(
            f"color: {num_color}; font-size: 32px; font-weight: 700;"
            "font-family: 'Consolas', monospace;"
        )
        lbl_title = QLabel(label)
        lbl_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lbl_title.setStyleSheet("color: #9ca3af; font-size: 11px;")

        vbox = QVBoxLayout()
        vbox.setSpacing(4)
        vbox.addStretch()
        vbox.addWidget(lbl_val)
        vbox.addWidget(lbl_title)
        vbox.addStretch()
        return vbox, lbl_val

    @staticmethod
    def _vsep() -> QFrame:
        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.VLine)
        sep.setStyleSheet("color: #e2e8f0;")
        sep.setFixedWidth(1)
        return sep

    def _inputs_enabled(self, state: bool):
        for w in (self.le_ip, self.le_port,
                  self.rb_cisco_o, self.rb_mikrotik_o, self.rb_both_o,
                  self.cb_severity, self.chk_forward):
            w.setEnabled(state)
        # Поля форвардингу активні лише коли інпути ввімкнені І чекбокс стоїть
        fwd_on = state and self.chk_forward.isChecked()
        self.le_fwd_host.setEnabled(fwd_on)
        self.le_fwd_port.setEnabled(fwd_on)

    # ── Slots: Listener control ───────────────────────────────

    def _start_listener(self):
        ip   = self.le_ip.text().strip()   or "0.0.0.0"
        port_s = self.le_port.text().strip() or "5140"
        try:
            port = int(port_s)
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            self.log(f"[Online] <span style='color:#ef4444'>"
                     f"Invalid port: {port_s!r}</span>")
            self.set_status(f"Port must be an integer 1..65535")
            return

        dev_text = next(
            (rb.text() for rb in (self.rb_cisco_o, self.rb_mikrotik_o, self.rb_both_o)
             if rb.isChecked()),
            "Both",
        )
        hint = _DEVICE_HINT.get(dev_text, "auto")
        max_sev = _SEV_MAP.get(self.cb_severity.currentText(), 5)

        # Створюємо engine
        self._engine = LiveEngine(
            port         = port,
            bind_addr    = ip,
            device_hint  = hint,
            max_severity = max_sev,
            buffer_size  = 10_000,
            parent       = self,
        )
        self._engine.started         .connect(self._on_started)
        self._engine.stopped         .connect(self._on_stopped)
        self._engine.error           .connect(self._on_error)
        self._engine.new_record      .connect(self._on_new_record)
        self._engine.counters_changed.connect(self._on_counters_changed)
        self._engine.forward_counters.connect(self._on_forward_counters)

        # Скидаємо лічильники
        self._cnt_recv = self._cnt_drop = self._cnt_buf = self._cnt_fwd = 0
        self._refresh_counters()

        # Форвардинг (опціонально) валідуємо ДО bind: якщо адреса невалідна —
        # перериваємо старт, щоб не створити ілюзію надсилання на SIEM.
        fwd_log = ""
        if self.chk_forward.isChecked():
            fwd_log = self._setup_forwarding()
            if fwd_log is None:        # помилка — listener не запускаємо
                self._engine.deleteLater()
                self._engine = None
                return

        if not self._engine.start():
            self._engine.disable_forwarding()   # звільняємо fwd-сокет
            self._engine.deleteLater()
            self._engine = None    # bind failed — повертаємо UI
            return

        # UI: блокуємо вхідні поля, активуємо Stop
        self._inputs_enabled(False)
        self.btn_listen.setEnabled(False)
        self.btn_stop  .setEnabled(True)
        self.btn_save  .setEnabled(True)

        self.log(
            f"[Online] <span style='color:#2563eb'>Listener started</span>  |  "
            f"{ip}:{port}  |  type: {dev_text}  |  severity <= {max_sev}{fwd_log}"
        )
        self.set_status(f"Listening  {ip}:{port}  —  {dev_text}")

    def _setup_forwarding(self) -> str | None:
        """
        Вмикає форвардинг на engine за даними з полів.

        Повертає:
          • шматок тексту для лог-рядка старту — якщо форвардинг увімкнено;
          • None — якщо адреса/порт невалідні (старт listener треба перервати).
        """
        host   = self.le_fwd_host.text().strip()
        port_s = self.le_fwd_port.text().strip() or "514"

        if not host:
            self.log("[Online] <span style='color:#ef4444'>"
                     "Forward host is empty — fix it or uncheck \"Forward to:\"</span>")
            self.set_status("Enter a forward host or uncheck \"Forward to:\"")
            return None
        try:
            fport = int(port_s)
            if not (1 <= fport <= 65535):
                raise ValueError
        except ValueError:
            self.log(f"[Online] <span style='color:#ef4444'>"
                     f"Invalid forward port: {port_s!r}</span>")
            self.set_status("Forward port must be an integer 1..65535")
            return None

        if not self._engine.enable_forwarding(host, fport):
            # enable_forwarding вже залогувало причину через error() → _on_error
            self.set_status(f"Cannot resolve forward address: {host}")
            return None
        return f"  |  forward -> {host}:{fport}"

    def _stop_listener(self):
        if self._engine is None:
            return
        self._engine.stop()
        # Engine лишається живим (buffer ще містить дані для збереження).

        self._inputs_enabled(True)
        self.btn_listen.setEnabled(True)
        self.btn_stop  .setEnabled(False)

        fwd_txt = (f"  forwarded: <b>{self._cnt_fwd}</b>"
                   if self._cnt_fwd else "")
        self.log(
            f"[Online] <span style='color:#ef4444'>Listener stopped</span>  |  "
            f"received: <b>{self._cnt_recv}</b>  "
            f"dropped: <b>{self._cnt_drop}</b>  "
            f"in buffer: <b>{self._cnt_buf}</b>"
            f"{fwd_txt}"
        )
        self.set_status(
            f"Listener stopped  —  recv:{self._cnt_recv}  "
            f"drop:{self._cnt_drop}  buf:{self._cnt_buf}"
        )

    # ── Slots: Engine signals ─────────────────────────────────

    def _on_started(self, port: int):
        pass  # лог уже виведено в _start_listener

    def _on_stopped(self):
        pass  # лог уже виведено в _stop_listener

    def _on_error(self, msg: str):
        self.log(f"[Online] <span style='color:#ef4444'>{msg}</span>")
        self.set_status(msg)
        # If bind failed — revert UI to «stopped» state
        if not (self._engine and self._engine.is_running):
            self._inputs_enabled(True)
            self.btn_listen.setEnabled(True)
            self.btn_stop  .setEnabled(False)

    def _on_counters_changed(self, recv: int, parsed: int, in_buf: int):
        # «Відсіяно» = все, що прийшло, мінус те, що в буфері, мінус нерозпізнане
        # Беремо точне значення з engine (parsed - в буфері це лише noise+filter)
        self._cnt_recv = recv
        self._cnt_buf  = in_buf
        if self._engine is not None:
            self._cnt_drop = (self._engine.total_noise
                              + self._engine.total_routine
                              + self._engine.total_filtered)
        else:
            self._cnt_drop = recv - in_buf
        self._refresh_counters()

    def _on_new_record(self, rec):
        """
        Подія потрапила в buffer. Шумити в лог-панелі на кожен рядок
        не можна (тисячі рядків/с). Логуємо тільки «важливі»:
          • severity ≤ 3 (error/critical/alert/emergency)
          • login failures (auth-події)
          • interface down
        """
        msg_low = rec.message.lower()
        is_critical = rec.severity <= 2          # emergency/alert/critical
        is_error    = rec.severity == 3
        is_auth_fail = "login failure" in msg_low or "login failed" in msg_low
        is_link_down = ("link down" in msg_low or
                        "changed state to down" in msg_low)

        if not (is_critical or is_error or is_auth_fail or is_link_down):
            return

        color = "#dc2626" if is_critical else "#ea580c" if is_error else "#d97706"
        sev_name = ["EMRG","ALRT","CRIT","ERR","WARN","NOTE","INFO","DBG"][rec.severity]
        self.log(
            f"[Online] <span style='color:{color}'>{sev_name}</span>  "
            f"<b>{rec.hostname}</b> "
            f"<span style='color:#64748b'>[{rec.category}]</span> "
            f"{rec.message[:90]}"
        )

    def _on_forward_counters(self, sent: int, failed: int):
        self._cnt_fwd = sent
        self.lbl_fwd.setText(str(sent))
        if failed:
            self.lbl_fwd.setToolTip(f"sent: {sent}   failed: {failed}")

    def _refresh_counters(self):
        self.lbl_recv.setText(str(self._cnt_recv))
        self.lbl_drop.setText(str(self._cnt_drop))
        self.lbl_buf .setText(str(self._cnt_buf))
        self.lbl_fwd .setText(str(self._cnt_fwd))

    # ── Slots: Reset / Save ───────────────────────────────────

    def _reset_stats(self):
        """
        Clears counters, buffer and per-source statistics.
        Allowed only when the listener is stopped — otherwise we'd
        have a race condition while datagrams are still arriving.
        """
        if self._engine is not None and self._engine.is_running:
            self.log("[Online] <span style='color:#ef4444'>"
                     "Reset is only possible when the listener is stopped</span>")
            self.set_status("Stop the listener first, then reset")
            return

        if self._engine is not None:
            self._engine.reset_all()

        self._cnt_recv = self._cnt_drop = self._cnt_buf = self._cnt_fwd = 0
        self.lbl_fwd.setToolTip("")
        self._refresh_counters()

        # Save button loses its point — buffer is empty now
        self.btn_save.setEnabled(False)

        self.log("[Online] <span style='color:#64748b'>Counters and buffer cleared</span>")
        self.set_status("Counters cleared")

    def _save_report(self):
        if self._engine is None or len(self._engine.buffer) == 0:
            self.log("[Online] <span style='color:#ef4444'>"
                     "Buffer is empty — nothing to save</span>")
            self.set_status("Buffer is empty")
            return

        # File dialog
        path, sel_filter = QFileDialog.getSaveFileName(
            self, "Save buffer snapshot",
            "online_snapshot.xlsx",
            "XLSX (*.xlsx);;JSON (*.json);;CSV (*.csv)",
        )
        if not path:
            return

        # Визначаємо формат за обраним фільтром / розширенням
        ext = os.path.splitext(path)[1].lower().lstrip(".")
        if ext not in ("xlsx", "json", "csv"):
            # додаємо за активним фільтром
            if "JSON" in sel_filter:   ext = "json"
            elif "CSV" in sel_filter:  ext = "csv"
            else:                      ext = "xlsx"
            path = f"{os.path.splitext(path)[0]}.{ext}"

        try:
            n = self._engine.export_snapshot(
                path,
                fmt        = ext,
                split      = self.chk_split.isChecked(),
                agg_window = 60,
            )
        except Exception as exc:
            self.log(f"[Online] <span style='color:#ef4444'>"
                     f"Save error: {exc}</span>")
            self.set_status(f"Error: {exc}")
            return

        self.log(
            f"[Online] <span style='color:#059669'>Snapshot saved</span>  "
            f"Records: <b>{n}</b>  ->  <b>{path}</b>"
        )
        self.set_status(f"Saved {n} records: {path}")
