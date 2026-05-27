"""
ui/offline_tab.py — Offline analysis tab (file selection, settings, output).
"""
import os
from typing import Callable

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox, QComboBox, QFileDialog, QGroupBox,
    QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QSizePolicy, QVBoxLayout, QWidget,
)

import config
from ui.helpers import build_device_row
from ui.icons import CheckDelegate
from core_offline.worker import AnalysisWorker

# Radio button text → engine hint
_DEVICE_HINT = {"Cisco": "cisco", "MikroTik": "mikrotik", "Auto": "auto"}

# Severity filter: display text → numeric threshold
_SEV_MAP = {
    "<= Notice  (5)":  5,
    "<= Warning (4)":  4,
    "<= Error   (3)":  3,
    "All  (0-7)":      7,
}

# Aggregation window: display text → seconds
_AGG_MAP = {
    "Off":   0,
    "30 s":  30,
    "1 min": 60,
    "5 min": 300,
}


class OfflineTab(QWidget):
    def __init__(self, log_fn: Callable, status_fn: Callable):
        super().__init__()
        self.log = log_fn
        self.set_status = status_fn
        self.selected_files: list[str] = []
        self.source_dir: str = ""
        self._worker: AnalysisWorker | None = None
        self._build_ui()

    # ── UI construction ───────────────────────────────────────

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.setContentsMargins(12, 10, 12, 12)
        layout.addWidget(self._build_files_group())
        layout.addWidget(self._build_settings_group(), stretch=1)
        layout.addWidget(self._build_action_row())
        self._connect_signals()

    def _build_files_group(self) -> QGroupBox:
        grp = QGroupBox("Input files")
        grp.setMinimumHeight(config.GRP_FILES_H)
        layout = QVBoxLayout(grp)
        layout.setSpacing(6)
        layout.setContentsMargins(12, 16, 12, 12)

        # Рядок 1: кнопки вибору 
        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.btn_files  = QPushButton("Select files")
        self.btn_folder = QPushButton("Select folder")
        btn_row.addWidget(self.btn_files)
        btn_row.addWidget(self.btn_folder)
        btn_row.addStretch(1)

        # Рядок 2: інфо-лейбл
        info_row = QHBoxLayout()
        info_row.setSpacing(6)
        info_row.setContentsMargins(240, 0, 0, 0)
        self.lbl_files_info = QLabel("No files selected")
        self.lbl_files_info.setStyleSheet("color: #94a3b8; font-size: 11px;")
        self.lbl_files_info.setMinimumWidth(0)            

        self.btn_clear_files = QPushButton("clear")
        self.btn_clear_files.setStyleSheet("""
            QPushButton {
                background: transparent; color: #94a3b8; border: none;
                font-size: 11px; min-width: 0; min-height: 0; padding: 0 2px;
            }
            QPushButton:hover { color: #475569; }
        """)
        self.btn_clear_files.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_clear_files.setVisible(False)

        info_row.addSpacing(config.FILE_INFO_LEFT_OFFSET)
        info_row.addWidget(self.lbl_files_info, 1)
        info_row.addWidget(self.btn_clear_files)

        layout.addLayout(btn_row)
        layout.addLayout(info_row)
        return grp

    def _build_settings_group(self) -> QGroupBox:
        grp = QGroupBox("Analysis parameters")
        grp.setMinimumHeight(config.GRP_SETTINGS_H)
        grp.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        layout = QVBoxLayout(grp)
        layout.setSpacing(10)
        layout.setContentsMargins(12, 18, 12, 12)
        layout.addLayout(self._build_device_row())
        layout.addLayout(self._build_format_row())
        layout.addLayout(self._build_filter_agg_row())
        layout.addLayout(self._build_exclude_row())
        layout.addLayout(self._build_path_row())
        layout.addWidget(self._build_split_checkbox())
        return grp

    def _build_device_row(self) -> QHBoxLayout:
        lbl = QLabel("Device type:")
        lbl.setFixedWidth(config.LBL_STD_W)
        lbl.setStyleSheet("color: #64748b;")
        row, (self.rb_cisco, self.rb_mikrotik, self.rb_auto), _ = build_device_row(
            self, labels=("Cisco", "MikroTik", "Auto"), default_index=-1,
        )
        row.insertWidget(0, lbl)
        return row

    def _build_format_row(self) -> QHBoxLayout:
        lbl = QLabel("Output format:")
        lbl.setFixedWidth(config.LBL_STD_W)
        lbl.setStyleSheet("color: #64748b;")
        self.cb_format = QComboBox()
        self.cb_format.addItems(["XLSX", "JSON", "CSV", "CEF"])
        self.cb_format.setFixedWidth(config.FMT_COMBO_W)
        self.cb_format.setItemDelegate(CheckDelegate(self.cb_format))
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(lbl)
        row.addWidget(self.cb_format)
        row.addStretch()
        return row

    def _build_filter_agg_row(self) -> QHBoxLayout:
        # ── Severity filter ──────────────────────────────
        lbl_sev = QLabel("Severity")
        lbl_sev.setFixedWidth(config.LBL_STD_W)
        lbl_sev.setStyleSheet("color: #64748b;")
        self.cb_severity = QComboBox()
        self.cb_severity.addItems(list(_SEV_MAP.keys()))
        self.cb_severity.setCurrentIndex(3)   # All (0-7) за замовч.
        self.cb_severity.setFixedWidth(config.FMT_COMBO_W + 16)
        self.cb_severity.setItemDelegate(CheckDelegate(self.cb_severity))

        # ── Aggregation window ───────────────────────────
        lbl_agg = QLabel("Aggregation:")
        lbl_agg.setStyleSheet("color: #64748b; margin-left: 12px;")
        self.cb_agg = QComboBox()
        self.cb_agg.addItems(list(_AGG_MAP.keys()))
        self.cb_agg.setCurrentIndex(2)   # 1 хв за замовч.
        self.cb_agg.setFixedWidth(config.FMT_COMBO_W - 20)
        self.cb_agg.setItemDelegate(CheckDelegate(self.cb_agg))

        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(lbl_sev)
        row.addWidget(self.cb_severity)
        row.addWidget(lbl_agg)
        row.addWidget(self.cb_agg)
        row.addStretch()
        return row

    def _build_exclude_row(self) -> QHBoxLayout:
        lbl = QLabel("Exclude:")
        lbl.setFixedWidth(config.LBL_STD_W)
        lbl.setStyleSheet("color: #64748b;")

        self.le_excl_cat = QLineEdit()
        self.le_excl_cat.setPlaceholderText("categories: firewall, dhcp")
        self.le_excl_cat.setToolTip(
            "Comma-separated categories to drop entirely\n"
            "(e.g. firewall, dhcp, system). Case-insensitive."
        )

        self.le_excl_sub = QLineEdit()
        self.le_excl_sub.setPlaceholderText("substrings: permit, keepalive")
        self.le_excl_sub.setToolTip(
            "Comma-separated substrings; a record is dropped if its\n"
            "message contains any of them. Case-insensitive."
        )

        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(lbl)
        row.addWidget(self.le_excl_cat, 1)
        row.addWidget(self.le_excl_sub, 1)
        return row

    def _build_path_row(self) -> QHBoxLayout:
        lbl = QLabel("Save report:")
        lbl.setFixedWidth(config.LBL_STD_W)
        lbl.setStyleSheet("color: #64748b;")
        self.le_save_path = QLineEdit()
        self.le_save_path.setPlaceholderText("Specify report file path...")
        self.btn_browse = QPushButton("Browse")
        self.btn_browse.setFixedWidth(config.BROWSE_W)
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(lbl)
        row.addWidget(self.le_save_path, 1)
        row.addWidget(self.btn_browse)
        return row

    def _build_split_checkbox(self) -> QCheckBox:
        self.chk_split = QCheckBox("")
        self._update_split_label(self.cb_format.currentText())
        return self.chk_split

    def _build_action_row(self) -> QWidget:
        self.btn_clear  = QPushButton("Reset")
        self.btn_cancel = QPushButton("Cancel")
        self.btn_start  = QPushButton("Start")
        self.btn_clear.setObjectName("btn_clear")
        self.btn_cancel.setObjectName("btn_cancel")
        self.btn_start.setObjectName("btn_start")
        self.btn_cancel.setEnabled(False)

        container = QWidget()
        row = QHBoxLayout(container)
        row.setContentsMargins(0, 4, 0, 0)
        row.setSpacing(8)
        row.addStretch()
        row.addWidget(self.btn_clear)
        row.addWidget(self.btn_cancel)
        row.addWidget(self.btn_start)
        row.addStretch()
        return container

    def _connect_signals(self):
        self.btn_files.clicked.connect(self._select_files)
        self.btn_folder.clicked.connect(self._select_folder)
        self.btn_clear_files.clicked.connect(self._clear_files)
        self.btn_browse.clicked.connect(self._browse_save)
        self.btn_start.clicked.connect(self._start)
        self.btn_cancel.clicked.connect(self._cancel)
        self.btn_clear.clicked.connect(self._clear)
        self.cb_format.currentTextChanged.connect(self._on_format_changed)

    # ── File selection ────────────────────────────────────────

    def _select_files(self):
        files, _ = QFileDialog.getOpenFileNames(
            self, "Select log files", "",
            "Log files (*.log *.txt *.syslog);;All files (*.*)",
        )
        if not files:
            return
        self.selected_files = files
        self.source_dir = os.path.dirname(files[0])
        self._on_source_selected(len(files))

    def _select_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Select folder with logs")
        if not folder:
            return
        files = [
            os.path.join(folder, f) for f in os.listdir(folder)
            if f.lower().endswith((".log", ".txt", ".syslog"))
        ]
        self.selected_files = files
        self.source_dir = folder
        self._on_source_selected(len(files))

    def _on_source_selected(self, file_count: int):
        preview = (self.selected_files[0] if file_count == 1
                   else f"{self.selected_files[0]}  (+{file_count - 1})")
        self.lbl_files_info.setText(f"Files found: {file_count}    {preview}")
        self.lbl_files_info.setStyleSheet("color: #059669; font-size: 11px;")
        self.btn_clear_files.setVisible(True)

        if not self.le_save_path.text().strip():
            fmt = self.cb_format.currentText().lower()
            self.le_save_path.setText(os.path.join(self.source_dir, f"report.{fmt}"))

        self.log(
            f"[Offline] Source: <b>{self.source_dir}</b>  "
            f"->  files found: {file_count}"
        )
        self.set_status(f"Source: {self.source_dir}  ({file_count} file(s))")

    _EXT = {"XLSX": "xlsx", "JSON": "json", "CSV": "csv", "CEF": "cef"}

    _SPLIT_LABELS = {
        "XLSX": "Split by device  (separate sheet for each device)",
        "JSON": "Split by device  (separate keys by hostname in JSON)",
        "CSV":  "Split by device  (separate .csv file for each device)",
        "CEF":  "Split by device  (separate .cef file for each device)",
    }

    def _on_format_changed(self, fmt: str):
        """Updates the path extension and split-checkbox label when format changes."""
        path = self.le_save_path.text().strip()
        if path:
            base = os.path.splitext(path)[0]
            self.le_save_path.setText(f"{base}.{self._EXT.get(fmt, 'xlsx')}")
        self._update_split_label(fmt)

    def _update_split_label(self, fmt: str):
        self.chk_split.setText(self._SPLIT_LABELS.get(fmt, "Split by device"))

    def _browse_save(self):
        fmt = self.cb_format.currentText()
        ext = self._EXT[fmt]
        path, _ = QFileDialog.getSaveFileName(
            self, "Save report as", f"report.{ext}", f"{fmt} files (*.{ext})",
        )
        if not path:
            return
        self.le_save_path.setText(path)
        self.log(f"[Offline] Save path: {path}")
        self.set_status(f"Report: {path}")

    # ── Analysis control ──────────────────────────────────────

    def _validate_save_path(self, path: str, fmt: str) -> str | None:
        """
        Validates the report save path:
          • not empty
          • no forbidden characters (Windows: < > : " | ? *)
          • parent directory exists
          • has correct extension (xlsx/json/csv) — added if missing

        Returns the corrected path or None (if an error was reported).
        """
        import re

        # 1. Forbidden chars (Windows reserved: < > : " | ? *).
        # Colon is allowed after a drive letter (C:), so skip it.
        path_no_drive = path[2:] if (len(path) >= 2 and path[1] == ":") else path
        bad = re.search(r'[<>:"|?*]', path_no_drive)
        if bad:
            self._show_path_error(
                f"Path contains a forbidden character: {bad.group(0)!r}"
            )
            return None

        # 2. Check extension — add or replace as needed.
        ext_expected = "." + fmt
        base, ext = os.path.splitext(path)
        if ext.lower() != ext_expected:
            if not ext:
                # "hjghghg" → "hjghghg.xlsx" (no extension)
                path = base + ext_expected
            else:
                # "report.txt" → "report.xlsx" (other extension)
                path = base + ext_expected

        # 3. Check parent directory.
        parent = os.path.dirname(path)
        if parent and not os.path.isdir(parent):
            self._show_path_error(
                f"Folder does not exist: {parent}"
            )
            return None

        # 4. If no path at all (just file name) — put it in source_dir.
        if not parent:
            if self.source_dir and os.path.isdir(self.source_dir):
                path = os.path.join(self.source_dir, path)
            else:
                self._show_path_error(
                    "Specify a full file path (including folder)"
                )
                return None

        # 5. Verify we can write there.
        try:
            if os.path.exists(path) and not os.path.isfile(path):
                self._show_path_error(
                    f"Path points to a folder, not a file: {path}"
                )
                return None
            if os.path.exists(path):
                with open(path, "a"):
                    pass
        except (OSError, PermissionError) as e:
            self._show_path_error(f"Cannot access file: {e}")
            return None

        return path

    def _show_path_error(self, msg: str):
        """Reports a save-path error to the log and status bar."""
        self.log(f"[Offline] <span style='color:#ef4444'>{msg}</span>")
        self.set_status(msg)

    def _start(self):
        if not self.selected_files:
            self.log("[Offline] <span style='color:#ef4444'>No files selected</span>")
            self.set_status("Select files or a folder for analysis")
            return
        if not self.le_save_path.text().strip():
            self.log("[Offline] <span style='color:#ef4444'>Save path not specified</span>")
            self.set_status("Specify a save path for the report")
            return

        dev_text   = next(
            (rb.text() for rb in (self.rb_cisco, self.rb_mikrotik, self.rb_auto)
             if rb.isChecked()),
            "Auto",
        )
        hint       = _DEVICE_HINT.get(dev_text, "auto")
        fmt        = self.cb_format.currentText().lower()
        split      = self.chk_split.isChecked()
        path       = self.le_save_path.text().strip()
        max_sev    = _SEV_MAP.get(self.cb_severity.currentText(), 5)
        agg_window = _AGG_MAP.get(self.cb_agg.currentText(), 60)
        excl_cat   = self._parse_csv_field(self.le_excl_cat.text())
        excl_sub   = self._parse_csv_field(self.le_excl_sub.text())

        # ── Валідація шляху ─────────────────────────────────────────────
        path = self._validate_save_path(path, fmt)
        if path is None:
            return
        # Оновлюємо поле, якщо шлях було скоректовано
        self.le_save_path.setText(path)

        agg_label = self.cb_agg.currentText()
        excl_txt = ""
        if excl_cat:
            excl_txt += f"  |  exclude categories: {', '.join(excl_cat)}"
        if excl_sub:
            excl_txt += f"  |  exclude substrings: {', '.join(excl_sub)}"
        self.log(
            f"[Offline] <span style='color:#2563eb'>Starting analysis</span>  |  "
            f"files: {len(self.selected_files)}  |  device: {dev_text}  |  "
            f"format: {fmt.upper()}  |  "
            f"severity <= {max_sev}  |  aggregation: {agg_label}  |  "
            f"split: {'yes' if split else 'no'}{excl_txt}"
        )
        self.set_status(f"Analyzing... 0 / {len(self.selected_files)} files")
        self._set_running(True)

        # Відключаємо сигнали попереднього worker'а (якщо є), щоб уникнути дублів
        if self._worker is not None:
            try:
                self._worker.progress.disconnect()
                self._worker.done.disconnect()
                self._worker.failed.disconnect()
                self._worker.cancelled.disconnect()
                self._worker.stage_log.disconnect()
            except RuntimeError:
                pass  # вже не підключені

        # Створюємо worker і підключаємо сигнали
        self._worker = AnalysisWorker(
            files        = self.selected_files,
            device_hint  = hint,
            save_path    = path,
            fmt          = fmt,
            split        = split,
            max_severity = max_sev,
            agg_window   = agg_window,
            exclude_categories = set(excl_cat),
            exclude_substrings = excl_sub,
        )
        self._worker.progress.connect(self._on_progress)
        self._worker.done.connect(self._on_finished)
        self._worker.failed.connect(self._on_failed)
        self._worker.cancelled.connect(self._on_cancelled)
        self._worker.stage_log.connect(self._on_stage_log)
        # deleteLater гарантує, що Qt-об'єкт знищується після обробки
        # всіх черговних сигналів, а не одразу після завершення run()
        self._worker.finished.connect(self._worker.deleteLater)
        self._worker.start()

    def _cancel(self):
        if self._worker and self._worker.isRunning():
            self._worker.cancel()
            # Не викликаємо wait() — він блокує UI-поток.
            # Воркер сам надішле сигнал cancelled коли зупиниться.
            self.btn_cancel.setEnabled(False)
            self.set_status("Cancelling...")

    # ── Worker signal handlers ────────────────────────────────

    def _on_progress(self, done: int, total: int):
        self.set_status(f"Analyzing... {done} / {total} files")

    def _on_stage_log(self, msg: str):
        """Forwards milestone / stage messages from the worker to the log panel."""
        self.log(f"[Offline] <span style='color:#64748b'>•</span>  {msg}")

    def _on_finished(self, record_count: int):
        path = self.le_save_path.text().strip()
        self._set_running(False)
        self.log(
            f"[Offline] <span style='color:#059669'>Done.</span>  "
            f"Records: <b>{record_count}</b>  ->  <b>{path}</b>"
        )

        # ── Pipeline statistics ──────────────────────────────────
        stats = self._worker.last_stats if self._worker else None
        if stats is not None:
            self.log(
                "[Offline] <span style='color:#64748b'>Pipeline:</span>  "
                f"<b>{stats.total_lines}</b> lines  ->  "
                f"<b>{stats.parsed_count}</b> parsed  ->  "
                f"<b>{stats.after_noise_filter_count}</b> after noise filter  ->  "
                f"<b>{stats.after_filter_count}</b> after filter  ->  "
                f"<b>{stats.after_aggregate_count}</b> after aggregation"
            )

            # Dropped protocol noise summary
            if stats.noise_dropped > 0:
                top = sorted(stats.noise_breakdown.items(),
                              key=lambda kv: -kv[1])[:3]
                top_str = ",  ".join(f"{n} ({c})" for n, c in top)
                self.log(
                    "[Offline] <span style='color:#64748b'>Protocol noise:</span>  "
                    f"dropped <b>{stats.noise_dropped}</b> packet-trace lines "
                    f"({len(stats.noise_breakdown)} type(s)) — top: {top_str}"
                )

            # Issues warning, if any
            if stats.unparsed_count > 0 or stats.skipped_files:
                parts = []
                if stats.unparsed_count > 0:
                    pct = (stats.unparsed_count / stats.total_lines * 100
                           if stats.total_lines else 0)
                    parts.append(f"unrecognized <b>{stats.unparsed_count}</b> "
                                 f"lines ({pct:.1f}%)")
                if stats.skipped_files:
                    parts.append(f"skipped <b>{len(stats.skipped_files)}</b> "
                                 f"file(s)")
                self.log(
                    "[Offline] <span style='color:#d97706'>Note:</span>  "
                    + ",  ".join(parts)
                    + "  - details in \"Statistics\" sheet / _stats.txt"
                )

        self.set_status(f"Done. {record_count} records saved: {path}")

    def _on_cancelled(self):
        self._set_running(False)
        self.log("[Offline] <span style='color:#ef4444'>Analysis cancelled</span>")
        self.set_status("Cancelled")

    def _on_failed(self, error: str):
        self._set_running(False)
        self.log(f"[Offline] <span style='color:#ef4444'>Error: {error}</span>")
        self.set_status(f"Error: {error}")

    # ── Helpers ───────────────────────────────────────────────

    @staticmethod
    def _parse_csv_field(text: str) -> list[str]:
        """'firewall, dhcp ,, system' → ['firewall', 'dhcp', 'system']."""
        return [t.strip() for t in text.split(",") if t.strip()]

    def _set_running(self, running: bool):
        """Вмикає/вимикає кнопки залежно від стану аналізу."""
        self.btn_start.setEnabled(not running)
        self.btn_cancel.setEnabled(running)
        self.btn_files.setEnabled(not running)
        self.btn_folder.setEnabled(not running)
        self.btn_clear.setEnabled(not running)
        self.cb_format.setEnabled(not running)
        self.cb_severity.setEnabled(not running)
        self.cb_agg.setEnabled(not running)
        self.le_excl_cat.setEnabled(not running)
        self.le_excl_sub.setEnabled(not running)

    def _clear_files(self):
        self.selected_files = []
        self.source_dir = ""
        self.lbl_files_info.setText("No files selected")
        self.lbl_files_info.setStyleSheet("color: #94a3b8; font-size: 11px;")
        self.btn_clear_files.setVisible(False)
        self.le_save_path.clear()
        self.log("[Offline] File selection cleared")
        self.set_status("Ready")

    def _clear(self):
        self._clear_files()
        self.rb_auto.setChecked(True)
        self.cb_format.setCurrentIndex(0)
        self.cb_severity.setCurrentIndex(3)   # All (0-7)
        self.cb_agg.setCurrentIndex(2)         # 1 min
        self.chk_split.setChecked(False)
        self.le_excl_cat.clear()
        self.le_excl_sub.clear()
        self._set_running(False)
        self.log("[Offline] Form reset")
        self.set_status("Ready")
