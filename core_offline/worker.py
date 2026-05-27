"""
core_offline/worker.py — QThread-обгортка навколо engine + exporter.

Запускає аналіз в окремому потоці, щоб UI не замерзав.
Спілкується з UI через чотири сигнали:
  progress(done, total) — після кожного обробленого файлу
  done(event_count)     — аналіз успішно завершено (реальна кількість подій)
  failed(error_message) — щось пішло не так
  cancelled()           — аналіз скасовано користувачем
"""
from __future__ import annotations
import traceback
from pathlib import Path

from PyQt6.QtCore import QThread, pyqtSignal

from . import engine, exporter
from .records import ParseStats


class AnalysisWorker(QThread):
    # ── Сигнали ───────────────────────────────────────────────
    # УВАГА: не використовуємо назву "finished" — вона збігається з
    #         вбудованим QThread::finished() і PyQt6 може їх сплутати.
    progress  = pyqtSignal(int, int)  # (оброблено файлів, всього файлів)
    done      = pyqtSignal(int)       # аналіз завершено: кількість записів
    failed    = pyqtSignal(str)       # текст помилки
    cancelled = pyqtSignal()          # аналіз скасовано користувачем
    stage_log = pyqtSignal(str)       # повідомлення про стадії / прогрес читання

    def __init__(
        self,
        files:        list[str],
        device_hint:  str,   # "cisco" | "mikrotik" | "auto"
        save_path:    str,
        fmt:          str,   # "xlsx" | "json" | "csv" | "cef"
        split:        bool,
        max_severity: int  = 7,   # стадія 2: 0..7 (7 = лишати все, дефолт)
        agg_window:   int  = 60,  # стадія 5: секунди (0 = вимк.)
        exclude_categories: set[str]  | None = None,  # стадія 2b: виключені категорії
        exclude_substrings: list[str] | None = None,  # стадія 2c: виключені підрядки
    ):
        super().__init__()
        self._files        = files
        self._device_hint  = device_hint
        self._save_path    = save_path
        self._fmt          = fmt
        self._split        = split
        self._max_severity = max_severity
        self._agg_window   = agg_window
        self._exclude_categories = exclude_categories or set()
        self._exclude_substrings = exclude_substrings or []
        self._cancelled    = False
        # Доступно UI у _on_finished для відображення лічильника невпізнаного
        self.last_stats: ParseStats | None = None

    # ── Публічний метод скасування ────────────────────────────
    def cancel(self):
        """Викликається з UI-потоку. Встановлює прапор — engine зупиниться після поточного файлу."""
        self._cancelled = True

    # ── Видалення часткового звіту при скасуванні ────────────
    def _cleanup_report(self):
        """Видаляє звіт(и), створені до моменту скасування."""
        if not self._save_path:
            return
        base = Path(self._save_path)
        # основний файл (xlsx / json / csv без розділення)
        try:
            if base.exists():
                base.unlink()
        except OSError:
            pass
        # companion файл статистики (JSON/CSV)
        companion = base.parent / f"{base.stem}_stats.txt"
        try:
            if companion.exists():
                companion.unlink()
        except OSError:
            pass
        # split=True для CSV/CEF створює окремі файли report_<host>.<ext>
        if self._split and self._fmt in ("csv", "cef"):
            try:
                for f in base.parent.glob(f"{base.stem}_*{base.suffix}"):
                    f.unlink()
            except OSError:
                pass

    # ── Точка входу потоку ────────────────────────────────────
    def run(self):
        try:
            records, stats = engine.run(
                files              = self._files,
                device_hint        = self._device_hint,
                progress_fn        = lambda done, total: self.progress.emit(done, total),
                is_cancelled       = lambda: self._cancelled,
                log_fn             = lambda msg: self.stage_log.emit(msg),
                max_severity       = self._max_severity,
                exclude_categories = self._exclude_categories,
                exclude_substrings = self._exclude_substrings,
                agg_window         = self._agg_window,
            )
            self.last_stats = stats

            if self._cancelled:
                # До export не дійшли — файлу немає, нічого видаляти
                self.cancelled.emit()
                return

            exporter.export(
                records = records,
                path    = self._save_path,
                fmt     = self._fmt,
                split   = self._split,
                stats   = stats,
            )

            # Повторна перевірка: якщо скасовано під час export — видаляємо звіт
            if self._cancelled:
                self._cleanup_report()
                self.cancelled.emit()
                return

            self.done.emit(sum(r.count for r in records))

        except Exception as exc:
            if self._cancelled:
                self._cleanup_report()
                self.cancelled.emit()
            else:
                self.failed.emit(str(exc))
        except BaseException as exc:
            # SystemExit, KeyboardInterrupt тощо — не даємо вийти з run(),
            # бо PyQt6 завершує весь процес якщо виняток вилітає з QThread.run()
            if self._cancelled:
                self._cleanup_report()
                self.cancelled.emit()
            else:
                self.failed.emit(f"{type(exc).__name__}: {exc}\n"
                                 + traceback.format_exc())
