"""
core_online/live_engine.py — оркестрація онлайн-pipeline.

Pipeline (інкрементний, на кожен прийнятий рядок):
    SyslogServer
        │  record_received(rec, ip)
        ▼
    LiveEngine._on_record():
        │  • оновити SourceStats[ip]
        │  • стадія 2a: protocol noise (drop)
        │  • стадія 2b: user severity filter (drop)
        │  • додати в RingBuffer
        ▼
    Сигнали для UI:
        new_record(rec)            — для live-стрічки
        source_updated(ip, stats)  — для таблиці джерел
        counters_changed(...)      — для лічильників

Експорт (export_snapshot) бере поточний buffer, сортує, агрегує і
викликає звичайний core_offline.exporter — той самий формат звіту,
що й в офлайн-режимі.
"""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, replace
from datetime    import datetime

from PyQt6.QtCore import QObject, pyqtSignal, QTimer

from core_offline               import filter as flt, aggregator, exporter, normalizer
from core_offline.records       import LogRecord, ParseStats
from core_offline.filter        import DEFAULT_MAX_SEVERITY, _sev_label
from core_offline.aggregator    import DEFAULT_WINDOW_SEC
from forwarder                  import SyslogForwarder
from .syslog_server             import SyslogServer, DEFAULT_PORT
from .ring_buffer               import RingBuffer


@dataclass
class SourceStats:
    """Статистика одного мережевого пристрою-джерела."""
    address:        str                       # IP-адреса
    hostname:       str            = ""       # імʼя з лог-повідомлень
    device_type:    str            = "?"      # cisco | mikrotik | ?
    first_seen:     datetime | None = None
    last_seen:      datetime | None = None
    received:       int            = 0        # сирих рядків
    parsed:         int            = 0        # успішно розпарсено
    dropped_noise:  int            = 0        # відкинуто як DHCP packet-trace
    dropped_routine:int            = 0        # відкинуто як рутинна балаканина
    dropped_filter: int            = 0        # відкинуто severity-фільтром
    in_buffer:      int            = 0        # скільки потрапило в ring buffer


class LiveEngine(QObject):
    """
    Координує SyslogServer + RingBuffer + per-source статистику.
    Інкапсулює всю онлайн-логіку — UI працює тільки з цим обʼєктом.
    """

    # ── Сигнали для UI ─────────────────────────────────────────────
    started          = pyqtSignal(int)            # port
    stopped          = pyqtSignal()
    error            = pyqtSignal(str)
    new_record       = pyqtSignal(object)         # LogRecord — для live-стрічки
    source_updated   = pyqtSignal(str, object)    # (ip, SourceStats)
    counters_changed = pyqtSignal(int, int, int)  # (received, parsed, in_buffer)
    forward_counters = pyqtSignal(int, int)       # (sent, failed) — від форвардера

    def __init__(
        self,
        port:         int = DEFAULT_PORT,
        bind_addr:    str = "0.0.0.0",
        device_hint:  str = "auto",
        max_severity: int = DEFAULT_MAX_SEVERITY,
        buffer_size:  int = 10_000,
        parent=None,
    ):
        super().__init__(parent)
        self._max_severity = max_severity

        # Сховище
        self.buffer:  RingBuffer                  = RingBuffer(buffer_size)
        self.sources: dict[str, SourceStats]      = {}
        # Паралельна черга IP-джерел у лок-степ із buffer (та сама maxlen):
        # коли ring buffer витісняє найстаріший запис, ми знаємо, якому
        # джерелу зменшити in_buffer (інакше per-source лічильник «їде»).
        self._buf_addr: deque[str]                = deque(maxlen=buffer_size)

        # Загальні лічильники
        self.total_received: int = 0
        self.total_parsed:   int = 0
        self.total_noise:    int = 0      # стадія 2a: DHCP packet-trace
        self.total_routine:  int = 0      # стадія 2b: рутинна балаканина (AI)
        self.total_filtered: int = 0
        # Скільки з total_filtered відсіяно ДО парсингу (для коректного
        # обчислення unparsed: received = parsed + unparsed + prefiltered).
        self.total_prefiltered: int = 0
        # Скільки записів реально пройшло ВСІ фільтри й потрапило в buffer
        # (кумулятивно, не залежить від витіснення) — для коректного
        # after_filter_count у звіті навіть при переповненні ring buffer.
        self.total_buffered: int = 0
        # Скільки записів витіснено через переповнення ring buffer.
        self.total_evicted:  int = 0

        # Розбивка причин відкидання (для звіту)
        self.noise_breakdown:   dict[str, int] = {}
        self.routine_breakdown: dict[str, int] = {}
        self.filter_breakdown:  dict[str, int] = {}

        # Форвардер (опціональний релей відфільтрованих записів на upstream)
        self._forwarder: SyslogForwarder | None = None

        # Реал-тайм агрегація форвард-потоку: дублікати (hostname, category,
        # message) у межах вікна зливаються в одну CEF-подію з лічильником
        # cnt, яка надсилається у SIEM після закриття вікна. Знижує об'єм
        # ingestion і відповідає методиці (передача обробленого виходу).
        self._fwd_window:  float = float(DEFAULT_WINDOW_SEC)   # 0 = без агрегації
        self._fwd_pending: dict[tuple[str, str, str], dict] = {}
        self._fwd_timer = QTimer(self)
        self._fwd_timer.setInterval(500)
        self._fwd_timer.timeout.connect(self._fwd_flush_expired)

        # ── Коалесування GUI-оновлень ──────────────────────────────
        # Під навантаженням (тисячі датаграм/с) емісія counters_changed /
        # source_updated НА КОЖЕН датаграм забивала event-loop перемальовками,
        # через що сокет не встигав дренуватися й ядро відкидало пакети.
        # Тепер гарячий шлях лише позначає «брудно», а реальні сигнали в UI
        # летять із таймера ~10 Гц — event-loop вільний дренувати UDP.
        self._counters_dirty: bool = False
        self._dirty_sources:  set[str] = set()
        self._ui_timer = QTimer(self)
        self._ui_timer.setInterval(100)        # 10 Гц — плавно для лічильників
        self._ui_timer.timeout.connect(self._flush_ui)

        # Сервер
        self.server = SyslogServer(
            port=port, bind_addr=bind_addr, device_hint=device_hint,
            max_severity=max_severity, parent=self,
        )
        self.server.raw_received      .connect(self._on_raw)
        self.server.severity_filtered .connect(self._on_severity_prefiltered)
        self.server.record_received   .connect(self._on_record)
        self.server.unparsed          .connect(self._on_unparsed)
        self.server.error             .connect(self.error.emit)
        self.server.started           .connect(self.started.emit)
        self.server.stopped           .connect(self.stopped.emit)

    #### Властивості ####
    @property
    def is_running(self) -> bool:
        return self.server.is_running

    @property
    def port(self) -> int:
        return self.server.port

    #### Start / Stop / Clear ####
    def start(self) -> bool:
        ok = self.server.start()
        if ok:
            self._ui_timer.start()     # коалесовані GUI-оновлення ~10 Гц
        return ok

    def stop(self):
        self.server.stop()
        self.disable_forwarding()
        self._ui_timer.stop()
        self._flush_ui()               # фінальний знімок лічильників/джерел

    #### Форвардинг ####
    @property
    def is_forwarding(self) -> bool:
        return self._forwarder is not None and self._forwarder.is_active

    def enable_forwarding(self, host: str, port: int) -> bool:
        """
        Вмикає релей на upstream host:port (UDP). Кожен запис, що пройшов
        noise+severity фільтр, надсилається як НОРМАЛІЗОВАНА CEF-подія
        (а не сирий рядок) і попередньо агрегується в реальному часі.
        Повертає False, якщо адресу не вдалось розвʼязати.
        """
        self.disable_forwarding()
        fwd = SyslogForwarder(host, port, parent=self)
        fwd.error           .connect(self.error.emit)
        fwd.counters_changed.connect(self.forward_counters.emit)
        if not fwd.start():
            fwd.deleteLater()
            return False
        self._forwarder = fwd
        self._fwd_pending.clear()
        if self._fwd_window > 0:
            self._fwd_timer.start()
        return True

    def disable_forwarding(self):
        self._fwd_timer.stop()
        if self._forwarder is not None:
            self._fwd_flush_all()        # дослати агреговані «хвости» до зупинки
            self._forwarder.stop()
            self._forwarder.deleteLater()
            self._forwarder = None
        self._fwd_pending.clear()

    def set_forward_window(self, sec: float):
        """Вікно реал-тайм агрегації форвард-потоку (сек). 0 = без агрегації."""
        self._fwd_window = max(0.0, float(sec))
        if self._forwarder is not None:
            if self._fwd_window > 0 and not self._fwd_timer.isActive():
                self._fwd_timer.start()
            elif self._fwd_window == 0:
                self._fwd_timer.stop()
                self._fwd_flush_all()

    def clear_buffer(self):
        """Очищає буфер, але зберігає лічильники та статистику джерел."""
        self.buffer.clear()
        self._buf_addr.clear()
        for s in self.sources.values():
            s.in_buffer = 0
        self._emit_counters()

    def reset_all(self):
        """Повне скидання: буфер + лічильники + джерела."""
        self.buffer.clear()
        self._buf_addr.clear()
        self.sources.clear()
        self.total_received    = 0
        self.total_parsed      = 0
        self.total_noise       = 0
        self.total_routine     = 0
        self.total_filtered    = 0
        self.total_prefiltered = 0
        self.total_buffered    = 0
        self.total_evicted     = 0
        self.noise_breakdown  .clear()
        self.routine_breakdown.clear()
        self.filter_breakdown .clear()
        self._fwd_pending.clear()
        self._emit_counters()

    #### Live налаштування ####
    def set_max_severity(self, sev: int):
        """Змінити severity-фільтр без перезапуску сервера (UI + pre-parse гейт)."""
        self._max_severity = sev
        self.server.set_max_severity(sev)

    def set_device_hint(self, hint: str):
        self.server.set_device_hint(hint)

    #### Слоти від сервера ####
    def _get_source(self, address: str) -> SourceStats:
        s = self.sources.get(address)
        if s is None:
            s = SourceStats(address=address)
            self.sources[address] = s
        return s

    def _on_raw(self, line: str, address: str):
        """Кожен сирий рядок: тільки інкремент лічильника received."""
        src = self._get_source(address)
        src.received += 1
        self.total_received += 1
        # Лічильник received оновлюється часто — не емітимо щоразу,
        # тільки коли запис реально потрапляє в buffer (_on_record).

    def _on_unparsed(self, line: str, address: str):
        """Сирий рядок не розпізнано жодним парсером."""
        # received уже інкрементнули в _on_raw; UI оновимо коалесовано (таймер)
        self._get_source(address)
        self._dirty_sources.add(address)
        self._counters_dirty = True

    def _on_severity_prefiltered(self, line: str, address: str, severity: int):
        """
        Запис відсіяно дешевим severity-фільтром ДО парсингу (стадія 2).
        Парсер на ньому не виконувався — рахуємо як filtered, але окремо
        фіксуємо total_prefiltered (щоб не зарахувати в unparsed при експорті).
        """
        src = self._get_source(address)        # received уже враховано в _on_raw
        src.dropped_filter      += 1
        self.total_filtered     += 1
        self.total_prefiltered  += 1
        key = _sev_label(severity)
        self.filter_breakdown[key] = self.filter_breakdown.get(key, 0) + 1
        self._dirty_sources.add(address)
        self._counters_dirty = True

    def _on_record(self, rec: LogRecord, address: str):
        """Розпарсений LogRecord  проходить решту pipeline'у."""
        src = self._get_source(address)
        src.parsed += 1
        src.hostname = rec.hostname or src.hostname
        src.device_type = rec.device_type
        now = rec.timestamp
        if src.first_seen is None:
            src.first_seen = now
        src.last_seen = now
        self.total_parsed += 1

        ## Стадія 2a: protocol noise — DHCP packet-trace ##
        noise_pat = flt.is_protocol_noise(rec)
        if noise_pat is not None:
            src.dropped_noise += 1
            self.total_noise  += 1
            self.noise_breakdown[noise_pat] = self.noise_breakdown.get(noise_pat, 0) + 1
            self._dirty_sources.add(address)
            self._counters_dirty = True
            return

        ## Стадія 2b: штучне ігнорування рутинної балаканини ##
        # (firewall-deny захищено: is_routine_noise повертає None для
        #  повідомлень з ознакою denied/drop/reject).
        routine_pat = flt.is_routine_noise(rec)
        if routine_pat is not None:
            src.dropped_routine += 1
            self.total_routine  += 1
            self.routine_breakdown[routine_pat] = \
                self.routine_breakdown.get(routine_pat, 0) + 1
            self._dirty_sources.add(address)
            self._counters_dirty = True
            return

        # Severity-фільтр НЕ дублюємо тут: у онлайні він застосовується
        # один раз дешево за <PRI> у SyslogServer (стадія 2 перед стадією 3).
        # Друга перевірка за rec.severity суперечила б першій для MikroTik,
        # де PRI-severity і severity-слово topic можуть різнитись.

        # Нормалізація типізованих полів — лише на survivors стадії 2 (не
        # витрачаємо regex на info/debug-шум, що відсіюється до парсингу).
        rec.fields = normalizer.extract_fields(rec)

        # ── Додаємо в кільцевий буфер з лок-степ обліком витіснення ──
        if (self._buf_addr.maxlen
                and len(self._buf_addr) == self._buf_addr.maxlen):
            # буфер повний — наступний append витіснить найстаріший
            evicted_addr = self._buf_addr[0]
            es = self.sources.get(evicted_addr)
            if es is not None and es.in_buffer > 0:
                es.in_buffer -= 1
            self.total_evicted += 1
        self.buffer.append(rec)
        self._buf_addr.append(address)
        src.in_buffer    += 1
        self.total_buffered += 1

        # Форвардинг: подаємо в реал-тайм агрегатор (нормалізований CEF).
        if self._forwarder is not None:
            self._fwd_aggregate(rec)

        # new_record — для live-стрічки (UI сам показує лише «важливі»);
        # лічильники/джерела оновлюємо коалесовано через таймер.
        self.new_record.emit(rec)
        self._dirty_sources.add(address)
        self._counters_dirty = True

    #### Реал-тайм агрегація форвард-потоку ####
    def _fwd_aggregate(self, rec: LogRecord):
        """
        Зливає дублікати у межах вікна за ШАБЛОНОМ повідомлення (порти/
        лічильники замасковані, IP/MAC збережені) — щоб, напр., брутфорс
        з одного IP згортався в одну CEF-подію, а не летів поштучно в SIEM.
        Якщо вікно вимкнене (0) — одразу шле нормалізований CEF.
        """
        if self._fwd_window <= 0:
            self._forwarder.forward(exporter.format_cef(rec))
            return

        key = (rec.hostname, rec.category, aggregator.message_template(rec.message))
        pending = self._fwd_pending.get(key)
        if pending is not None:
            prec = pending["rec"]
            prec.count += 1
            prec.last_seen = rec.timestamp
        else:
            self._fwd_pending[key] = {
                "rec":      replace(rec, tags=list(rec.tags), fields=dict(rec.fields)),
                "deadline": time.monotonic() + self._fwd_window,
            }

    def _fwd_flush_expired(self):
        if self._forwarder is None or not self._fwd_pending:
            return
        now = time.monotonic()
        expired = [k for k, v in self._fwd_pending.items() if v["deadline"] <= now]
        for k in expired:
            rec = self._fwd_pending.pop(k)["rec"]
            self._forwarder.forward(exporter.format_cef(rec))

    def _fwd_flush_all(self):
        if self._forwarder is None:
            self._fwd_pending.clear()
            return
        for v in self._fwd_pending.values():
            self._forwarder.forward(exporter.format_cef(v["rec"]))
        self._fwd_pending.clear()

    ## Допоміжне: емісія лічильників ##
    def _emit_counters(self):
        self.counters_changed.emit(
            self.total_received,
            self.total_parsed,
            len(self.buffer),
        )

    def _flush_ui(self):
        """
        Коалесована емісія GUI-сигналів (виклик із таймера ~10 Гц).
        Гарячий шлях прийому лише позначає «брудно», а реальні (дорогі через
        перемальовку) сигнали летять сюди пакетно — event-loop не блокується
        per-datagram, тож сокет встигає дренуватися під навантаженням.
        """
        if self._dirty_sources:
            for addr in self._dirty_sources:
                src = self.sources.get(addr)
                if src is not None:
                    self.source_updated.emit(addr, src)
            self._dirty_sources.clear()
        if self._counters_dirty:
            self._counters_dirty = False
            self._emit_counters()

    # ── Експорт snapshot'у ─────────────────────────────────────────
    def export_snapshot(
        self,
        path:       str,
        fmt:        str  = "xlsx",
        split:      bool = False,
        agg_window: int  = DEFAULT_WINDOW_SEC,
    ) -> int:
        """
        Експортує поточний вміст ring buffer'а у звіт.

        Виконує сортування за часом + агрегацію (стадія 5).
        Повертає кількість записів у фінальному звіті.
        """
        records = self.buffer.snapshot()
        if not records:
            return 0

        records.sort(key=lambda r: r.timestamp)

        records = aggregator.aggregate(records, window_sec=agg_window)

        # Будуємо ParseStats для звіту (із live-лічильників).
        # after_filter_count = total_buffered (кумулятивно скільки пройшло ВСІ
        # фільтри), а НЕ len(snapshot): інакше при переповненні ring buffer
        # дельта «після фільтра» їде відносно after_noise_filter_count.
        stats = ParseStats(
            total_lines              = self.total_received,
            parsed_count             = self.total_parsed,
            # prefiltered відсіяно ДО парсингу — вони не «нерозпізнані»
            unparsed_count           = (self.total_received
                                        - self.total_parsed
                                        - self.total_prefiltered),
            after_noise_filter_count = self.total_parsed - self.total_noise,
            noise_dropped            = self.total_noise,
            noise_breakdown          = dict(self.noise_breakdown),
            routine_dropped          = self.total_routine,
            routine_breakdown        = dict(self.routine_breakdown),
            after_filter_count       = self.total_buffered,
            filter_breakdown         = dict(self.filter_breakdown),
            after_aggregate_count    = len(records),
        )

        # Якщо ring buffer витісняв записи — звіт показує лише «хвіст».
        # Фіксуємо це явно, щоб дельта after_filter → after_aggregate
        # не виглядала як «агрегація» (насправді частину витіснено).
        if self.total_evicted:
            stats.add_skipped_file(
                "(ring buffer overflow)",
                f"витіснено {self.total_evicted} найстаріших записів; "
                f"звіт містить останні {len(records)} (після агрегації)"
            )

        exporter.export(records, path, fmt=fmt, split=split, stats=stats)
        return len(records)
