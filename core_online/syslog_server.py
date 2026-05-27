"""
core_online/syslog_server.py — UDP Syslog приймач (RFC 3164/5424).

Слухає UDP-порт (за замовч. 514) і:
  1. Приймає датаграми;
  2. Розбиває їх на рядки (один датаграм може містити >1 рядка);
  2a. Дешевий severity-фільтр за <PRI> (стадія 2 ПЕРЕД стадією 3) —
      відсіює записи нижче порогу БЕЗ запуску важкого парсера;
  3. Парсить лише ті рядки, що пройшли фільтр (cisco / mikrotik);
  4. Емітить сигнал record_received(LogRecord, source_ip).

Реалізація на QUdpSocket — інтегрується в Qt event-loop через сигнал
readyRead, без окремого потоку. Для типових об'ємів syslog
(десятки–сотні повідомлень/с) UI лишається responsive.

Особливості:
  • Порт 514 потребує admin-привілеїв на Windows/Linux.
    Для тестування користуйтесь 5140, 1514 або іншим >1024.
  • RFC 3164 формат («<PRI>Mmm DD HH:MM:SS host msg») уже підтримується
    парсером cisco.py; RFC 5424 — обмежено (не всі поля), формат
    MikroTik UDP — повністю.
  • Параметр device_hint = "auto" пробує обидва парсери; явний
    "cisco"/"mikrotik" — швидше і дає точніший fallback.
"""
from __future__ import annotations

from PyQt6.QtCore    import QObject, pyqtSignal
from PyQt6.QtNetwork import QUdpSocket, QHostAddress, QAbstractSocket

from core_offline import cisco, mikrotik, filter as flt
from core_offline.records import LogRecord


DEFAULT_PORT = 5140

# Розмір ядрового приймального буфера (SO_RCVBUF). За замовч. ОС дає
# ~64-256 КБ — бурст у тисячі датаграм/с переповнює його за мілісекунди
# й ядро тихо відкидає пакети. Великий буфер дає event-loop'у час
# дренувати чергу під час сплесків. (ОС може обрізати до свого ліміту.)
_RCVBUF_BYTES = 8 * 1024 * 1024   # 8 МБ
STD_SYSLOG_PORT = 514  # стандартний syslog порт (потребує admin)

# Дешеве вилучення severity з <PRI> до парсингу винесено у filter.pri_severity
# (спільний код між online — тут — і offline — engine.run).


class SyslogServer(QObject):
    """
    UDP-сервер для прийому syslog-повідомлень.

    Сигнали для UI:
      started(int port)             — успішно прив'язаний до порту
      stopped()                     — зупинений (від виклику stop() або помилки)
      record_received(rec, ip)      — успішно розпарсений рядок
      raw_received(line, ip)        — кожен прийнятий рядок (до парсингу)
      severity_filtered(line, ip, sev) — відсіяно severity-фільтром ДО парсингу
      unparsed(line, ip)            — рядок не розпізнано жодним парсером
      error(msg)                    — помилка біндингу / читання
    """

    started           = pyqtSignal(int)
    stopped           = pyqtSignal()
    record_received   = pyqtSignal(object, str)   # (LogRecord, source_ip)
    raw_received      = pyqtSignal(str, str)       # (raw_line, source_ip)
    severity_filtered = pyqtSignal(str, str, int)  # (raw_line, source_ip, severity)
    unparsed          = pyqtSignal(str, str)       # (raw_line, source_ip)
    error             = pyqtSignal(str)

    def __init__(
        self,
        port:         int = DEFAULT_PORT,
        bind_addr:    str = "0.0.0.0",
        device_hint:  str = "auto",     # "cisco" | "mikrotik" | "auto"
        max_severity: int = 7,          # стадія 2: дешевий pre-parse фільтр (7 = пропускати все)
        parent=None,
    ):
        super().__init__(parent)
        self._port         = port
        self._bind_addr    = bind_addr
        self._device_hint  = device_hint
        self._max_severity = max_severity
        self._socket: QUdpSocket | None = None

    #### Властивості ####
    @property
    def is_running(self) -> bool:
        return (self._socket is not None
                and self._socket.state() == QUdpSocket.SocketState.BoundState)

    @property
    def port(self) -> int:
        return self._port

    @property
    def device_hint(self) -> str:
        return self._device_hint

    def set_device_hint(self, hint: str):
        """Змінити підказку без перезапуску сервера."""
        if hint not in ("cisco", "mikrotik", "auto"):
            raise ValueError(f"device_hint має бути cisco/mikrotik/auto, не {hint!r}")
        self._device_hint = hint

    def set_max_severity(self, sev: int):
        """Змінити поріг pre-parse severity-фільтра без перезапуску."""
        self._max_severity = sev

    #### Start / Stop ####
    def start(self) -> bool:
        if self.is_running:
            return True

        sock = QUdpSocket(self)
        host = QHostAddress(self._bind_addr) if self._bind_addr != "0.0.0.0" \
               else QHostAddress(QHostAddress.SpecialAddress.Any)

        if not sock.bind(host, self._port):
            self.error.emit(
                f"Не вдалося прив'язатись до {self._bind_addr}:{self._port} — "
                f"{sock.errorString()}"
            )
            sock.deleteLater()
            return False

        # Збільшуємо приймальний буфер ПІСЛЯ bind (на Windows до bind не
        # застосовується), щоб витримувати сплески. ОС може обрізати до ліміту.
        sock.setSocketOption(
            QAbstractSocket.SocketOption.ReceiveBufferSizeSocketOption,
            _RCVBUF_BYTES)

        sock.readyRead.connect(self._on_ready_read)
        self._socket = sock
        self.started.emit(self._port)
        return True

    def stop(self):
        if self._socket is None:
            return
        try:
            self._socket.readyRead.disconnect()
        except (TypeError, RuntimeError):
            pass
        self._socket.close()
        self._socket.deleteLater()
        self._socket = None
        self.stopped.emit()

    #### Внутрішнє: обробка датаграм ####
    def _on_ready_read(self):
        sock = self._socket
        if sock is None:
            return

        while sock.hasPendingDatagrams():
            size = sock.pendingDatagramSize()
            data, sender, _port = sock.readDatagram(size)
            try:
                text = bytes(data).decode("utf-8", errors="replace")
            except Exception as exc:
                self.error.emit(f"Помилка декодування датаграма: {exc}")
                continue

            source_ip = sender.toString()
            # Один датаграм може містити декілька рядків
            for line in text.splitlines():
                line = line.rstrip()
                if not line:
                    continue
                self.raw_received.emit(line, source_ip)

                # ── Стадія 2 ПЕРЕД стадією 3 ──────────────────────────
                # Дешевий severity-фільтр за <PRI> до важкого NGRE-парсера:
                # severity = PRI & 7 доступний без парсингу device-формату.
                # ВИНЯТОК: рядки з ознакою відхиленого/заблокованого з'єднання
                # (denied/drop/reject) НЕ відсіюємо за severity — Cisco ACL
                # має severity 6, але це обов'язкові події безпеки (Дод. А).
                sev = flt.pri_severity(line)
                if (sev is not None and sev > self._max_severity
                        and not flt.looks_security(line)):
                    self.severity_filtered.emit(line, source_ip, sev)
                    continue

                rec = self._parse_line(line, source_ip)
                if rec is not None:
                    self.record_received.emit(rec, source_ip)
                else:
                    self.unparsed.emit(line, source_ip)

    ### Парсинг одного рядка ####
    def _parse_line(self, line: str, source_ip: str) -> LogRecord | None:
        hint = self._device_hint

        if hint == "cisco":
            # source_ip — fallback, якщо у рядку немає hostname (локальний буфер).
            return cisco.parse_line(line, hostname=source_ip)
        if hint == "mikrotik":
            # Якщо MikroTik UDP-формат, hostname вже в рядку.
            # Якщо ні — fallback на IP-адресу відправника.
            return mikrotik.parse_line(line, hostname=source_ip)

        # auto: пробуємо обидва. Cisco має унікальний %FAC-SEV-MNEM
        # паттерн, MikroTik — topic,severity. Перекриття немає.
        rec = cisco.parse_line(line, hostname=source_ip)
        if rec is not None:
            return rec
        return mikrotik.parse_line(line, hostname=source_ip)
