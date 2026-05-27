"""
forwarder/forwarder.py — UDP syslog-релей на upstream-колектор.

Приймає готові текстові рядки (нормалізовані CEF-події, агреговані
LiveEngine у реальному часі) і пересилає їх по UDP на одне
призначення host:port.

Реалізація на QUdpSocket, без окремого потоку — інтегрується в Qt
event-loop. Для надсилання сокет не потребує bind: writeDatagram
сам обирає вихідний порт.

Особливості:
  • host може бути IP-літералом ("192.168.0.10") або іменем ("siem.local").
    Імена резолвляться один раз при start() через QHostInfo.
  • UDP не гарантує доставки: failed рахує лише локальні помилки сокета, не втрату по дорозі.
"""
from __future__ import annotations

from PyQt6.QtCore    import QObject, pyqtSignal
from PyQt6.QtNetwork import QUdpSocket, QHostAddress, QHostInfo


DEFAULT_FORWARD_PORT = 514   # стандартний upstream syslog-порт


class SyslogForwarder(QObject):
    """
    Пересилає текстові рядки по UDP на host:port.

    Сигнали:
      error(msg)                 — помилка резолву/надсилання
      counters_changed(sent, failed)
    """

    error            = pyqtSignal(str)
    counters_changed = pyqtSignal(int, int)   # (sent, failed)

    def __init__(self, host: str, port: int = DEFAULT_FORWARD_PORT, parent=None):
        super().__init__(parent)
        self._host = host
        self._port = port
        self._addr:   QHostAddress | None = None
        self._socket: QUdpSocket   | None = None

        self.sent:   int = 0
        self.failed: int = 0

    #### Властивості ####
    @property
    def is_active(self) -> bool:
        return self._socket is not None

    @property
    def host(self) -> str:
        return self._host

    @property
    def port(self) -> int:
        return self._port

    #### Start / Stop ####
    def start(self) -> bool:
        """Резолвить адресу і відкриває сокет. False — якщо host не вдалось розвʼязати."""
        addr = QHostAddress(self._host)
        if addr.isNull():
            info  = QHostInfo.fromName(self._host)
            addrs = info.addresses()
            if not addrs:
                self.error.emit(
                    f"Cannot resolve forward address {self._host!r}"
                )
                return False
            addr = addrs[0]

        self._addr   = addr
        self._socket = QUdpSocket(self)
        return True

    def stop(self):
        if self._socket is not None:
            self._socket.close()
            self._socket.deleteLater()
            self._socket = None
        self._addr = None

    #### Надсилання ####
    def forward(self, line: str):
        """Шле один рядок як UDP-датаграму. """
        if self._socket is None or self._addr is None:
            return
        clean_line = line.strip()
        data = (clean_line + "\n").encode("utf-8", errors="replace")
        try:
            n = self._socket.writeDatagram(data, self._addr, self._port)
        except Exception as exc:        # дуже малоймовірно, але не валимо pipeline
            self.failed += 1
            self.error.emit(f"Forwarding error: {exc}")
            self.counters_changed.emit(self.sent, self.failed)
            return

        if n < 0:
            self.failed += 1
        else:
            self.sent += 1
        self.counters_changed.emit(self.sent, self.failed)
