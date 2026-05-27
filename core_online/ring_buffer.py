"""
core_online/ring_buffer.py — обмежений (кільцевий) буфер останніх N подій.

Призначення:
  • Онлайн-режим може приймати syslog днями. Без обмеження RAM
    зростатиме без меж.
  • Замість списку без обмеження використовується deque(maxlen=N):
    при переповненні автоматично викидає найстаріший запис.

Потокобезпечність:
  Усі модифікації захищені Lock — навіть якщо SyslogServer крутиться
  в окремому потоці, читання snapshot() з UI-потоку буде безпечним.
  Для типового обсягу (10 000 рядків) сама блокіровка дешева.
"""
from __future__ import annotations

from collections import deque
from threading import Lock
from typing import Iterable

from core_offline.records import LogRecord


class RingBuffer:
    """Потокобезпечний кільцевий буфер LogRecord."""

    def __init__(self, max_size: int = 10_000):
        if max_size <= 0:
            raise ValueError("max_size має бути > 0")
        self._buf: deque[LogRecord] = deque(maxlen=max_size)
        self._lock = Lock()
        self.max_size = max_size

    # ── Запис ─────────────────────────────────────────────────────
    def append(self, rec: LogRecord) -> None:
        """Додає один запис. Якщо буфер заповнено — найстаріший викидається."""
        with self._lock:
            self._buf.append(rec)

    def extend(self, recs: Iterable[LogRecord]) -> None:
        with self._lock:
            self._buf.extend(recs)

    #### Читання ####
    def snapshot(self) -> list[LogRecord]:
        """Повертає копію поточного вмісту буфера (новий list)."""
        with self._lock:
            return list(self._buf)

    def last_n(self, n: int) -> list[LogRecord]:
        """Повертає останні n записів (для live-перегляду)."""
        with self._lock:
            if n >= len(self._buf):
                return list(self._buf)
            # deque не підтримує негативного slicing, тому через list
            return list(self._buf)[-n:]

    #### Керування ####
    def clear(self) -> None:
        with self._lock:
            self._buf.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._buf)

    @property
    def is_full(self) -> bool:
        with self._lock:
            return len(self._buf) == self.max_size
