"""
core_offline/aggregator.py — Стадія 5: агрегація / дедублікація за часовим вікном.

Алгоритм:
  - Записи вже відсортовані за timestamp (engine.run() гарантує це).
  - «Ідентична» подія: (hostname, category, ШАБЛОН повідомлення) збігаються.
    Шаблон = повідомлення з замаскованими ephemeral-параметрами
    (порти, лічильники, hex, мітки часу), але зі ЗБЕРЕЖЕНИМИ IP/MAC та
    іменами інтерфейсів. Це дозволяє згорнути, напр., 500 «denied …»
    з одного IP, де щоразу інший вихідний порт (за сирим текстом вони
    різні й НЕ зливались), не змішуючи різні джерела/призначення.
  - Якщо між двома такими подіями ≤ window_sec секунд —
    другий запис поглинається першим: count += 1, last_seen оновлюється.
  - У звіті лишається ПЕРШИЙ реальний запис (з конкретними значеннями)
    як представник + count.

Non-destructive contract:
  aggregate() НЕ модифікує вхідні LogRecord. Усі лічильники й
  last_seen пишуться в shallow-копії, тож той самий список можна
  повторно агрегувати без накопичення count.

Приклад:
  500 «%SEC-6-...denied tcp 10.0.5.1(p)->192.168.1.1(80)» з різними p
  при window=60 → один запис із count=500 (представник — перший).
"""
from __future__ import annotations

import re
from dataclasses import replace
from datetime import timedelta
from .records import LogRecord

DEFAULT_WINDOW_SEC = 60   # 1 хвилина


# ── Шаблонізація повідомлення для ключа агрегації ─────────────────────────
# Маскуємо ephemeral-параметри, зберігаючи структуру та ідентичність (IP/MAC/iface).
_PH = "\x01"                                          # внутрішній плейсхолдер (не в логах)
_MAC_RE        = re.compile(r"\b[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}\b")
_IP_RE         = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_IP_COLON_PORT = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}")     # IP:port → IP:§
_IP_PAREN_PORT = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\(\d{1,5}\)")  # IP(port) → IP(§)
_HEX_RE        = re.compile(r"0x[0-9a-fA-F]+")
_DATE_RE       = re.compile(r"\b\d{4}-\d{2}-\d{2}\b|\b[A-Za-z]{3}/\d{1,2}\b")
_TIME_RE       = re.compile(r"\b\d{1,2}:\d{2}:\d{2}\b")
# Самостійне число, НЕ всередині ідентифікатора (ether2, Gi0/1), IP чи
# стеш-маркера \x00N\x00 (інакше індекс стешу теж замаскувався б).
_NUM_RE        = re.compile(r"(?<![\w./\x00])\d+(?![\w./\x00])")


def message_template(msg: str) -> str:
    """
    Перетворює повідомлення на шаблон: ephemeral-параметри → '§', але
    IP/MAC/імена інтерфейсів зберігаються (ідентичність джерела/цілі).
    Використовується ЛИШЕ як ключ агрегації (не зберігається у звіт).
    """
    t = _IP_COLON_PORT.sub(r"\1:" + _PH, msg)
    t = _IP_PAREN_PORT.sub(r"\1(" + _PH + ")", t)
    # Тимчасово ховаємо ідентифікатори (MAC, IP), щоб маскування чисел
    # не зачепило їхні октети. Відновлюємо в кінці.
    stash: list[str] = []
    def _stash(m):
        stash.append(m.group(0))
        return f"\x00{len(stash) - 1}\x00"
    t = _MAC_RE.sub(_stash, t)
    t = _IP_RE.sub(_stash, t)
    t = _HEX_RE.sub(_PH, t)
    t = _DATE_RE.sub(_PH, t)
    t = _TIME_RE.sub(_PH, t)
    t = _NUM_RE.sub(_PH, t)
    t = re.sub(r"\x00(\d+)\x00", lambda m: stash[int(m.group(1))], t)
    return t


def aggregate(
    records: list[LogRecord],
    window_sec: int = DEFAULT_WINDOW_SEC,
) -> list[LogRecord]:
    """
    Дедублікує відсортований список записів у межах часового вікна.

    Якщо window_sec == 0 — агрегація вимкнена; повертається shallow-копія
    оригінального списку (нова list, ті самі обʼєкти LogRecord). Виклик
    не змінює ні вхідний список, ні самі обʼєкти.

    Інакше:
      - кожен унікальний запис копіюється через dataclasses.replace()
        (shallow + новий список tags, щоб уникнути спільної посилки);
      - усі мутації (count, last_seen) застосовуються тільки до копій.

    Тобто двократний виклик aggregate() на тих самих даних дасть
    ідентичний результат (count не «з'їдає себе»).
    """
    if window_sec <= 0 or not records:
        # повертаємо новий список, але самі обʼєкти не клонуємо —
        # без агрегації мутацій не буде, тож копіювання зайве
        return list(records)

    window = timedelta(seconds=window_sec)
    result: list[LogRecord] = []

    # key → індекс ОСТАННЬОЇ копії з цим ключем у result.
    # Дає необмежений lookback за O(1): у строкатому потоці, де між двома
    # ідентичними подіями стоять десятки інших, злиття все одно спрацює
    # (попередня версія з вікном у 20 записів такі випадки пропускала).
    last_idx: dict[tuple[str, str, str], int] = {}

    for rec in records:
        key = (rec.hostname, rec.category, message_template(rec.message))

        idx = last_idx.get(key)
        if idx is not None:
            prev = result[idx]
            prev_last = prev.last_seen if prev.last_seen is not None else prev.timestamp
            if rec.timestamp - prev_last <= window:
                # prev — наша копія (створена нижче), тож безпечно мутуємо
                prev.count += 1
                prev.last_seen = rec.timestamp
                continue
            # поза вікном — починаємо нову групу для цього ключа (нижче)

        # Створюємо shallow-копію + новий список tags. Оригінал лишається
        # незайманим. Оновлюємо last_idx, щоб наступні дублікати зливались сюди.
        result.append(replace(rec, tags=list(rec.tags), fields=dict(rec.fields)))
        last_idx[key] = len(result) - 1

    return result
