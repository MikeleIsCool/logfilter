"""
core_offline/cisco.py — парсер рядків Cisco IOS.

Підтримувані варіанти (усі мають мнемоніку %FACILITY-SEV-MNEMONIC:):
    <190>Jan  1 00:02:14 host %SEC-6-IPACCESSLOGP: ...   syslog (мережа)
    000123: Jan  1 00:02:14: %LINK-3-UPDOWN: ...         service sequence-numbers
    *Mar  1 00:00:00.123 UTC: %SYS-5-CONFIG_I: ...       локальний буфер (show logging)
    %SYS-5-RESTART: System restarted ...                 мінімальний (без метаданих)

Префікс <PRI>, sequence-number, мітка часу та hostname — усі ОПЦІОНАЛЬНІ:
ключова ознака рядка Cisco — сама мнемоніка. Це усуває розбіжність із
detector.py (який не вимагає <PRI>) і підтримує `service sequence-numbers`.
"""
from __future__ import annotations
import re
from datetime import datetime

from .records import LogRecord
from .timeutil import infer_year

# ── Мнемоніка: %FACILITY[-SUBFACILITY]-SEVERITY-MNEMONIC: message ───────────
#   FACILITY/SUBFACILITY — літери/цифри/дефіси (напр. DIAG-SP-STDBY);
#   SEVERITY — рівно одна цифра (стоїть перед мнемонікою; жадібний backtracking
#   прив'язує '-(\d)-' до ОСТАННЬОГО входження); MNEMONIC — [A-Z0-9_]+.
_MNEM_RE = re.compile(r"%([A-Z0-9_-]+)-(\d)-([A-Z0-9_]+):\s*(.*)$")

# Опціональні елементи заголовка (до мнемоніки)
_PRI_RE = re.compile(r"^<(\d+)>\s*")          # <PRI>
_SEQ_RE = re.compile(r"^(\d+):\s+")           # service sequence-numbers: "000123: "

# Мітка часу: необов'язковий префікс */., необов'язковий рік, Mmm DD HH:MM:SS,
# необов'язкові дробові секунди та таймзона.
_TS_RE = re.compile(
    r"[*.]?"
    r"(?:(\d{4})\s+)?"                        # рік (service timestamps ... year)
    r"(\w{3})\s+(\d{1,2})\s+"                 # Mmm DD
    r"(\d{2}):(\d{2}):(\d{2})"                # HH:MM:SS
    r"(?:\.\d+)?"                             # .frac
    r"(?:\s+[A-Za-z]{2,4})?"                  # TZ (UTC, EST, …)
)

# Hostname Cisco — один токен без пробілів/ком. Якщо у «залишку» заголовка
# щось інше (напр. MikroTik topic "firewall,info") — це не Cisco-рядок.
_HOST_RE = re.compile(r"^[\w.\-]+$")

_MONTHS = {m: i for i, m in enumerate(
    ["Jan","Feb","Mar","Apr","May","Jun",
     "Jul","Aug","Sep","Oct","Nov","Dec"], start=1
)}

# Спрощене відображення мнемоніки на категорію
_CATEGORY = {
    "SEC": "firewall", "FW": "firewall",
    "LINK": "interface", "LINEPROTO": "interface",
    "OSPF": "routing", "BGP": "routing",
    "SYS": "system",
    "SEC_LOGIN": "auth",
}


def parse_line(line: str, hostname: str = "", log_date=None) -> LogRecord | None:
    """
    Парсить один рядок Cisco IOS. Повертає LogRecord або None.

    hostname — fallback, коли ім'я відсутнє у рядку (локальний буфер):
               офлайн передає ім'я файлу, онлайн — IP відправника.
    log_date — опорна дата для визначення року (Cisco не містить року).
    """
    line = line.rstrip()
    m = _MNEM_RE.search(line)
    if not m:
        return None

    fac_s, sev_s, mnem, msg = m.groups()
    severity = int(sev_s)
    header   = line[:m.start()]

    # ── <PRI> (опц.) ──────────────────────────────────────────────
    facility = 23                       # Cisco за замовч. local7, якщо PRI немає
    rest = header
    mp = _PRI_RE.match(rest)
    if mp:
        facility = int(mp.group(1)) >> 3
        rest = rest[mp.end():]

    # ── sequence-number (опц.):  "000123: " ──────────────────────
    msq = _SEQ_RE.match(rest)
    if msq:
        rest = rest[msq.end():]

    # ── мітка часу (опц.) ────────────────────────────────────────
    ts = None
    mt = _TS_RE.search(rest)
    if mt:
        year_s, mon, day, hh, mm, ss = mt.groups()
        month = _MONTHS.get(mon)
        if month is not None:
            year = int(year_s) if year_s else infer_year(month, log_date)
            try:
                ts = datetime(year, month, int(day), int(hh), int(mm), int(ss))
            except ValueError:
                ts = None
        # вирізаємо мітку часу із залишку — лишиться лише hostname (якщо є)
        rest = (rest[:mt.start()] + " " + rest[mt.end():])
    if ts is None:
        ts = log_date or datetime.now()

    # ── hostname (опц.) ──────────────────────────────────────────
    host = rest.strip().strip(":").strip()
    if host:
        if not _HOST_RE.match(host):
            # «залишок» не схожий на ім'я хоста (пробіли/коми) — це не Cisco
            return None
    else:
        host = hostname or "cisco"

    primary_fac = fac_s.split("-", 1)[0]
    category = _CATEGORY.get(primary_fac, primary_fac.lower())

    # Нормалізація типізованих полів (rec.fields) виконується НЕ тут, а
    # пізніше у engine.run/live_engine — лише на survivors стадії 2a-2c,
    # щоб не витрачати regex на записи, що все одно будуть відкинуті.
    return LogRecord(
        timestamp   = ts,
        hostname    = host,
        facility    = facility,
        severity    = severity,
        category    = category,
        message     = msg.strip(),
        device_type = "cisco",
        raw         = line,
    )
