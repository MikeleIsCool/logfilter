"""
core_offline/mikrotik.py — парсер рядків MikroTik syslog.

Формат рядка:
    <PRI>MM/DD HH:MM:SS hostname topic,severity message

Приклад:
    <134>01/01 00:00:07 mikrotik-rb450 firewall,info forward: in:ether1 ...
"""
from __future__ import annotations
import re
from datetime import datetime, timedelta

from .records import LogRecord
from .timeutil import infer_year

# ── Hostname scanner (для локального формату) ─────────────────────────────
#
# RouterOS може містити ім'я пристрою в різних місцях.
# Шаблони перераховані від найнадійнішого до найменш надійного.
_HOSTNAME_PATTERNS: list[re.Pattern] = [
    # 1. Явна подія зміни identity:  "router identity changed to MyRouter"
    re.compile(r'\brouter identity changed to\s+(\S+)'),
    # 2. DHCP-discover: Host-Name = "MikroTik"  (лише якщо налаштований DHCP-клієнт)
    re.compile(r'Host-Name\s*=\s*"([^"]+)"'),
    # 3. Winbox/telnet login: "user X logged in from Y via Z at RouterName"  (деякі версії)
    re.compile(r'logged in.*via\s+\S+\s+at\s+(\S+)'),
]
_SCAN_LIMIT = 1000   # максимум рядків для пошуку hostname

# Дата/час експорту у заголовку:  "# 2026-05-12 11:49:39 by RouterOS 7.16"
_EXPORT_DATE_RE = re.compile(r'^#\s+(\d{4})-(\d{2})-(\d{2})\s+\d{2}:\d{2}:\d{2}')


def scan_export_date(path: str) -> datetime | None:
    """
    Читає дату експорту з заголовку RouterOS local log:
        # 2026-05-12 11:49:39 by RouterOS 7.16

    Ця дата використовується як базова для записів без MM-DD
    (рядки формату «HH:MM:SS topic msg» — «сьогоднішні» на момент експорту).
    Якщо заголовок не знайдено — повертає None.
    """
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= 10:
                    break
                m = _EXPORT_DATE_RE.match(line)
                if m:
                    return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except OSError:
        pass
    return None


def scan_hostname(path: str, fallback: str = "mikrotik") -> str:
    """
    Сканує файл і шукає ім'я пристрою за кількома шаблонами (у порядку пріоритету).
    Якщо жоден не спрацював — повертає fallback (зазвичай ім'я файлу без розширення).
    """
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= _SCAN_LIMIT:
                    break
                for pattern in _HOSTNAME_PATTERNS:
                    m = pattern.search(line)
                    if m:
                        return m.group(1)
    except OSError:
        pass
    return fallback


# ── Формати часу RouterOS ───────────────────────────────────────────────
#
# Реальний RouterOS НЕ пише числовий MM/DD. Залежно від налаштувань
# /system logging action віддає:
#   • BSD / RFC 3164 (remote syslog):  "Mar 16 17:43:09"      (назва місяця)
#   • ISO 8601:                        "2025-03-16T17:48:26+0200"
#   • локальний /log print:            "mar/22 17:43:09"      (місяць/день)
#   • лише час (поточний день):        "17:43:09"
# Числовий "01/01" / "MM-DD" лишаємо як legacy (старий синтетичний корпус).
_PRI_RE = re.compile(r"^<(\d+)>\s*")

_TS_ISO   = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})"
    r"(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?\s+")    # група 7 — таймзона (опц.)
_TS_BSD   = re.compile(r"^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+")
_TS_LOCAL = re.compile(r"^([A-Za-z]{3})/(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+")
_TS_NUM   = re.compile(r"^(\d{2})[/-](\d{2})\s+(\d{2}):(\d{2}):(\d{2})\s+")   # legacy
_TS_TIME  = re.compile(r"^(\d{2}):(\d{2}):(\d{2})\s+")

_MONTHS_NAME = {m.lower(): i for i, m in enumerate(
    ["Jan","Feb","Mar","Apr","May","Jun",
     "Jul","Aug","Sep","Oct","Nov","Dec"], start=1)}

# Топік RouterOS: "topic,severity[,tag…]" (з комою) або одиничний відомий топік.
_KNOWN_TOPICS = (
    "system","firewall","dhcp","wireless","ppp","interface","route","routing",
    "dns","ntp","account","bridge","ipsec","ovpn","l2tp","pptp","sstp","pppoe",
    "radius","script","snmp","ups","gsm","wireguard","certificate","ddns",
    "error","critical","warning","info","debug","raw","async","calc","read",
    "write","manager","web-proxy","hotspot","kvm","ldp","mpls","ospf","bgp","rip",
)
_TOPIC_COMMA = re.compile(r"(?<!\S)([A-Za-z][\w-]*(?:,[\w-]+)+)(?=\s)")
_TOPIC_BARE  = re.compile(
    r"(?<!\S)(" + "|".join(_KNOWN_TOPICS) + r")(?=\s)", re.I)

# Текстовий severity → число (syslog-стандарт)
_SEV_MAP = {
    "emergency": 0, "alert":   1, "critical": 2, "error":  3,
    "warning":   4, "notice":  5, "info":     6, "debug":  7,
}

# Перше слово topic → категорія
_CATEGORY = {
    "firewall":  "firewall",
    "system":    "system",
    "dhcp":      "dhcp",
    "wireless":  "wireless",
    "ppp":       "ppp",
    "interface": "interface",
}

# RB-серія пише interface-події у topic "system,notice":
#   "interface ether2 link down"  /  "interface ether5 link up"
# Перекласифікуємо їх у category="interface" після парсингу.
_RE_IFACE_MSG = re.compile(r'^interface\s+\S+\s+link\s+(?:up|down)', re.I)

# Auth-події RouterOS приходять як topic "system,info[,account]" / "system,error":
#   "user admin logged in from 10.0.0.5 via ssh"
#   "login failure for user root from 10.0.5.7 via ssh"
#   "user admin logged out"
# Cisco кладе логіни в category="auth" (SEC_LOGIN). Нормалізуємо MikroTik
# так само, щоб фільтр/звітність за "auth" працювали крос-вендорно.
# (Зміни конфігурації "device changed by …" лишаються "system", як і
#  Cisco %SYS-5-CONFIG_I — це не автентифікація.)
_RE_AUTH_MSG = re.compile(
    r'\b(?:logged\s+(?:in|out)|login\s+fail(?:ure|ed)?|login\s+success|'
    r'authentication\s+fail(?:ure|ed)?|auth\s+fail)', re.I)


def _reclassify(rec: LogRecord) -> LogRecord:
    """Перекласифікує system-записи у точніші категорії (interface / auth)."""
    if rec.category == "system":
        if _RE_IFACE_MSG.match(rec.message):
            rec.category = "interface"
        elif "account" in rec.tags or _RE_AUTH_MSG.search(rec.message):
            rec.category = "auth"
    return rec


def _parse_topic(topic_str: str) -> tuple[str, int, list[str]]:
    """
    topic_str може бути  'firewall,info'  або  'dhcp,debug,packet'.
    Повертає (категорія, severity_int, tags).

    tags — додаткові topics RouterOS (packet, account, clock, state, …),
    які не є severity і не є основною категорією.
    Це дозволяє відрізнити, наприклад, "dns,packet" (packet-level debug)
    від звичайної DNS-події з severity=info.
    """
    parts    = topic_str.split(",")
    category = _CATEGORY.get(parts[0], parts[0])

    # Fallback severity — нейтральний notice(5). Якщо в topic НЕ було жодного
    # severity-слова, додаємо тег "no-severity" — щоб у звіті/CEF це було
    # видно як аномалія парсингу (а не «тихий notice»). Так можна відфільтрувати
    # такі записи й діагностувати неповний topic у джерелі.
    severity       = 5
    severity_found = False
    tags: list[str] = []

    for p in parts[1:]:
        if p in _SEV_MAP:
            sev = _SEV_MAP[p]
            # Беремо НАЙКРИТИЧНІШИЙ рівень (менше число = критичніше):
            #   "system,error,critical" → critical(2), а не error(3).
            # Інакше критична подія знижувалась би до першого знайденого рівня.
            if not severity_found or sev < severity:
                severity = sev
                severity_found = True
        else:
            tags.append(p)

    if not severity_found:
        tags.append("no-severity")    # явна позначка fallback'а

    return category, severity, tags


def _mk_dt(y, mo, d, hh, mm, ss) -> datetime | None:
    try:
        return datetime(y, mo, d, hh, mm, ss)
    except ValueError:
        return None


def _parse_timestamp(s: str, log_date):
    """
    Розбирає мітку часу на початку s (після <PRI>). Повертає (datetime|None,
    залишок_після_мітки). Підтримує ISO 8601, BSD (Mmm DD), local (mmm/dd),
    legacy числовий (MM/DD|MM-DD) та лише-час.
    """
    m = _TS_ISO.match(s)
    if m:
        y, mo, d, hh, mm, ss = (int(m.group(i)) for i in range(1, 7))
        dt = _mk_dt(y, mo, d, hh, mm, ss)
        # ISO 8601 несе таймзону — конвертуємо в UTC (канонічний час),
        # зберігаючи як naive-UTC (щоб не змішувати aware/naive у сортуванні).
        off = m.group(7)
        if dt is not None and off and off not in ("Z", "z"):
            sign  = 1 if off[0] == "+" else -1
            ohh   = int(off[1:3])
            omm   = int(off[-2:])
            dt -= sign * timedelta(hours=ohh, minutes=omm)   # local → UTC
        return dt, s[m.end():]

    for rx in (_TS_BSD, _TS_LOCAL):                 # назва місяця
        m = rx.match(s)
        if m:
            mo = _MONTHS_NAME.get(m.group(1).lower())
            if mo:
                d, hh, mm, ss = (int(m.group(2)), int(m.group(3)),
                                 int(m.group(4)), int(m.group(5)))
                return _mk_dt(infer_year(mo, log_date), mo, d, hh, mm, ss), s[m.end():]

    m = _TS_NUM.match(s)                            # legacy MM/DD | MM-DD
    if m:
        mo, d, hh, mm, ss = map(int, m.groups())
        return _mk_dt(infer_year(mo, log_date), mo, d, hh, mm, ss), s[m.end():]

    m = _TS_TIME.match(s)                           # лише час → день з log_date/now
    if m:
        hh, mm, ss = map(int, m.groups())
        ref = log_date or datetime.now()
        return _mk_dt(ref.year, ref.month, ref.day, hh, mm, ss), s[m.end():]

    return None, s


def _split_topic(rem: str, default_host: str):
    """
    Розділяє «[hostname ]topic,sev message» на (host, topic_str, message).
    Топік — перший токен із комою (topic,severity) або одиничний відомий топік.
    Те, що стоїть перед топіком, — hostname (або default, якщо нічого нема).
    Зберігає внутрішні пробіли повідомлення.
    """
    m = _TOPIC_COMMA.search(rem) or _TOPIC_BARE.search(rem)
    if not m:
        return None
    host = rem[:m.start(1)].strip() or default_host
    topic_str = m.group(1)
    msg = rem[m.end(1):].lstrip()
    return host, topic_str, msg


def parse_line(
    line: str,
    hostname: str = "mikrotik",
    log_date: datetime | None = None,
) -> LogRecord | None:
    """
    Парсить один рядок MikroTik RouterOS. Підтримує реальні формати:
      • BSD / RFC 3164 remote syslog:  <PRI>Mmm DD HH:MM:SS [host] topic,sev msg
      • ISO 8601 remote syslog:        <PRI>YYYY-MM-DDThh:mm:ss±zz [host] topic,sev msg
      • локальний /log print:          " MM-DD HH:MM:SS topic,sev msg" (з пров. пробілом)
      • локальний /log print:          mmm/dd HH:MM:SS topic,sev msg
      • лише час (поточний день):      HH:MM:SS topic,sev msg
      • legacy числовий (MM/DD|MM-DD): для старого синтетичного корпусу
    <PRI> та hostname — опціональні (RouterOS remote syslog часто без hostname).

    hostname — fallback, коли імені немає в рядку (онлайн → IP відправника,
               офлайн → ім'я файлу).
    log_date — опорна дата для форматів без року/дати.
    """
    # /log print file= дає рядки з ПРОВІДНИМ пробілом (" 04-24 22:40:28 …"),
    # тож обрізаємо пробіли з обох боків перед розбором мітки часу.
    s = line.strip()
    if not s:
        return None

    facility = 16                       # local0 за замовч., якщо PRI відсутній
    has_pri = False
    mp = _PRI_RE.match(s)
    if mp:
        facility = int(mp.group(1)) >> 3
        s = s[mp.end():]
        has_pri = True

    ts, rem = _parse_timestamp(s, log_date)
    if ts is None:
        if not has_pri:
            return None                 # ні PRI, ні впізнаваної мітки часу
        # PRI є, але мітку часу не впізнано — топік усе одно спробуємо
        ts, rem = (log_date or datetime.now()), s

    split = _split_topic(rem, hostname)
    if split is None:
        return None
    host, topic_str, msg = split

    category, severity, tags = _parse_topic(topic_str)
    # Нормалізація типізованих полів (rec.fields) тут НЕ виконується —
    # вона буде на survivors стадії 2a-2c у engine.run/live_engine, де вже
    # відома фінальна категорія (після _reclassify) і запис точно лишиться.
    # Це економить regex-обчислення на info/debug-шумі, що відкидається.
    return _reclassify(LogRecord(
        timestamp=ts, hostname=host, facility=facility,
        severity=severity, category=category,
        message=msg, device_type="mikrotik", raw=line.rstrip(),
        tags=tags,
    ))
