"""
core_offline/filter.py — Стадія 2: первинна фільтрація.

Відкидає «шумові» записи ще до парсингу важких полів:
  • severity > max_severity  (за замовч. 5 — лишаємо 0..notice, drop info/debug)
  • категорія потрапляє до exclude_categories
  • повідомлення містить підрядок з exclude_substrings

Окремо є drop_protocol_noise() — викидає внутрішні packet-trace поля
DHCP (secs, xid, flags, ciaddr, …), які не несуть подієвої цінності.

ОБЛАСТЬ ДІЇ drop_protocol_noise: це СПЕЦИФІЧНИЙ для MikroTik механізм.
Спрацьовує лише на записах із тегом "packet" (RouterOS topic "...,packet"),
який проставляє лише mikrotik.py. Cisco IOS не виводить покрокових
packet-trace полів і тегів не має, тож для Cisco ця стадія — no-op
за призначенням (нема відповідного шуму), а не через недогляд.
"""
from __future__ import annotations
import re
from .records import LogRecord

# ── Типові категорії-шуми (можна розширювати) ─────────────────
_DEFAULT_EXCLUDE: set[str] = set()   # порожньо за замовч. — юзер сам додає

# ── Severity: числовий поріг ──────────────────────────────────
#   0 emergency  1 alert    2 critical  3 error
#   4 warning    5 notice   6 info      7 debug
DEFAULT_MAX_SEVERITY = 7   # за замовч. лишаємо ВСЕ (0-7) — повнота важливіша
                           # за шумозниження; користувач сам знижує поріг.

# Назви рівнів severity для красивої розбивки у звіті
_SEV_NAMES = ["emergency", "alert", "critical", "error",
              "warning",   "notice", "info",    "debug"]


def _sev_label(sev: int) -> str:
    """severity 6 → 'severity 6 (info)' для UI/звітів."""
    name = _SEV_NAMES[sev] if 0 <= sev <= 7 else f"sev{sev}"
    return f"severity {sev} ({name})"


# ── Дешевий severity з <PRI> до парсингу ──────────────────────────────────
# PRI = facility*8 + severity, тож severity = PRI & 7 (0=emergency … 7=debug).
# Використовується І online (SyslogServer), І offline (engine.run) як
# pre-parse gate: рядок із severity > max і без security-маркерів пропускаємо
# парсер цілком — суттєва економія CPU на info/debug-шумі.
_PRI_RE = re.compile(r"^<(\d+)>")


def pri_severity(line: str) -> int | None:
    """Повертає severity (0-7) з префікса <PRI> або None, якщо префікса немає."""
    m = _PRI_RE.match(line)
    if m is None:
        return None
    return int(m.group(1)) & 0x07


# ── Події безпеки, які НЕ можна відкидати severity-фільтром ───────────────
# Відхилені/заблоковані з'єднання: Cisco ACL "denied", MikroTik "drop/reject".
# Cisco %SEC-6-IPACCESSLOGP має severity 6 (info), тож дефолтний поріг 5
# відкидав би ВСІ firewall-denials ще до нормалізатора — пряма суперечність
# методиці (Дод. А: «відхилені з'єднання — обов'язково передавати»).
_SECURITY_RE = re.compile(
    r"\b(?:denied|deny|drop(?:ped)?|reject(?:ed)?|block(?:ed)?)\b", re.I)


def looks_security(text: str) -> bool:
    """Чи містить текст ознаку відхиленого/заблокованого з'єднання."""
    return _SECURITY_RE.search(text) is not None


def is_security_relevant(rec: LogRecord) -> bool:
    """
    True, якщо подію не можна відкидати автоматичним severity-фільтром:
    firewall/auth-denial (відхилене з'єднання, заблокований доступ).
    Явні користувацькі винятки (категорія/підрядок) на це НЕ поширюються.
    """
    if rec.category in ("firewall", "auth"):
        return looks_security(rec.message)
    return False


# ── Стадія 2a: протокольний шум — ВУЗЬКО DHCP packet-trace ─────────────────
# УВАГА щодо області дії: ця стадія НЕ є загальним «протокольним шумом»,
# а суто DHCP packet-trace — внутрішні поля DHCP-пакета («xid = 0xABC»,
# «secs = 5», «ciaddr = …»), які RouterOS логує на кожен retry під тегом
# "packet". Загальну операційну балаканину (OSPF/BGP/NTP/SNMP/interface)
# обробляє ОКРЕМА стадія 2b — drop_routine_noise() / _ARTIFICIAL_IGNORANCE.
# Спрацьовує тільки на записах з тегом "packet", щоб не зачепити
# користувацькі повідомлення, що випадково схожі за формою.
_PROTOCOL_NOISE_PATTERNS: dict[str, re.Pattern] = {
    "DHCP retry timer (secs)":
        re.compile(r'^\s*secs\s*=\s*\d+\s*$', re.I),
    "DHCP transaction-id (xid)":
        re.compile(r'^\s*xid\s*=\s*0x[\da-f]+\s*$', re.I),
    "DHCP flags":
        re.compile(r'^\s*flags\s*=\s*0x[\da-f]+\s*$', re.I),
    "DHCP header (op/htype/hlen/hops)":
        re.compile(r'^\s*(?:op|htype|hlen|hops)\s*=\s*\d+\s*$', re.I),
    "DHCP address fields (ciaddr/yiaddr/siaddr/giaddr)":
        re.compile(r'^\s*(?:ciaddr|yiaddr|siaddr|giaddr|your-IP)\s*=\s*\S+\s*$', re.I),
    "DHCP chaddr (client MAC)":
        re.compile(r'^\s*chaddr\s*=\s*[\da-f:\-]+\s*$', re.I),
    "DHCP magic cookie":
        re.compile(r'^\s*Magic-Cookie\s*=\s*\S+\s*$', re.I),
    "DHCP option <N>":
        re.compile(r'^\s*option\s+\d+\s*=', re.I),
    "DHCP Client-Id":
        re.compile(r'^\s*Client-Id\s*=\s*\S+\s*$', re.I),
    "DHCP Server-Id":
        re.compile(r'^\s*Server-Id\s*=\s*\S+\s*$', re.I),
}


def is_protocol_noise(rec: LogRecord) -> str | None:
    """
    Чи є запис DHCP packet-trace шумом (стадія 2a). Повертає назву
    шаблону або None. ВУЗЬКА область: лише записи з тегом "packet"
    (DHCP retry-поля). Загальну операційну балаканину — див.
    is_routine_noise() (стадія 2b).

    Per-record варіант drop_protocol_noise() — для онлайн-режиму й
    фільтра-під-час-читання в engine.run.
    """
    if "packet" not in rec.tags:
        return None
    for name, pat in _PROTOCOL_NOISE_PATTERNS.items():
        if pat.match(rec.message):
            return name
    return None


def drop_protocol_noise(
    records: list[LogRecord],
) -> tuple[list[LogRecord], dict[str, int]]:
    """
    Стадія 2a — викидає DHCP packet-trace записи (ВУЗЬКА область дії, НЕ
    загальний «протокольний шум»): внутрішні поля DHCP-пакета (retry-timer,
    xid, flags, addr-fields…), що логуються на кожен retry під тегом "packet".

    Спрацьовує тільки на записах із тегом "packet" — звичайні DHCP-події
    (`sending discover`, `bound address`, …) залишаються. Загальну
    операційну балаканину (OSPF/BGP/NTP/SNMP/interface) — див.
    drop_routine_noise() (стадія 2b).

    Повертає (kept_records, breakdown), де
        breakdown = {"DHCP таймер повторів (secs)": 123, "DHCP xid": 45, …}
    """
    kept: list[LogRecord] = []
    breakdown: dict[str, int] = {}

    for r in records:
        if "packet" not in r.tags:
            kept.append(r)
            continue

        matched_name: str | None = None
        for name, pat in _PROTOCOL_NOISE_PATTERNS.items():
            if pat.match(r.message):
                matched_name = name
                break

        if matched_name is not None:
            # Враховуємо count (бо запис уже міг бути об'єднаний)
            # — але насправді ще не агрегований на цій стадії, тож r.count == 1
            breakdown[matched_name] = breakdown.get(matched_name, 0) + r.count
        else:
            kept.append(r)

    return kept, breakdown


# ── Стадія 2b: «штучне ігнорування» (artificial ignorance) ────────────────
# Техніка M. Ranum: відкидаємо ВІДОМУ рутинну операційну балаканину, щоб у
# звіті лишалось «незвичне». На відміну від protocol-noise (вузько DHCP),
# тут — повторювані keepalive/hello/sync/poll-повідомлення (чисті heartbeat'и
# без зміни стану). Захист: події з ознакою відхиленого з'єднання
# (looks_security: denied/drop/reject) НІКОЛИ не відкидаються.
#
# СВІДОМО НЕ включаємо interface link up/down: це ЗМІНА СТАНУ роботи
# (Дод. А: «Стан роботи — Зміни» треба передавати), а падіння інтерфейсу
# (changed state to down, sev=error) не покривається looks_security і губилось
# би мовчки. Повторюваний flapping і так згортає агрегація за шаблоном.
#
# Патерни матчать ЗМІСТ повідомлення (vendor-agnostic): у Cisco мнемоніка
# %OSPF/%BGP зрізається парсером, тож слова протоколу в message може не бути —
# тому орієнтуємось на hello / keepalive / sync, а не на назву.
_ARTIFICIAL_IGNORANCE: dict[str, re.Pattern] = {
    # OSPF hello-пакети (чистий heartbeat). Зміни суміжності (Nbr ... to STATE)
    # НЕ чіпаємо — це стан роботи (Дод. А).
    "OSPF hello":
        re.compile(r"\bhello\b", re.I),
    # BGP / peer keepalive (keepalive у мережевих логах — майже завжди рутина)
    "BGP/peer keepalive":
        re.compile(r"\bkeepalive\b", re.I),
    # NTP синхронізація/коригування часу
    "NTP sync":
        re.compile(r"\bntp\b.{0,60}?(sync\w*|synchroniz\w*|change\w*|"
                   r"update\w*|adjust\w*|set\b|clock)|"
                   r"\bclock\s+is\s+synchronized\b|\bsynchronized\s+to\b", re.I),
    # SNMP опитування/статус (вимагаємо слово snmp у тексті — консервативно,
    # щоб не зачепити, напр., SNMP-AUTHFAIL, де "snmp" лишається у мнемоніці)
    "SNMP poll/status":
        re.compile(r"\bsnmp\b.{0,60}?(get|getnext|walk|request|poll\w*|"
                   r"status|trap)", re.I),
}


def is_routine_noise(rec: LogRecord) -> str | None:
    """
    Стадія 2b — чи є запис рутинною операційною балаканиною (artificial
    ignorance). Повертає назву шаблону або None.

    Захист: якщо повідомлення має ознаку відхиленого/заблокованого
    з'єднання (looks_security), НЕ відкидаємо (firewall-deny лишається).

    Per-record варіант drop_routine_noise() — для онлайн-режиму й
    фільтра-під-час-читання в engine.run.
    """
    if looks_security(rec.message):
        return None
    for name, pat in _ARTIFICIAL_IGNORANCE.items():
        if pat.search(rec.message):
            return name
    return None


def drop_routine_noise(
    records: list[LogRecord],
) -> tuple[list[LogRecord], dict[str, int]]:
    """
    Стадія 2b — викидає рутинні heartbeat'и (OSPF hello, BGP/peer keepalive,
    NTP-sync, SNMP-опитування). Зміни СТАНУ роботи (interface up/down,
    OSPF adjacency, BGP up/down) НЕ чіпає — їх треба передавати (Дод. А).

    НЕ відкидає події з ознакою відхиленого з'єднання (firewall-deny
    захищено через looks_security). Аналог drop_protocol_noise().

    Повертає (kept_records, breakdown), де
        breakdown = {"OSPF hello": 120, "NTP sync": 30, …}
    """
    kept: list[LogRecord] = []
    breakdown: dict[str, int] = {}

    for r in records:
        name = is_routine_noise(r)
        if name is not None:
            breakdown[name] = breakdown.get(name, 0) + r.count
        else:
            kept.append(r)

    return kept, breakdown


def apply(
    records: list[LogRecord],
    *,
    max_severity:       int        = DEFAULT_MAX_SEVERITY,
    exclude_categories: set[str]   = frozenset(),
    exclude_substrings: list[str]  = (),
) -> tuple[list[LogRecord], dict[str, int]]:
    """
    Повертає (підсписок records, breakdown причин відкидання).

    breakdown — словник у форматі:
        {"severity 6 (info)": 320,
         "severity 7 (debug)": 130,
         "category 'firewall'": 50,
         "substring 'permit'": 20}

    Параметри
    ---------
    max_severity
        Лишаємо тільки severity ≤ max_severity.
    exclude_categories
        Набір назв категорій (lowercase), які треба відкинути.
    exclude_substrings
        Список підрядків: якщо message містить будь-який із них — відкидаємо.
    """
    patterns = [s.lower() for s in exclude_substrings]
    excluded = {c.lower() for c in exclude_categories}

    result:    list[LogRecord] = []
    breakdown: dict[str, int]  = {}

    for r in records:
        reason = drop_reason(r, max_severity, excluded, patterns)
        if reason is None:
            result.append(r)
        else:
            breakdown[reason] = breakdown.get(reason, 0) + 1
    return result, breakdown


def drop_reason(
    rec:                LogRecord,
    max_severity:       int,
    exclude_categories: set[str],   # УЖЕ у lowercase
    exclude_substrings: list[str],  # УЖЕ у lowercase
) -> str | None:
    """
    Перевіряє ОДИН запис проти фільтрів стадії 2. Повертає причину
    відкидання (рядок для breakdown) або None, якщо запис лишається.

    Винесено окремо, щоб engine міг фільтрувати ПІД ЧАС читання (per-line),
    не накопичуючи весь сирий корпус у RAM. exclude_* очікуються вже
    зведеними до lowercase (зведення робиться раз перед циклом читання).
    """
    # 2a — severity (із винятком для подій безпеки: firewall/auth-denials)
    if rec.severity > max_severity and not is_security_relevant(rec):
        return _sev_label(rec.severity)
    # 2b — категорія
    if exclude_categories and rec.category.lower() in exclude_categories:
        return f"category '{rec.category}'"
    # 2c — підрядки у повідомленні
    if exclude_substrings:
        msg_low = rec.message.lower()
        for s in exclude_substrings:
            if s and s in msg_low:
                return f"substring '{s}'"
    return None
