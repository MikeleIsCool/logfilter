"""
core_offline/engine.py - оркестрація офлайн-аналізу.

Отримує список файлів + явний тип пристрою (або 'auto'),
повертає (список LogRecord, ParseStats).

Використання:
    from core_offline.engine import run
    records, stats = run(files=["cisco.log", "mt.log"], device_hint="auto")
"""
from __future__ import annotations
import os
import re
from datetime import datetime
from typing import Callable

from . import cisco, mikrotik, detector, filter as flt, aggregator, normalizer
from .records import LogRecord, ParseStats
from .filter import DEFAULT_MAX_SEVERITY
from .aggregator import DEFAULT_WINDOW_SEC

# Рядки, які не вважаємо нерозпізнаними: порожні + коментарі (#)
# Сюди потрапляє і RouterOS header «# 2026-05-12 11:49:39 by RouterOS 7.16».
_SKIP_LINE_RE = re.compile(r'^\s*(?:#.*)?$')

# Ключові слова, що ймовірно показують СТАН мережі (для Brief Info).
# Якщо pre-PRI gate відсіяв рядок (severity > порогу), але рядок містить
# одне з цих слів — парсимо все одно й додаємо у brief_records, щоб не
# втратити «link up/down», «Nbr ... to FULL», «user logged in» тощо.
_BRIEF_RE = re.compile(
    r"\b(?:link|changed\s+state|\bnbr\b|neighbor|peer|ospf|bgp|"
    r"ntp|clock|synchroniz|logged|login|configured|config\s+changed|"
    r"interface|bound|assigned|dhcp|tunnel|ipsec|crypto|hsrp|stp|"
    r"reboot|reload|restart|bridge|adjac|wireless|"
    r"l2tp|pptp|sstp|pppoe|ovpn|dns|arp)\b", re.I)

# Callable для звітування прогресу: (оброблено, всього) → Noneй
ProgressFn = Callable[[int, int], None]

# Callable без аргументів → True якщо треба зупинитись
CancelFn = Callable[[], bool]

# Callable(text) — повідомлення про стадії/прогрес для UI-логу
LogFn = Callable[[str], None]

# Milestone-точки для прогресу читання (відсотки, при перетині яких емітиться лог)
_BYTE_MILESTONES = [10, 25, 50, 75, 90]


def _fmt_size(n_bytes: int) -> str:
    """4587263 → '4.4 МБ', 1024 → '1.0 КБ'"""
    for unit, div in (("ГБ", 1024**3), ("МБ", 1024**2), ("КБ", 1024)):
        if n_bytes >= div:
            return f"{n_bytes / div:.1f} {unit}"
    return f"{n_bytes} Б"


def _parser_for(path: str, hint: str):
    """Повертає модуль-парсер (cisco або mikrotik) для конкретного файлу."""
    if hint == "cisco":
        return cisco
    if hint == "mikrotik":
        return mikrotik
    # hint == "auto" → detect
    dtype = detector.detect(path)
    if dtype == "cisco":
        return cisco
    if dtype == "mikrotik":
        return mikrotik
    return None   # невідомий формат - пропуск


def run(
    files:              list[str],
    device_hint:        str = "auto",            # "cisco" | "mikrotik" | "auto"
    progress_fn:        ProgressFn | None = None,
    is_cancelled:       CancelFn   | None = None,
    log_fn:             LogFn      | None = None,    # повідомлення для UI-логу
    max_severity:       int  = DEFAULT_MAX_SEVERITY,  # стадія 2: поріг severity
    exclude_categories: set  = frozenset(),            # стадія 2: виключені категорії
    exclude_substrings: list = (),                     # стадія 2: виключені підрядки
    agg_window:         int  = DEFAULT_WINDOW_SEC,     # стадія 5: вікно агрегації (сек)
) -> tuple[list[LogRecord], ParseStats]:
    """
    Повний 5-стадійний офлайн-пайплайн:
      1. Collect   - читаємо рядки з файлів
      2. Filter    - відкидаємо шум (severity, категорії, підрядки)
      3. Parse     - перетворюємо рядок у LogRecord
      4. Normalize - вже виконано всередині кожного парсера
      5. Aggregate - дедублікація в часовому вікні

    progress_fn(done, total) викликається після кожного файлу.
    log_fn(text) — опціонально: повідомлення про стадії та milestone-прогрес
                   читання (25/50/75% даних).
    """
    def _log(msg: str):
        if log_fn:
            log_fn(msg)

    records: list[LogRecord] = []
    stats = ParseStats()
    total = len(files)

    # ── Підготовка milestone-прогресу читання ─────────────────────
    # Сумарний розмір усіх файлів (для % обчислення).
    # Якщо щось не stat'нулось — просто пропускаємо.
    total_bytes = 0
    for f in files:
        try:
            total_bytes += os.path.getsize(f)
        except OSError:
            pass
    bytes_done_before_file = 0     # байтів прочитано до поточного файлу
    next_milestone_idx     = 0     # індекс наступного % у _BYTE_MILESTONES

    _log(f"Початок аналізу: <b>{total} файл(ів)</b>, "
         f"загалом <b>{_fmt_size(total_bytes)}</b>")

    # Зводимо exclude-фільтри до lowercase ОДИН раз (а не на кожен рядок).
    excl_cats = {c.lower() for c in exclude_categories}
    excl_subs = [s.lower() for s in exclude_substrings if s]

    #### Стадії 1-2-3-4: читання + ФІЛЬТР під час читання ####
    # Стадія 2 (noise/severity/категорія/підрядок) застосовується ОДРАЗУ
    # до кожного розпарсеного рядка — у records накопичуються ЛИШЕ записи,
    # що пройшли фільтр, а не весь сирий корпус. Це різко знижує пікову
    # памʼять на великих файлах: info/debug-шум (типово 60-80%) не тримається
    # в RAM, сортується й агрегується лише відфільтрований підмножина.
    for i, path in enumerate(files, start=1):
        if is_cancelled and is_cancelled():
            break
        parser = _parser_for(path, device_hint)
        if parser is None:
            stats.add_skipped_file(path, "невідомий формат (не Cisco/MikroTik)")
            if progress_fn:
                progress_fn(i, total)
            try:
                bytes_done_before_file += os.path.getsize(path)
            except OSError:
                pass
            continue

        # Hostname для локального формату (де він відсутній у рядку).
        # Спочатку пробуємо знайти Host-Name = "..." у тілі файлу (DHCP-рядки),
        # якщо не знайдено — беремо ім'я файлу без розширення як fallback.
        file_stem = os.path.splitext(os.path.basename(path))[0]
        if parser is mikrotik:
            file_hostname = mikrotik.scan_hostname(path, fallback=file_stem)
            # Дата з заголовку «# YYYY-MM-DD HH:MM:SS by RouterOS» — найточніше.
            log_date = mikrotik.scan_export_date(path)
        else:
            file_hostname = file_stem
            log_date = None

        # ── Детермінований fallback для року: file mtime ─────────────────
        # Cisco-логи й MikroTik без RouterOS-заголовка не несуть року. Якщо
        # передати None у parse_line → infer_year візьме datetime.now(), і
        # той самий файл, прочитаний у грудні vs січні, дасть РІЗНІ роки
        # (не-відтворюваність). Беремо mtime файла — детерміновано,
        # реалістично (час останньої модифікації ≈ закінчення логування).
        if log_date is None:
            try:
                log_date = datetime.fromtimestamp(os.path.getmtime(path))
                _log(f"<span style='color:#d97706'>Note:</span> {os.path.basename(path)}"
                     f" — без in-file дати; рік визначаємо за mtime файла "
                     f"({log_date:%Y-%m-%d})")
            except OSError:
                # Не вдалось stat'нути — fallback на now() з явним попередженням
                log_date = datetime.now()
                _log(f"<span style='color:#ef4444'>Warning:</span> {os.path.basename(path)}"
                     f" — без in-file дати ТА mtime недоступний; рік "
                     f"невідтворюваний (now() fallback)")

        file_bytes_read = 0   # приблизно: сума довжин рядків

        try:
            with open(path, encoding="utf-8-sig", errors="replace") as fh:
                for line_no, line in enumerate(fh):
                    # Перевіряємо скасування кожні 500 рядків,
                    # щоб не блокувати UI на великих файлах.
                    if is_cancelled and line_no % 500 == 0 and is_cancelled():
                        break
                    stats.total_lines += 1
                    file_bytes_read += len(line)

                    # ── Стадія 2-pre: дешевий PRI-gate ДО парсингу ──
                    # severity з <PRI> > порогу І без security-маркерів —
                    # пропускаємо parser.parse_line (важка regex-робота).
                    # Економія 3-5x на info/debug-heavy файлах.
                    sev_pre = flt.pri_severity(line)
                    if (sev_pre is not None and sev_pre > max_severity
                            and not flt.looks_security(line)):
                        key = flt._sev_label(sev_pre)
                        stats.prefiltered_count += 1
                        stats.prefilter_breakdown[key] = \
                            stats.prefilter_breakdown.get(key, 0) + 1
                        # ── Brief-виняток: prefiltered, але показує стан ──
                        # Pre-PRI gate економить parser на info/debug-шумі.
                        # Але СТАН мережі (link up/down, OSPF adj, login)
                        # майже завжди info — щоб brief не був порожній
                        # під час суворого фільтра, парсимо рядки з brief-
                        # ключовими словами і додаємо у brief_records.
                        if _BRIEF_RE.search(line):
                            rec_b = parser.parse_line(line, hostname=file_hostname,
                                                       log_date=log_date)
                            if (rec_b is not None
                                    and flt.is_protocol_noise(rec_b) is None
                                    and flt.is_routine_noise(rec_b) is None):
                                stats.brief_records.append(rec_b)
                    else:
                        rec = parser.parse_line(line, hostname=file_hostname,
                                                log_date=log_date)
                        if rec is None:
                            if not _SKIP_LINE_RE.match(line):
                                # Не порожній і не коментар — справді нерозпізнаний
                                stats.add_unparsed(path, line_no + 1, line)
                        else:
                            stats.parsed_count += 1
                            # ── Стадія 2: відсів за підстадіями (без continue, щоб
                            #    milestone-прогрес нижче лишався доступним) ──
                            noise   = flt.is_protocol_noise(rec)          # 2a: DHCP packet-trace
                            routine = None if noise else flt.is_routine_noise(rec)  # 2b: рутина
                            if noise is not None:
                                stats.noise_dropped += 1
                                stats.noise_breakdown[noise] = \
                                    stats.noise_breakdown.get(noise, 0) + 1
                            elif routine is not None:
                                stats.routine_dropped += 1
                                stats.routine_breakdown[routine] = \
                                    stats.routine_breakdown.get(routine, 0) + 1
                            else:
                                # Survivor стадій 2a+2b — потрапляє у brief
                                # НЕЗАЛЕЖНО від наступного користувацького 2c.
                                # (Brief показує стан мережі: link up/down,
                                # OSPF adj, login — переважно info-рівня.)
                                stats.brief_records.append(rec)
                                # ── 2c: severity/категорія/підрядок ──
                                reason = flt.drop_reason(rec, max_severity,
                                                         excl_cats, excl_subs)
                                if reason is not None:
                                    stats.filter_breakdown[reason] = \
                                        stats.filter_breakdown.get(reason, 0) + 1
                                else:
                                    # Нормалізація — лише на survivors усіх 2a-2c
                                    # (заощаджує regex на відкинутих записах).
                                    rec.fields = normalizer.extract_fields(rec)
                                    records.append(rec)   # ← лише survivors у RAM

                    # ── Milestone-прогрес кожні 2000 рядків ────────
                    if (line_no % 2000 == 0
                        and next_milestone_idx < len(_BYTE_MILESTONES)
                        and total_bytes > 0):
                        bytes_done = bytes_done_before_file + file_bytes_read
                        pct = int(bytes_done / total_bytes * 100)
                        while (next_milestone_idx < len(_BYTE_MILESTONES)
                               and pct >= _BYTE_MILESTONES[next_milestone_idx]):
                            mp = _BYTE_MILESTONES[next_milestone_idx]
                            _log(f"Прочитано <b>{mp}%</b> даних  "
                                 f"({_fmt_size(bytes_done)} / "
                                 f"{_fmt_size(total_bytes)})")
                            next_milestone_idx += 1

        except OSError as exc:
            stats.add_skipped_file(path, f"не вдалося прочитати: {exc}")

        # ── Точний облік байтів цього файлу по факту ─────────────
        try:
            bytes_done_before_file += os.path.getsize(path)
        except OSError:
            bytes_done_before_file += file_bytes_read

        if progress_fn:
            progress_fn(i, total)

        if is_cancelled and is_cancelled():
            break

    # ── Підсумки стадій (лічильники накопичені inline під час читання) ──
    stats.after_noise_filter_count = stats.parsed_count - stats.noise_dropped
    stats.after_filter_count       = len(records)   # survivors до агрегації
    user_filtered = sum(stats.filter_breakdown.values())

    _log(f"✓ Розпарсено <b>{stats.parsed_count}</b> записів  "
         f"(нерозпізнано: {stats.unparsed_count})")
    if stats.prefiltered_count:
        _log(f"✓ Pre-filter (PRI): пропущено parser для "
             f"<b>{stats.prefiltered_count}</b> рядків "
             f"(severity > {max_severity}, без security-маркерів)")
    if stats.noise_dropped:
        _log(f"✓ Відкинуто <b>{stats.noise_dropped}</b> рядків "
             f"DHCP packet-trace шуму  →  "
             f"<b>{stats.after_noise_filter_count}</b> залишилось")
    if stats.routine_dropped:
        _log(f"✓ Штучне ігнорування: відкинуто <b>{stats.routine_dropped}</b> "
             f"рядків рутинних heartbeat'ів (OSPF hello / keepalive / NTP / SNMP)")
    if user_filtered:
        _log(f"✓ Відфільтровано <b>{user_filtered}</b> за severity/категоріями  "
             f"→  <b>{stats.after_filter_count}</b> залишилось")

    # рання перевірка скасування — щоб не витрачати час на постобробку
    if is_cancelled and is_cancelled():
        return records, stats

    # сортуємо за часом (лише survivors — файли могли бути не в хронопорядку)
    records.sort(key=lambda r: r.timestamp)
    stats.brief_records.sort(key=lambda r: r.timestamp)

    if is_cancelled and is_cancelled():
        return records, stats

    # ── Стадія 5: агрегація ───────────────────────────────────────
    records = aggregator.aggregate(records, window_sec=agg_window)
    stats.after_aggregate_count = len(records)
    if stats.after_filter_count and stats.after_filter_count != stats.after_aggregate_count:
        _log(f"✓ Агрегація: <b>{stats.after_filter_count}</b> → "
             f"<b>{stats.after_aggregate_count}</b> записів "
             f"(стиснення x{stats.after_filter_count / stats.after_aggregate_count:.1f})")

    # Агрегуємо й brief-набір (теж збираємо дублікати по шаблону).
    stats.brief_records = aggregator.aggregate(stats.brief_records,
                                                window_sec=agg_window)

    return records, stats
