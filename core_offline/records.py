"""
core_offline/records.py — спільна модель одного рядка логу.

Обидва парсери (cisco.py і mikrotik.py) повертають саме цей об'єкт,
тому решта коду (engine, exporter) не залежить від типу пристрою.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class LogRecord:
    # ── Час і джерело ─────────────────────────────────────────
    timestamp:   datetime          # розпарсений час події
    hostname:    str               # ім'я пристрою з логу

    # ── Syslog-метадані ───────────────────────────────────────
    facility:    int               # 0–23  (local0=16, local7=23, …)
    severity:    int               # 0–7   (0=emergency … 7=debug)

    # ── Зміст події ───────────────────────────────────────────
    category:    str               # "firewall" | "system" | "ospf" | …
    message:     str               # текст після заголовку

    # ── Службові поля ─────────────────────────────────────────
    device_type: str               # "cisco" | "mikrotik"
    raw:         str = field(repr=False)   # оригінальний рядок (для дебагу)

    # ── Поля агрегації (заповнює aggregator.py) ───────────────
    count:     int               = 1     # кількість ідентичних подій у вікні
    last_seen: datetime | None   = None  # час останнього дубліката (None = одиничний запис)

    # ── Додаткові topics RouterOS (packet, account, clock, state, …) ─
    tags: list[str] = field(default_factory=list)

    # ── Нормалізовані типізовані поля (src/dst/spt/dpt/proto/suser/act/…) ─
    # Заповнюється ОДИН раз у parse_line через normalizer.extract_fields(),
    # щоб не рахувати повторно при кожному експорті (JSON/CEF/XLSX/forward).
    fields: dict[str, str] = field(default_factory=dict)

    # ── Зручні властивості ────────────────────────────────────

    @property
    def severity_name(self) -> str:
        """Повертає текстову назву severity: 0→'emergency', 3→'error' тощо."""
        _NAMES = ["emergency", "alert", "critical", "error",
                  "warning",   "notice", "info",    "debug"]
        return _NAMES[self.severity] if 0 <= self.severity <= 7 else "unknown"

    @property
    def is_error(self) -> bool:
        """True якщо severity ≤ 3 (emergency / alert / critical / error)."""
        return self.severity <= 3


# ── Статистика парсингу ───────────────────────────────────────
@dataclass
class ParseStats:
    """
    Pipeline-статистика всіх 5 стадій офлайн-аналізу:
        Стадія 1 (read)      → total_lines
        Стадія 1+3 (parse)   → parsed_count / unparsed_count
        Стадія 2 (filter)    → after_filter_count
        Стадія 5 (aggregate) → after_aggregate_count

    Дозволяє показати у звіті, як кількість рядків зменшувалась на
    кожній стадії — щоб користувач бачив, що програма «не губить дані».
    """
    # ── Стадія 1: читання ──────────────────────────────────────
    total_lines:           int = 0   # усього прочитано рядків з файлів

    # ── Стадія 1+3: парсинг ────────────────────────────────────
    parsed_count:          int = 0   # успішно розпарсених рядків (= records до filter)
    unparsed_count:        int = 0   # рядки, що не підійшли до жодного парсера

    # ── Стадія 2-pre: дешевий severity-фільтр за <PRI> ДО парсингу ─
    # Рядки з severity > max і без security-маркерів відсіюються до
    # parser.parse_line — економія CPU на info/debug-шумі.
    prefiltered_count:     int = 0
    prefilter_breakdown:   dict[str, int] = field(default_factory=dict)

    # ── Стадія 2a: відкидання протокольного шуму (DHCP packet-trace) ──
    after_noise_filter_count: int = 0      # records після drop_protocol_noise
    noise_dropped:            int = 0      # скільки рядків викинуто як шум
    noise_breakdown:          dict[str, int] = field(default_factory=dict)
    #   ↑ {"DHCP retry timer (secs)": 1200, "DHCP xid": 1000, …}

    # ── Стадія 2b: «штучне ігнорування» рутинної балаканини ───
    routine_dropped:          int = 0      # OSPF/BGP keepalive, NTP, SNMP, link up/down
    routine_breakdown:        dict[str, int] = field(default_factory=dict)
    #   ↑ {"OSPF hello/adjacency keepalive": 120, "NTP sync": 30, …}

    # ── Стадія 2c: фільтрація користувача ─────────────────────
    after_filter_count:    int = 0   # records після severity/category/substring-фільтра
    filter_breakdown:      dict[str, int] = field(default_factory=dict)
    #   ↑ {"severity 6 (info)": 320, "severity 7 (debug)": 130,
    #      "category 'firewall'": 50, "substring 'permit'": 20}

    # ── Стадія 5: агрегація ────────────────────────────────────
    after_aggregate_count: int = 0   # records після злиття дублікатів (фінал)

    # ── Записи для Brief Info (НЕЗАЛЕЖНО від користувацького 2c-фільтра) ─
    # Survivors стадій 2a+2b (noise/routine викинуті — це справжній шум),
    # але ДО 2c (severity/category/substring). Brief показує СТАН МЕРЕЖІ
    # (interface up/down, OSPF adj, login, DHCP-lease, NTP), який майже
    # завжди info-рівня й випадає з-під severity-фільтра.
    brief_records:         list = field(default_factory=list)

    # ── Зразки / пропущені файли ───────────────────────────────
    unparsed_samples:  list[tuple[str, int, str]]   = field(default_factory=list)
    #   ↑ (file_path, line_no, content) — перші N
    skipped_files:     list[tuple[str, str]]        = field(default_factory=list)
    #   ↑ (file_path, reason) — файли невідомого формату / без доступу

    MAX_SAMPLES: int = 15

    def add_unparsed(self, file_path: str, line_no: int, content: str):
        self.unparsed_count += 1
        if len(self.unparsed_samples) < self.MAX_SAMPLES:
            self.unparsed_samples.append((file_path, line_no, content.rstrip()))

    def add_skipped_file(self, file_path: str, reason: str):
        self.skipped_files.append((file_path, reason))
