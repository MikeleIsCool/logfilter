"""
core_offline/detector.py — визначає тип пристрою за вмістом лог-файлу.

Логіка проста: читаємо перші N рядків і шукаємо характерні маркери.
Cisco IOS завжди має мнемоніки виду  %FACILITY-SEV-MNEMONIC:
MikroTik завжди має topic,severity  (наприклад  firewall,info  або  system,error)
"""
from __future__ import annotations
import re

# Cisco: %SEC-6-IPACCESSLOGP:  /  %LINK-3-UPDOWN:  /
#        %DIAG-SP-STDBY-6-RUN_MINIMUM:  (із субфасіліті) тощо
_CISCO_RE    = re.compile(r"%[A-Z0-9_-]+-\d-[A-Z0-9_]+:")

# MikroTik: будь-який topic + кома + severity-слово.
# Не обмежуємось списком topics — їх десятки (account, interface, route,
# dns, l2tp, …). Натомість прив'язуємось до severity-слова після коми,
# що є визначальною ознакою формату RouterOS:  firewall,info / account,info
_MIKROTIK_RE = re.compile(
    r"\b[a-z][\w-]*,"
    r"(?:emergency|alert|critical|error|warning|notice|info|debug)\b"
)

_PROBE_LINES = 50   # скільки рядків читаємо для перевірки


def detect(path: str) -> str:
    """
    Повертає 'cisco', 'mikrotik' або 'unknown'.
    Читає лише перші _PROBE_LINES рядків — швидко навіть для великих файлів.
    """
    cisco_hits    = 0
    mikrotik_hits = 0

    try:
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= _PROBE_LINES:
                    break
                if _CISCO_RE.search(line):
                    cisco_hits += 1
                if _MIKROTIK_RE.search(line):
                    mikrotik_hits += 1
    except OSError:
        return "unknown"

    if cisco_hits > mikrotik_hits:
        return "cisco"
    if mikrotik_hits > cisco_hits:
        return "mikrotik"
    return "unknown"
