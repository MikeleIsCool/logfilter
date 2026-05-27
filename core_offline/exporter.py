"""
core_offline/exporter.py — запис списку LogRecord у XLSX / JSON / CSV.

XLSX-структура:
  - Лист "Зведення"   — статистика по кожному пристрою
  - Лист <hostname>   — інфо-блок пристрою + таблиця подій (split=True)
  - Лист "Всі події"  — плоска таблиця всіх записів      (split=False)

JSON / CSV залишаються плоскими (без змін).
"""
from __future__ import annotations

import csv
import json
import os
import re as _re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .records import LogRecord, ParseStats
from . import normalizer

# ── Кольори ───────────────────────────────────────────────────────────────
_CLR = {
    "header_bg":   "2563EB",   # синій   — заголовок таблиці
    "info_bg":     "F1F5F9",   # світло-сірий — інфо-блок пристрою
    "summary_hdr": "1E40AF",   # темно-синій — заголовок зведення
    "white":       "FFFFFF",
    "sev0":        "DC2626",   # emergency
    "sev1":        "DC2626",   # alert
    "sev2":        "EA580C",   # critical
    "sev3":        "F97316",   # error
    "sev4":        "FACC15",   # warning
}

# Колонки таблиці подій (останні 7 — нормалізовані типізовані поля)
_COLUMNS = [
    ("timestamp",    "Time"),
    ("hostname",     "Host"),
    ("device_type",  "Type"),
    ("severity",     "Sev#"),
    ("severity_name","Severity"),
    ("category",     "Category"),
    ("tags",         "Tags"),
    ("count",        "Count"),
    ("last_seen",    "Last seen"),
    ("message",      "Message"),
    ("src",          "Src IP"),
    ("dst",          "Dst IP"),
    ("spt",          "S.Port"),
    ("dpt",          "D.Port"),
    ("proto",        "Proto"),
    ("suser",        "User"),
    ("act",          "Action"),
]

# Скільки останніх колонок — нормалізовані (для розрахунку ширин тощо)
_NORM_KEYS = ["src", "dst", "spt", "dpt", "proto", "suser", "act"]


def _row(rec: LogRecord) -> list:
    last = (rec.last_seen.strftime("%Y-%m-%d %H:%M:%S")
            if rec.last_seen is not None else "")
    tags = ",".join(rec.tags) if rec.tags else ""
    nf = rec.fields                      # нормалізовано раз у parse_line
    return [
        rec.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        rec.hostname,
        rec.device_type,
        rec.severity,
        rec.severity_name,
        rec.category,
        tags,
        rec.count,
        last,
        rec.message,
        *[nf.get(k, "") for k in _NORM_KEYS],
    ]


# ── openpyxl helpers ──────────────────────────────────────────────────────

def _cell_style(cell, bold=False, bg=None, fg="000000", size=11,
                align="left", wrap=False):
    from openpyxl.styles import Font, PatternFill, Alignment
    cell.font = Font(bold=bold, color=fg, size=size)
    if bg:
        cell.fill = PatternFill("solid", fgColor=bg)
    cell.alignment = Alignment(
        horizontal=align, vertical="center", wrap_text=wrap
    )


def _auto_col_widths(ws, col_count: int, data_rows: list[list]):
    """Встановлює ширину колонок за вмістом."""
    import openpyxl.utils as xu
    widths = [len(col[1]) for col in _COLUMNS[:col_count]]
    for row in data_rows:
        for i, val in enumerate(row[:col_count]):
            widths[i] = max(widths[i], min(len(str(val)), 60))
    for i, w in enumerate(widths, start=1):
        ws.column_dimensions[xu.get_column_letter(i)].width = w + 2


# ── Severity-колонки для зведеної таблиці ────────────────────────────────
# (sev_int, коротка назва, колір заголовку, колір фону комірки якщо >0)
_SEV_COLS = [
    (0, "Emrg",   "991B1B", "FEE2E2"),
    (1, "Alert",  "B91C1C", "FEE2E2"),
    (2, "Crit",   "C2410C", "FFEDD5"),
    (3, "Error",  "EA580C", "FEF3C7"),
    (4, "Warn",   "D97706", "FEF9C3"),
    (5, "Notice", "475569", "F1F5F9"),
]

# ── Regex-шаблони для Brief Info ─────────────────────────────────────────
_RE_IF_CISCO = _re.compile(
    r'Interface\s+(\S+?),?\s+changed state to\s+(up|down)', _re.I)
_RE_IF_MT    = _re.compile(
    r'(?:interface\s+)?(\w[\w\-]+)\s+link\s+(up|down)', _re.I)
_RE_AUTH_OK  = _re.compile(
    r'user\s+(\S+)\s+logged in from\s+(\S+)\s+via\s+(\S+)', _re.I)
_RE_AUTH_FAIL = _re.compile(
    r'login failure for user\s+(\S+)\s+from\s+(\S+)', _re.I)
_RE_OSPF     = _re.compile(
    r'Nbr\s+(\S+)\s+on\s+\S+\s+from\s+(\S+)\s+to\s+(\S+)', _re.I)
_RE_NTP      = _re.compile(
    r'ntp change time\s+(\S+\s+\S+)\s+=>\s+(\S+\s+\S+)', _re.I)

# Cisco: Line protocol on Interface X, changed state to up/down
_RE_IF_CISCO_PROTO = _re.compile(
    r'Line protocol on Interface\s+(\S+?),?\s+changed state to\s+(up|down)', _re.I)
# MikroTik: DHCP-client per interface
_RE_DHCPC_BOUND   = _re.compile(
    r'dhcp-client on\s+(\S+)\s+bound\s+address\s+(\S+)', _re.I)
_RE_DHCPC_DISC    = _re.compile(
    r'dhcp-client on\s+(\S+)\s+sending\s+discover', _re.I)
_RE_DHCPC_TIMEOUT = _re.compile(
    r'dhcp-client on\s+(\S+)\s+timeout', _re.I)
# MikroTik: Bridge MAC address changed
_RE_BRIDGE_MAC    = _re.compile(
    r'"?([A-Za-z0-9_\-]+)"?\s+mac address changed to\s+(\S+)', _re.I)
# MikroTik: interface enabled/disabled via winbox (/interface set etherX disabled=yes|no)
_RE_IF_MT_CFG     = _re.compile(
    r'/interface(?:\s+ethernet)?\s+set\s+([A-Za-z0-9_\-]+)\s+disabled=(yes|no)', _re.I)

# ── Додаткові шаблони ─────────────────────────────────────────────────────
# PPP/PPPoE/L2TP тунелі (MikroTik)
_RE_PPP           = _re.compile(
    r'(pppoe-\S+|l2tp-\S+|pptp-\S+|ovpn-\S+|sstp-\S+)'
    r'\s*:?\s*(connected|disconnected|terminated|connecting\.+)', _re.I)
# Wireless клієнти (MikroTik)
_RE_WLAN_EV       = _re.compile(
    r'(\w+)\s*:\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s+(connected|disconnected)', _re.I)
# IPSec (MikroTik + Cisco)
_RE_IPSEC         = _re.compile(
    r'(?:ipsec\s+(?:peer|tunnel)|%CRYPTO[^:]*)\s+(\S+)[^:]*'
    r'(?:established|disconnected|terminated|deleted|up|down)', _re.I)
# HSRP стан (Cisco)
_RE_HSRP          = _re.compile(
    r'(\S+)\s+Grp\s+(\d+)\s+state\s+\S+\s*->\s*(\S+)', _re.I)
# STP port state (Cisco)
_RE_STP           = _re.compile(
    r'port\s+(\S+)\s+in\s+vlan\s+(\d+)\s+is\s+now\s+(\S+)', _re.I)
# BGP peer (MikroTik specific + Cisco improved)
_RE_BGP_PEER      = _re.compile(
    r'(?:bgp[- ]peer|neighbor)\s+(\S+)\s*:?\s*'
    r'(established|disconnected|down|up|ceased|idle|reset|changed)', _re.I)
# DNS збої
_RE_DNS_FAIL      = _re.compile(
    r'(?:dns\s+server\s+failure|done query.*(?:timeout|nxdomain|servfail))', _re.I)
# ARP / IP конфлікти
_RE_ARP_CONF      = _re.compile(
    r'(?:duplicate\s+ip|arp\s+conflict|ip\s+conflict|gratuitous\s+arp\s+from)', _re.I)
# DHCP pool повний (MikroTik + Cisco)
_RE_DHCP_POOL     = _re.compile(
    r'(?:pool\s+\S+\s+(?:exhausted|full)|no\s+free\s+lease|dhcp.*no\s+address)', _re.I)


def _fmt_ts(ts) -> str: return ts.strftime("%Y-%m-%d %H:%M:%S")
def _fmt_t(ts)  -> str: return ts.strftime("%H:%M:%S")


def _latest(r: LogRecord):
    """
    Час останнього появлення події. Після агрегації r.timestamp — це час
    ПЕРШОГО входження, а останнє лежить у r.last_seen (None якщо count=1).
    Brief Info скрізь показує «коли востаннє», тому використовуємо саме це.
    """
    return r.last_seen or r.timestamp


def _extract_brief(recs: list[LogRecord]) -> list[tuple[str, str]]:
    """
    Витягує з записів максимум корисної оперативної інформації.
    Повертає список пар (мітка, значення) для відображення у Brief Info.
    """
    items: list[tuple[str, str]] = []

    # ── Перезапуск ────────────────────────────────────────────────
    reboots = [r for r in recs if
               any(w in r.message.lower() for w in ("reboot", "reload", "restart"))]
    if reboots:
        last = reboots[-1]
        items.append(("Reboot",
                       f"{_fmt_ts(_latest(last))}  —  {last.message[:80]}"))

    # ── Інтерфейси: стан лінку, DHCP-клієнт, bridge ──────────────
    iface_link:  dict[str, tuple[str, datetime]] = {}   # name → (up|down, ts)
    iface_dhcpc: dict[str, tuple[str, datetime]] = {}   # name → (state_str, ts)
    bridge_ev:   list[tuple[str, str, datetime]] = []   # (bridge_name, mac, ts)

    for r in recs:
        ts_last = _latest(r)
        # Cisco: physical link change
        m = _RE_IF_CISCO.search(r.message)
        if m:
            iface_link[m.group(1)] = (m.group(2).lower(), ts_last)
        # Cisco: line-protocol state (не перезаписуємо фізичний стан)
        m = _RE_IF_CISCO_PROTO.search(r.message)
        if m:
            iface_link.setdefault(m.group(1), (m.group(2).lower(), ts_last))
        # MikroTik: link up/down
        # CHR: category="interface", msg="lo link up"
        # RB:  category="system",    msg="interface ether2 link down"
        if r.category in ("interface", "system"):
            m = _RE_IF_MT.search(r.message)
            if m:
                iface_link[m.group(1)] = (m.group(2).lower(), ts_last)
        # MikroTik: /interface set etherX disabled=yes|no  (winbox/config change)
        for mi in _RE_IF_MT_CFG.finditer(r.message):
            iname = mi.group(1)
            state = "down" if mi.group(2).lower() == "yes" else "up"
            iface_link[iname] = (state, ts_last)
        # MikroTik: DHCP-client на інтерфейсі
        if r.category == "dhcp":
            m_b = _RE_DHCPC_BOUND.search(r.message)
            if m_b:
                iface_dhcpc[m_b.group(1)] = (
                    f"lease  {m_b.group(2)}", ts_last)
            else:
                m_to = _RE_DHCPC_TIMEOUT.search(r.message)
                if m_to:
                    nm = m_to.group(1)
                    if "lease" not in iface_dhcpc.get(nm, ("",))[0]:
                        iface_dhcpc[nm] = ("timeout", ts_last)
                else:
                    m_dc = _RE_DHCPC_DISC.search(r.message)
                    if m_dc:
                        nm = m_dc.group(1)
                        if "lease" not in iface_dhcpc.get(nm, ("",))[0]:
                            iface_dhcpc[nm] = (
                                "no lease  (discover, no offer)", ts_last)
        # MikroTik: bridge — зміна MAC-адреси
        if r.category == "bridge":
            m = _RE_BRIDGE_MAC.search(r.message)
            if m:
                bridge_ev.append((m.group(1), m.group(2), ts_last, r.count))

    for name in sorted(set(iface_link) | set(iface_dhcpc)):
        parts = []
        if name in iface_link:
            st, ts = iface_link[name]
            parts.append(f"{'UP' if st == 'up' else 'DOWN'}  [{_fmt_ts(ts)}]")
        if name in iface_dhcpc:
            ds, _ = iface_dhcpc[name]
            parts.append(f"DHCP-client: {ds}")
        items.append((f"Interface  {name}", "  -  ".join(parts)))

    # Bridge: одна строка на bridge (останній MAC + кількість змін)
    bridge_by_name: dict[str, list[tuple[str, datetime, int]]] = {}
    for bname, bmac, bts, bcnt in bridge_ev:
        bridge_by_name.setdefault(bname, []).append((bmac, bts, bcnt))
    for bname, evts in sorted(bridge_by_name.items()):
        last_mac, last_ts, _ = evts[-1]
        cnt = sum(c for _, _, c in evts)
        items.append((f'Bridge  "{bname}"',
                       f"MAC -> {last_mac}  [{_fmt_ts(last_ts)}]"
                       + (f"  ({cnt}x changes)" if cnt > 1 else "")))

    # ── Зміни конфігурації ────────────────────────────────────────
    cfg = [r for r in recs if
           "configured from" in r.message.lower() or
           "config changed"  in r.message.lower()]
    if cfg:
        last = cfg[-1]
        total = sum(r.count for r in cfg)
        items.append(("Config changes",
                       f"{total}x  last: {_fmt_t(_latest(last))}  "
                       f"{last.message[:60]}"))

    # ── OSPF ──────────────────────────────────────────────────────
    for r in recs:
        if r.category == "routing":
            m = _RE_OSPF.search(r.message)
            if m:
                nbr   = m.group(1)
                frm   = m.group(2)
                to    = m.group(3).rstrip(",")
                items.append((f"OSPF  Nbr {nbr}",
                               f"{frm} -> {to}  [{_fmt_t(_latest(r))}]"))

    # ── BGP ───────────────────────────────────────────────────────
    bgp = [r for r in recs if
           r.category == "routing" and
           ("bgp" in r.message.lower() or "notification" in r.message.lower())]
    if bgp:
        last  = bgp[-1]
        total = sum(r.count for r in bgp)
        items.append(("BGP",
                       f"{total}x  last: {_fmt_t(_latest(last))}  "
                       f"{last.message[:65]}"))

    # ── NTP (дедублікація за ключем from→to) ─────────────────────
    ntp_seen: set[str] = set()
    for r in recs:
        m = _RE_NTP.search(r.message)
        if m:
            key = f"{m.group(1)} -> {m.group(2)}"
            if key not in ntp_seen:
                ntp_seen.add(key)
                items.append(("NTP time change", key))

    # ── Успішні входи ─────────────────────────────────────────────
    auth_ok = [(r, _RE_AUTH_OK.search(r.message))
               for r in recs if _RE_AUTH_OK.search(r.message)]
    if auth_ok:
        last_r, last_m = auth_ok[-1]
        items.append(("Logins (success)",
                       f"{sum(r.count for r, _ in auth_ok)}x  "
                       f"user={last_m.group(1)}  from={last_m.group(2)}  "
                       f"via={last_m.group(3)}  [{_fmt_t(_latest(last_r))}]"))

    # ── Невдалі входи ─────────────────────────────────────────────
    auth_fail = [(r, _RE_AUTH_FAIL.search(r.message))
                 for r in recs if _RE_AUTH_FAIL.search(r.message)]
    if auth_fail:
        last_r, last_m = auth_fail[-1]
        items.append(("Logins (failed)",
                       f"{sum(r.count for r, _ in auth_fail)}x  "
                       f"user={last_m.group(1)}  from={last_m.group(2)}  "
                       f"[{_fmt_t(_latest(last_r))}]"))

    # ── Firewall блокування ───────────────────────────────────────
    fw = [r for r in recs if
          r.category == "firewall" and
          any(w in r.message.lower() for w in ("drop", "denied", "block"))]
    if fw:
        total = sum(r.count for r in fw)
        last  = fw[-1]
        items.append(("Firewall blocks",
                       f"{total}x  {last.message[:80]}"))

    # ── Firewall дозволено ────────────────────────────────────────
    fw_p = [r for r in recs if
            r.category == "firewall" and "permit" in r.message.lower()]
    if fw_p:
        items.append(("Firewall permits",
                       f"{sum(r.count for r in fw_p)}x"))

    # ── DHCP видано адрес ─────────────────────────────────────────
    dhcp = [r for r in recs if
            r.category == "dhcp" and "assigned" in r.message.lower()]
    if dhcp:
        last = dhcp[-1]
        items.append(("DHCP leases issued",
                       f"{sum(r.count for r in dhcp)}x  last: {last.message[:65]}"))

    # ── DHCP pool вичерпано ───────────────────────────────────────
    dhcp_pool = [r for r in recs if _RE_DHCP_POOL.search(r.message)]
    if dhcp_pool:
        items.append(("DHCP pool exhausted",
                       f"{sum(r.count for r in dhcp_pool)}x  {dhcp_pool[-1].message[:80]}"))

    # ── PPP / PPPoE / L2TP тунелі ────────────────────────────────
    ppp_state: dict[str, tuple[str, datetime]] = {}
    for r in recs:
        if r.category in ("ppp", "interface", "system"):
            m = _RE_PPP.search(r.message)
            if m:
                ppp_state[m.group(1)] = (m.group(2).lower(), _latest(r))
    for name, (state, ts) in sorted(ppp_state.items()):
        label = "CONNECTED" if "connect" in state and "dis" not in state else state.upper().rstrip(".")
        items.append((f"PPP/PPPoE  {name}",
                       f"{label}  [{_fmt_ts(ts)}]"))

    # ── Wireless клієнти ──────────────────────────────────────────
    wlan_conn = wlan_disc = 0
    wlan_last_r: LogRecord | None = None
    for r in recs:
        if r.category == "wireless":
            m = _RE_WLAN_EV.search(r.message)
            if m:
                if m.group(3).lower() == "connected":
                    wlan_conn += r.count
                else:
                    wlan_disc += r.count
                wlan_last_r = r
    if wlan_conn or wlan_disc:
        items.append(("Wireless clients",
                       f"connected: {wlan_conn}x  disconnected: {wlan_disc}x"
                       + (f"  [{_fmt_t(_latest(wlan_last_r))}]"
                          if wlan_last_r else "")))

    # ── IPSec ─────────────────────────────────────────────────────
    ipsec_ev: list[str] = []
    for r in recs:
        m = _RE_IPSEC.search(r.message)
        if m:
            ipsec_ev.append(f"{m.group(0)[:60]}  [{_fmt_t(_latest(r))}]")
    if ipsec_ev:
        items.append(("IPSec", ipsec_ev[-1]))

    # ── HSRP (Cisco) ──────────────────────────────────────────────
    for r in recs:
        m = _RE_HSRP.search(r.message)
        if m:
            items.append((f"HSRP  {m.group(1)} Grp{m.group(2)}",
                           f"-> {m.group(3)}  [{_fmt_t(_latest(r))}]"))

    # ── STP port state (Cisco) ────────────────────────────────────
    stp_ev: list[tuple[str, str, str, datetime, int]] = []
    for r in recs:
        m = _RE_STP.search(r.message)
        if m:
            stp_ev.append((m.group(1), m.group(2), m.group(3), _latest(r), r.count))
    if stp_ev:
        last = stp_ev[-1]
        total_stp = sum(cnt for *_, cnt in stp_ev)
        items.append(("STP",
                       f"{total_stp}x changes  last: port {last[0]} vlan {last[1]} -> {last[2]}"
                       f"  [{_fmt_t(last[3])}]"))

    # ── BGP peer (деталізовано) ───────────────────────────────────
    bgp_peers: dict[str, tuple[str, datetime]] = {}
    for r in recs:
        if r.category == "routing":
            m = _RE_BGP_PEER.search(r.message)
            if m:
                bgp_peers[m.group(1)] = (m.group(2).lower(), _latest(r))
    # fallback: загальний лічильник якщо peer-імена не розпізнані
    bgp_generic = [r for r in recs if
                   r.category == "routing" and
                   "bgp" in r.message.lower() and
                   not any(r.hostname == h for h in bgp_peers)]
    for peer, (state, ts) in sorted(bgp_peers.items()):
        items.append((f"BGP  peer {peer}",
                       f"{state.upper()}  [{_fmt_t(ts)}]"))
    if not bgp_peers and bgp_generic:
        last = bgp_generic[-1]
        items.append(("BGP",
                       f"{sum(r.count for r in bgp_generic)}x  "
                       f"last: {_fmt_t(_latest(last))}  {last.message[:65]}"))

    # ── DNS збої ──────────────────────────────────────────────────
    dns_fail = [r for r in recs if _RE_DNS_FAIL.search(r.message)]
    if dns_fail:
        total = sum(r.count for r in dns_fail)
        items.append(("DNS failures", f"{total}x"))

    # ── ARP / IP конфлікти ────────────────────────────────────────
    arp = [r for r in recs if _RE_ARP_CONF.search(r.message)]
    if arp:
        items.append(("ARP/IP conflict",
                       f"{sum(r.count for r in arp)}x  {arp[-1].message[:80]}"))

    if not items:
        items.append(("(no recognized events)",
                       "No known patterns found in logs"))

    return items


# ── Лист "Зведення" ───────────────────────────────────────────────────────

def _write_summary(wb, records: list[LogRecord],
                   brief_records: list[LogRecord] | None = None):
    """
    Лист «Зведення»:
      • верхня таблиця (счасет severity по хостах) — за `records` (post-2c);
      • Brief Info — за `brief_records` (survivors 2a+2b, БЕЗ user-фільтра).
        Якщо brief_records не передано — fallback на records.
    """
    from openpyxl.styles import PatternFill, Font, Alignment
    import openpyxl.utils as xu

    ws = wb.create_sheet("Summary", 0)

    # ── Частина 1: зведена таблиця ────────────────────────────────
    sev_labels = [f"{s}: {lbl}" for s, lbl, _, _ in _SEV_COLS]
    headers = (["Host", "Type", "Total"]
               + sev_labels
               + ["First event", "Last event"])
    n_cols = len(headers)

    ws.append(headers)
    for i, cell in enumerate(ws[1], start=1):
        if i <= 3 or i > 3 + len(_SEV_COLS):
            _cell_style(cell, bold=True, bg=_CLR["summary_hdr"],
                        fg=_CLR["white"], align="center")
        else:
            _, _, hdr_clr, _ = _SEV_COLS[i - 4]
            _cell_style(cell, bold=True, bg=hdr_clr,
                        fg=_CLR["white"], align="center")
    ws.row_dimensions[1].height = 20

    by_host: dict[str, list[LogRecord]] = {}
    for r in records:
        by_host.setdefault(r.hostname, []).append(r)

    for host, recs in sorted(by_host.items()):
        total_events = sum(r.count for r in recs)
        sev_counts = [sum(r.count for r in recs if r.severity == s)
                      for s, _, _, _ in _SEV_COLS]
        # «перша» — найраніший r.timestamp, «остання» — найпізніший r.last_seen або r.timestamp
        first_ts = min(r.timestamp for r in recs)
        last_ts  = max(_latest(r)  for r in recs)
        ws.append([
            host, recs[0].device_type, total_events,
            *sev_counts,
            first_ts.strftime("%Y-%m-%d %H:%M:%S"),
            last_ts.strftime("%Y-%m-%d %H:%M:%S"),
        ])
        idx = ws.max_row
        for col_i, (_, _, _, bg_clr) in enumerate(_SEV_COLS, start=4):
            val = ws.cell(idx, col_i).value
            if val and val > 0:
                ws.cell(idx, col_i).fill = PatternFill("solid", fgColor=bg_clr)

    # ширина колонок таблиці
    widths_top = [28, 12, 12] + [10] * len(_SEV_COLS) + [20, 20]
    for i, w in enumerate(widths_top, start=1):
        ws.column_dimensions[xu.get_column_letter(i)].width = w

    ws.freeze_panes = "A2"

    # ── Частина 2: Brief Info ─────────────────────────────────────
    # Brief формується з brief_records (survivors 2a+2b, НЕЗАЛЕЖНО від 2c).
    # Це показує реальний стан мережі (link up/down, OSPF adj, login, NTP),
    # навіть якщо користувач звузив severity-фільтр і events-таблиця порожня.
    brief_source = brief_records if brief_records else records
    brief_by_host: dict[str, list[LogRecord]] = {}
    for r in brief_source:
        brief_by_host.setdefault(r.hostname, []).append(r)

    ws.append([])   # порожній рядок-відступ

    # заголовок секції
    ws.append(["BRIEF INFO"])
    sec_row = ws.max_row
    ws.merge_cells(start_row=sec_row, start_column=1,
                   end_row=sec_row, end_column=n_cols)
    sec_cell = ws.cell(sec_row, 1)
    sec_cell.value     = "BRIEF INFO"
    sec_cell.font      = Font(bold=True, color="1E40AF", size=11)
    sec_cell.alignment = Alignment(horizontal="center", vertical="center")
    sec_cell.fill      = PatternFill("solid", fgColor="EFF6FF")
    ws.row_dimensions[sec_row].height = 22

    for host, recs in sorted(brief_by_host.items()):
        ws.append([])   # відступ перед пристроєм

        # заголовок пристрою
        dev_type = recs[0].device_type.capitalize()
        total_ev = sum(r.count for r in recs)
        ws.append([f"  {host}  [{dev_type}]  —  {total_ev} events"])
        hdr_row = ws.max_row
        ws.merge_cells(start_row=hdr_row, start_column=1,
                       end_row=hdr_row, end_column=n_cols)
        _cell_style(ws.cell(hdr_row, 1), bold=True,
                    bg=_CLR["summary_hdr"], fg=_CLR["white"], size=11)
        ws.row_dimensions[hdr_row].height = 20

        # рядки brief info
        for label, value in _extract_brief(recs):
            ws.append([label, value])
            ri = ws.max_row

            is_iface  = label.startswith("Interface")
            is_bridge = label.startswith("Bridge")

            if is_iface:
                lbl_bg = "FEFCE8"           # бліде жовте — мітка інтерфейсу
                lbl_fg = "713F12"
                vu = value.upper()
                has_down     = "DOWN"     in vu
                has_up       = "UP"       in vu and not has_down
                has_no_lease = "NO LEASE" in vu or "TIMEOUT" in vu
                has_lease    = "LEASE " in value.lower() and "no lease" not in value.lower()
                if has_down:
                    val_bg, val_fg = "FEE2E2", "991B1B"   # червоний — DOWN
                elif has_no_lease:
                    val_bg, val_fg = "FEF3C7", "92400E"   # янтарний — DHCP без адреси
                elif has_up or has_lease:
                    val_bg, val_fg = "DCFCE7", "166534"   # зелений — UP / lease
                else:
                    val_bg, val_fg = "FEFCE8", "334155"   # нейтральне жовте
            elif is_bridge:
                lbl_bg, lbl_fg = "EFF6FF", "1E3A8A"      # блакитне — bridge
                val_bg, val_fg = "EFF6FF", "1E3A8A"
            else:
                lbl_bg, lbl_fg = _CLR["info_bg"], "334155"
                val_bg, val_fg = "FFFFFF",         "0F172A"

            _cell_style(ws.cell(ri, 1), bold=True,
                        bg=lbl_bg, fg=lbl_fg)
            ws.merge_cells(start_row=ri, start_column=2,
                           end_row=ri, end_column=n_cols)
            _cell_style(ws.cell(ri, 2), bg=val_bg,
                        fg=val_fg, wrap=True)
            ws.row_dimensions[ri].height = 18

    # ширина колонки мітки (col A) — залишається з таблиці
    ws.column_dimensions["A"].width = 28


# ── Інфо-блок пристрою ────────────────────────────────────────────────────

def _write_device_block(ws, host: str, recs: list[LogRecord], start_row: int) -> int:
    """Записує інфо-блок і повертає наступний вільний рядок."""
    from openpyxl.styles import PatternFill
    import openpyxl.utils as xu

    errors   = sum(r.count for r in recs if r.severity <= 3)
    warnings = sum(r.count for r in recs if r.severity == 4)
    first_ts = min(r.timestamp for r in recs)
    last_ts  = max(_latest(r)  for r in recs)
    cats_raw: dict[str, int] = {}
    for r in recs:
        cats_raw[r.category] = cats_raw.get(r.category, 0) + r.count
    cats = Counter(cats_raw)

    bg = PatternFill("solid", fgColor=_CLR["info_bg"])

    def info_row(label: str, value):
        ws.cell(start_row + info_row.offset, 1, label)
        ws.cell(start_row + info_row.offset, 2, str(value))
        for c in [ws.cell(start_row + info_row.offset, 1),
                  ws.cell(start_row + info_row.offset, 2)]:
            c.fill = bg
        _cell_style(ws.cell(start_row + info_row.offset, 1),
                    bold=True, bg=_CLR["info_bg"], fg="334155")
        _cell_style(ws.cell(start_row + info_row.offset, 2),
                    bg=_CLR["info_bg"], fg="0F172A")
        info_row.offset += 1

    info_row.offset = 0

    info_row("Host",         host)
    info_row("Type",         recs[0].device_type.capitalize())
    info_row("Total events", sum(r.count for r in recs))
    info_row("Errors (<=3)", errors)
    info_row("Warnings",     warnings)
    info_row("First event",  first_ts.strftime("%Y-%m-%d %H:%M:%S"))
    info_row("Last event",   last_ts.strftime("%Y-%m-%d %H:%M:%S"))
    info_row("Categories",
             "  ".join(f"{k}: {v}" for k, v in cats.most_common()))

    # ширина інфо-колонок
    ws.column_dimensions[xu.get_column_letter(1)].width = 18
    ws.column_dimensions[xu.get_column_letter(2)].width = 60

    return start_row + info_row.offset + 1   # +1 порожній рядок між блоком і таблицею


# ── Таблиця подій ─────────────────────────────────────────────────────────

def _write_events_table(ws, records: list[LogRecord], start_row: int):
    from openpyxl.styles import PatternFill
    import openpyxl.utils as xu

    headers = [col[1] for col in _COLUMNS]

    # заголовок таблиці
    for col_i, h in enumerate(headers, start=1):
        cell = ws.cell(start_row, col_i, h)
        _cell_style(cell, bold=True, bg=_CLR["header_bg"],
                    fg=_CLR["white"], align="center")

    # рядки даних
    data_rows = [_row(r) for r in records]
    sev_list  = [r.severity for r in records]

    for row_offset, (data, sev) in enumerate(zip(data_rows, sev_list), start=1):
        row_idx = start_row + row_offset
        for col_i, val in enumerate(data, start=1):
            cell = ws.cell(row_idx, col_i, val)
            cell.alignment = __import__("openpyxl").styles.Alignment(vertical="center")

        # підсвітка рядку за severity
        if sev <= 4:
            fill = PatternFill("solid", fgColor=_CLR[f"sev{sev}"])
            for col_i in range(1, len(headers) + 1):
                ws.cell(row_idx, col_i).fill = fill

    # ширина колонок таблиці (10 базових + 7 нормалізованих)
    widths = [20, 18, 10, 6, 10, 14, 14, 6, 20, 80,
              15, 15, 7, 7, 7, 12, 8]
    for i, w in enumerate(widths, start=1):
        ws.column_dimensions[xu.get_column_letter(i)].width = w

    ws.freeze_panes = ws.cell(start_row + 1, 1).coordinate


# ── XLSX export ───────────────────────────────────────────────────────────

def _write_stats_sheet(wb, stats: ParseStats,
                        records: list[LogRecord] | None = None):
    """
    Лист «Статистика» — pipeline-метрики для всіх 5 стадій:
      1. Прочитано рядків
      2. Розпарсено / не розпарсено
      3. Після фільтрації  (severity / category / substring)
      4. Після агрегації   (злиття дублікатів у часовому вікні)
    + список пропущених файлів і перші N зразків нерозпізнаних рядків.
    """
    from openpyxl.styles import PatternFill
    import openpyxl.utils as xu

    ws = wb.create_sheet("Statistics")

    # ── Заголовок ────────────────────────────────────────────────
    ws.append(["Offline analysis pipeline"])
    _cell_style(ws.cell(1, 1), bold=True, bg=_CLR["summary_hdr"],
                fg=_CLR["white"], size=12)
    ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=4)
    ws.row_dimensions[1].height = 22

    # ── Pipeline таблиця ─────────────────────────────────────────
    ws.append([])
    ws.append(["#", "Stage", "Count", "Δ"])
    for c in ws[ws.max_row]:
        _cell_style(c, bold=True, bg=_CLR["header_bg"],
                    fg=_CLR["white"], align="center")

    # вираховуємо різниці між стадіями
    prefiltered      = stats.prefiltered_count
    # skipped (порожні/коментарі) — те, що лишилось після parsed/unparsed/prefilter
    skipped_lines    = (stats.total_lines - stats.parsed_count
                        - stats.unparsed_count - prefiltered)
    noise_dropped    = stats.noise_dropped
    routine_dropped  = stats.routine_dropped
    after_routine    = stats.after_noise_filter_count - routine_dropped
    user_filtered    = (after_routine - stats.after_filter_count
                        if stats.after_filter_count else 0)
    aggregated_out   = (stats.after_filter_count - stats.after_aggregate_count
                        if stats.after_aggregate_count else 0)

    rows = [
        (1, "Lines read",
         stats.total_lines,    ""),
        (2, "Pre-filter by PRI severity (before parse)",
         prefiltered,
         f"-{prefiltered}"     if prefiltered     else ""),
        (3, "Skipped (blank / comments)",
         skipped_lines,        ""),
        (4, "Unparsed",
         stats.unparsed_count, ""),
        (5, "Parsed to LogRecord",
         stats.parsed_count,
         f"-{stats.unparsed_count}" if stats.unparsed_count else ""),
        (6, "After protocol noise drop (DHCP packet-trace)",
         stats.after_noise_filter_count,
         f"-{noise_dropped}"   if noise_dropped   else ""),
        (7, "After artificial ignorance (routine drops)",
         after_routine,
         f"-{routine_dropped}" if routine_dropped else ""),
        (8, "After user filter (severity / category)",
         stats.after_filter_count,
         f"-{user_filtered}"   if user_filtered   else ""),
        (9, "After aggregation (duplicates merged)",
         stats.after_aggregate_count,
         f"-{aggregated_out}"  if aggregated_out  else ""),
    ]
    for stage, desc, count, delta in rows:
        ws.append([stage, desc, count, delta])
        ri = ws.max_row
        _cell_style(ws.cell(ri, 1), bold=True, bg=_CLR["info_bg"],
                    fg="334155", align="center")
        _cell_style(ws.cell(ri, 2), bg="FFFFFF", fg="0F172A")
        _cell_style(ws.cell(ri, 3), bg="FFFFFF", fg="0F172A", align="center")
        _cell_style(ws.cell(ri, 4), bg="FFFFFF", fg="DC2626", align="center")

    # підсвітка нерозпізнаних (рядок 5 у таблиці = "Не розпізнано")
    if stats.unparsed_count > 0:
        ws.cell(5, 3).fill = PatternFill("solid", fgColor="FEF3C7")  # янтарний

    # ── Розбивка pre-filter (PRI gate) ──────────────────────────
    if stats.prefilter_breakdown:
        ws.append([])
        ws.append([f"Pre-filter breakdown "
                   f"({stats.prefiltered_count} lines skipped before parsing)"])
        hdr = ws.max_row
        _cell_style(ws.cell(hdr, 1), bold=True, bg=_CLR["summary_hdr"],
                    fg=_CLR["white"])
        ws.merge_cells(start_row=hdr, start_column=1, end_row=hdr, end_column=4)

        ws.append(["#", "Severity", "Count", "% of pre-filter"])
        for c in ws[ws.max_row]:
            _cell_style(c, bold=True, bg=_CLR["header_bg"],
                        fg=_CLR["white"], align="center")

        sorted_pf = sorted(stats.prefilter_breakdown.items(), key=lambda kv: -kv[1])
        for i, (name, cnt) in enumerate(sorted_pf, start=1):
            pct = (cnt / stats.prefiltered_count * 100) if stats.prefiltered_count else 0
            ws.append([i, name, cnt, f"{pct:.1f}%"])
            ri = ws.max_row
            _cell_style(ws.cell(ri, 1), bold=True, bg=_CLR["info_bg"],
                        fg="334155", align="center")
            _cell_style(ws.cell(ri, 2), bg="FFFFFF", fg="0F172A")
            _cell_style(ws.cell(ri, 3), bg="FFFFFF", fg="0F172A", align="center")
            _cell_style(ws.cell(ri, 4), bg="FFFFFF", fg="64748B", align="center")

    # ── Розбивка протокольного шуму ──────────────────────────────
    if stats.noise_breakdown:
        ws.append([])
        ws.append([f"Protocol noise breakdown "
                   f"({stats.noise_dropped} lines dropped)"])
        hdr = ws.max_row
        _cell_style(ws.cell(hdr, 1), bold=True, bg=_CLR["summary_hdr"],
                    fg=_CLR["white"])
        ws.merge_cells(start_row=hdr, start_column=1, end_row=hdr, end_column=4)

        ws.append(["#", "Type", "Count", "% of noise"])
        for c in ws[ws.max_row]:
            _cell_style(c, bold=True, bg=_CLR["header_bg"],
                        fg=_CLR["white"], align="center")

        # сортуємо за к-стю спадаюче для зручності читання
        sorted_breakdown = sorted(stats.noise_breakdown.items(),
                                   key=lambda kv: -kv[1])
        for i, (name, cnt) in enumerate(sorted_breakdown, start=1):
            pct = (cnt / stats.noise_dropped * 100) if stats.noise_dropped else 0
            ws.append([i, name, cnt, f"{pct:.1f}%"])
            ri = ws.max_row
            _cell_style(ws.cell(ri, 1), bold=True, bg=_CLR["info_bg"],
                        fg="334155", align="center")
            _cell_style(ws.cell(ri, 2), bg="FFFFFF", fg="0F172A")
            _cell_style(ws.cell(ri, 3), bg="FFFFFF", fg="0F172A", align="center")
            _cell_style(ws.cell(ri, 4), bg="FFFFFF", fg="64748B", align="center")

    # ── Розбивка штучного ігнорування (рутинна балаканина) ───────
    if stats.routine_breakdown:
        ws.append([])
        ws.append([f"Artificial ignorance breakdown "
                   f"({stats.routine_dropped} lines dropped)"])
        hdr = ws.max_row
        _cell_style(ws.cell(hdr, 1), bold=True, bg=_CLR["summary_hdr"],
                    fg=_CLR["white"])
        ws.merge_cells(start_row=hdr, start_column=1, end_row=hdr, end_column=4)

        ws.append(["#", "Routine pattern", "Count", "% of routine"])
        for c in ws[ws.max_row]:
            _cell_style(c, bold=True, bg=_CLR["header_bg"],
                        fg=_CLR["white"], align="center")

        sorted_routine = sorted(stats.routine_breakdown.items(),
                                 key=lambda kv: -kv[1])
        for i, (name, cnt) in enumerate(sorted_routine, start=1):
            pct = (cnt / stats.routine_dropped * 100) if stats.routine_dropped else 0
            ws.append([i, name, cnt, f"{pct:.1f}%"])
            ri = ws.max_row
            _cell_style(ws.cell(ri, 1), bold=True, bg=_CLR["info_bg"],
                        fg="334155", align="center")
            _cell_style(ws.cell(ri, 2), bg="FFFFFF", fg="0F172A")
            _cell_style(ws.cell(ri, 3), bg="FFFFFF", fg="0F172A", align="center")
            _cell_style(ws.cell(ri, 4), bg="FFFFFF", fg="64748B", align="center")

    # ── Розбивка фільтрації (severity / категорії / підрядки) ────
    if stats.filter_breakdown:
        total_filt = sum(stats.filter_breakdown.values())
        ws.append([])
        ws.append([f"User filter breakdown ({total_filt} lines dropped)"])
        hdr = ws.max_row
        _cell_style(ws.cell(hdr, 1), bold=True, bg=_CLR["summary_hdr"],
                    fg=_CLR["white"])
        ws.merge_cells(start_row=hdr, start_column=1, end_row=hdr, end_column=4)

        ws.append(["#", "Reason", "Count", "% of filter"])
        for c in ws[ws.max_row]:
            _cell_style(c, bold=True, bg=_CLR["header_bg"],
                        fg=_CLR["white"], align="center")

        sorted_f = sorted(stats.filter_breakdown.items(), key=lambda kv: -kv[1])
        for i, (reason, cnt) in enumerate(sorted_f, start=1):
            pct = cnt / total_filt * 100 if total_filt else 0
            ws.append([i, reason, cnt, f"{pct:.1f}%"])
            ri = ws.max_row
            _cell_style(ws.cell(ri, 1), bold=True, bg=_CLR["info_bg"],
                        fg="334155", align="center")
            _cell_style(ws.cell(ri, 2), bg="FFFFFF", fg="0F172A")
            _cell_style(ws.cell(ri, 3), bg="FFFFFF", fg="0F172A", align="center")
            _cell_style(ws.cell(ri, 4), bg="FFFFFF", fg="64748B", align="center")

    # ── Топ агрегованих повідомлень (що саме «зʼїла» агрегація) ──
    if records is not None:
        top_agg = sorted([r for r in records if r.count > 1],
                          key=lambda r: -r.count)[:15]
        if top_agg:
            agg_total = sum(r.count for r in top_agg)
            ws.append([])
            ws.append([f"Top {len(top_agg)} aggregated messages "
                       f"({agg_total} events into {len(top_agg)} rows)"])
            hdr = ws.max_row
            _cell_style(ws.cell(hdr, 1), bold=True, bg=_CLR["summary_hdr"],
                        fg=_CLR["white"])
            ws.merge_cells(start_row=hdr, start_column=1, end_row=hdr, end_column=4)

            ws.append(["#", "Count", "Host / Category", "Message"])
            for c in ws[ws.max_row]:
                _cell_style(c, bold=True, bg=_CLR["header_bg"],
                            fg=_CLR["white"], align="center")

            for i, r in enumerate(top_agg, start=1):
                host_cat = f"{r.hostname}  /  {r.category}"
                ws.append([i, r.count, host_cat, r.message[:100]])
                ri = ws.max_row
                _cell_style(ws.cell(ri, 1), bold=True, bg=_CLR["info_bg"],
                            fg="334155", align="center")
                _cell_style(ws.cell(ri, 2), bold=True, bg="FEF3C7",
                            fg="92400E", align="center")
                _cell_style(ws.cell(ri, 3), bg="FFFFFF", fg="0F172A")
                _cell_style(ws.cell(ri, 4), bg="FFFFFF", fg="334155")

    # ── Пропущені файли ──────────────────────────────────────────
    if stats.skipped_files:
        ws.append([])
        ws.append([f"Skipped files: {len(stats.skipped_files)}"])
        hdr = ws.max_row
        _cell_style(ws.cell(hdr, 1), bold=True, bg=_CLR["summary_hdr"],
                    fg=_CLR["white"])
        ws.merge_cells(start_row=hdr, start_column=1, end_row=hdr, end_column=4)

        ws.append(["File", "Reason"])
        for c in ws[ws.max_row][:2]:
            _cell_style(c, bold=True, bg=_CLR["header_bg"],
                        fg=_CLR["white"], align="center")
        for fp, reason in stats.skipped_files:
            ws.append([fp, reason])
            ws.cell(ws.max_row, 1).fill = PatternFill("solid", fgColor="FEE2E2")

    # ── Зразки нерозпізнаних рядків ──────────────────────────────
    if stats.unparsed_samples:
        ws.append([])
        ws.append([f"Unparsed samples ({len(stats.unparsed_samples)} of "
                   f"{stats.unparsed_count})"])
        hdr = ws.max_row
        _cell_style(ws.cell(hdr, 1), bold=True, bg=_CLR["summary_hdr"],
                    fg=_CLR["white"])
        ws.merge_cells(start_row=hdr, start_column=1, end_row=hdr, end_column=4)

        ws.append(["File", "Line", "Content"])
        for c in ws[ws.max_row][:3]:
            _cell_style(c, bold=True, bg=_CLR["header_bg"],
                        fg=_CLR["white"], align="center")

        for fp, line_no, content in stats.unparsed_samples:
            ws.append([os.path.basename(fp), line_no, content])

    # ── Ширина колонок ───────────────────────────────────────────
    ws.column_dimensions[xu.get_column_letter(1)].width = 5
    ws.column_dimensions[xu.get_column_letter(2)].width = 42
    ws.column_dimensions[xu.get_column_letter(3)].width = 14
    ws.column_dimensions[xu.get_column_letter(4)].width = 100


def export_xlsx(records: list[LogRecord], path: str, split: bool = False,
                stats: ParseStats | None = None):
    import openpyxl
    wb = openpyxl.Workbook()
    wb.remove(wb.active)

    # Brief Info — з brief_records (pre-2c survivors). Якщо їх немає
    # (наприклад, online snapshot не наповнює це поле) — fallback на records.
    brief_records = getattr(stats, "brief_records", None) if stats else None
    _write_summary(wb, records, brief_records=brief_records)

    if split:
        by_host: dict[str, list[LogRecord]] = {}
        for r in records:
            by_host.setdefault(r.hostname, []).append(r)
        for host, recs in sorted(by_host.items()):
            ws = wb.create_sheet(host[:31])
            next_row = _write_device_block(ws, host, recs, start_row=1)
            _write_events_table(ws, recs, start_row=next_row)
    else:
        ws = wb.create_sheet("All events")
        _write_events_table(ws, records, start_row=1)

    if stats is not None:
        _write_stats_sheet(wb, stats, records=records)

    wb.save(path)


# ── JSON ──────────────────────────────────────────────────────────────────

def _write_stats_companion(path: str, stats: ParseStats,
                             records: list[LogRecord] | None = None):
    """
    Зберігає текстовий companion-файл «<base>_stats.txt» з pipeline-
    статистикою + списком нерозпізнаних рядків. Використовується для
    JSON/CSV, де незручно вбудовувати метадані безпосередньо у звіт.
    """
    base = Path(path)
    companion = base.parent / f"{base.stem}_stats.txt"

    prefiltered     = stats.prefiltered_count
    skipped_lines   = (stats.total_lines - stats.parsed_count
                       - stats.unparsed_count - prefiltered)
    noise_dropped   = stats.noise_dropped
    routine_dropped = stats.routine_dropped
    after_routine   = stats.after_noise_filter_count - routine_dropped
    user_filtered   = (after_routine - stats.after_filter_count
                       if stats.after_filter_count else 0)
    aggregated_out  = (stats.after_filter_count - stats.after_aggregate_count
                       if stats.after_aggregate_count else 0)

    with open(companion, "w", encoding="utf-8") as fh:
        fh.write("# Offline analysis pipeline\n")
        fh.write("#\n")
        fh.write("#  #  | Stage                                        | Count\n")
        fh.write("# ----+----------------------------------------------+----------\n")
        fh.write(f"#   1 | Lines read                                   | {stats.total_lines}\n")
        fh.write(f"#   2 | Pre-filter by PRI severity  (-{prefiltered:>5})     | {prefiltered}\n")
        fh.write(f"#   3 | Skipped (blank / comments)                   | {skipped_lines}\n")
        fh.write(f"#   4 | Unparsed                                     | {stats.unparsed_count}\n")
        fh.write(f"#   5 | Parsed to LogRecord                          | {stats.parsed_count}\n")
        fh.write(f"#   6 | After DHCP packet-trace      (-{noise_dropped:>5})    | {stats.after_noise_filter_count}\n")
        fh.write(f"#   7 | After artificial ignorance   (-{routine_dropped:>5})    | {after_routine}\n")
        fh.write(f"#   8 | After user filter (-{user_filtered:>5})              | {stats.after_filter_count}\n")
        fh.write(f"#   9 | After aggregation (-{aggregated_out:>5})              | {stats.after_aggregate_count}\n")
        fh.write("\n")

        # ── Розбивка pre-filter (PRI gate) ───────────────────────
        if stats.prefilter_breakdown:
            fh.write(f"# Pre-filter PRI breakdown ({prefiltered} lines skipped before parsing)\n")
            sorted_pf = sorted(stats.prefilter_breakdown.items(), key=lambda kv: -kv[1])
            for name, cnt in sorted_pf:
                pct = cnt / prefiltered * 100 if prefiltered else 0
                fh.write(f"  {cnt:>6}  ({pct:>5.1f}%)  {name}\n")
            fh.write("\n")

        # ── Розбивка протокольного шуму ──────────────────────────
        if stats.noise_breakdown:
            fh.write(f"# DHCP packet-trace noise breakdown ({noise_dropped} lines)\n")
            sorted_b = sorted(stats.noise_breakdown.items(), key=lambda kv: -kv[1])
            for name, cnt in sorted_b:
                pct = cnt / noise_dropped * 100 if noise_dropped else 0
                fh.write(f"  {cnt:>6}  ({pct:>5.1f}%)  {name}\n")
            fh.write("\n")

        # ── Розбивка штучного ігнорування ────────────────────────
        if stats.routine_breakdown:
            fh.write(f"# Artificial ignorance breakdown ({routine_dropped} lines)\n")
            sorted_r = sorted(stats.routine_breakdown.items(), key=lambda kv: -kv[1])
            for name, cnt in sorted_r:
                pct = cnt / routine_dropped * 100 if routine_dropped else 0
                fh.write(f"  {cnt:>6}  ({pct:>5.1f}%)  {name}\n")
            fh.write("\n")

        # ── Розбивка фільтрації ──────────────────────────────────
        if stats.filter_breakdown:
            total_f = sum(stats.filter_breakdown.values())
            fh.write(f"# User filter breakdown ({total_f} lines)\n")
            sorted_f = sorted(stats.filter_breakdown.items(), key=lambda kv: -kv[1])
            for reason, cnt in sorted_f:
                pct = cnt / total_f * 100 if total_f else 0
                fh.write(f"  {cnt:>6}  ({pct:>5.1f}%)  {reason}\n")
            fh.write("\n")

        # ── Топ агрегованих ──────────────────────────────────────
        if records is not None:
            top_agg = sorted([r for r in records if r.count > 1],
                              key=lambda r: -r.count)[:15]
            if top_agg:
                fh.write(f"# Top {len(top_agg)} aggregated messages\n")
                for r in top_agg:
                    fh.write(f"  x{r.count:<4}  {r.hostname[:20]:20}  "
                             f"{r.category[:12]:12}  {r.message[:80]}\n")
                fh.write("\n")

        if stats.skipped_files:
            fh.write(f"# Skipped files ({len(stats.skipped_files)})\n")
            for fp, reason in stats.skipped_files:
                fh.write(f"  {fp}\n    reason: {reason}\n")
            fh.write("\n")

        if stats.unparsed_samples:
            fh.write(f"# Unparsed samples ({len(stats.unparsed_samples)} of "
                     f"{stats.unparsed_count})\n")
            for fp, line_no, content in stats.unparsed_samples:
                fh.write(f"  [{os.path.basename(fp)}:{line_no}]  {content}\n")


def export_json(records: list[LogRecord], path: str, split: bool = False):
    def to_dict(rec: LogRecord) -> dict:
        d = {
            "timestamp":     rec.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "hostname":      rec.hostname,
            "device_type":   rec.device_type,
            "severity":      rec.severity,
            "severity_name": rec.severity_name,
            "facility":      rec.facility,
            "category":      rec.category,
            "tags":          rec.tags,
            "message":       rec.message,
            # ── Поля агрегації ─────────────────────────────────
            "count":         rec.count,
            "first_seen":    rec.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "last_seen":     (rec.last_seen.strftime("%Y-%m-%d %H:%M:%S")
                              if rec.last_seen is not None else None),
        }
        # ── Нормалізовані типізовані поля (нормалізовано раз у parse_line) ──
        if rec.fields:
            d["normalized"] = rec.fields
        return d

    if not split:
        data = [to_dict(r) for r in records]
    else:
        data: dict = {}
        for r in records:
            data.setdefault(r.hostname, []).append(to_dict(r))

    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)


# ── CSV ───────────────────────────────────────────────────────────────────

def export_csv(records: list[LogRecord], path: str, split: bool = False):
    headers = [col[1] for col in _COLUMNS]

    if not split:
        with open(path, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(headers)
            for rec in records:
                w.writerow(_row(rec))
    else:
        base = Path(path)
        by_host: dict[str, list[LogRecord]] = {}
        for rec in records:
            by_host.setdefault(rec.hostname, []).append(rec)
        for host, recs in by_host.items():
            out = base.parent / f"{base.stem}_{host}{base.suffix}"
            with open(out, "w", newline="", encoding="utf-8-sig") as fh:
                w = csv.writer(fh)
                w.writerow(headers)
                for rec in recs:
                    w.writerow(_row(rec))


# ── CEF (ArcSight Common Event Format) ─────────────────────────────────────
# Формат рядка:
#   CEF:Version|Vendor|Product|Version|SignatureID|Name|Severity|Extension
# де Extension — послідовність key=value, розділених пробілами.
# Використовується SIEM-системами (ArcSight, QRadar, Splunk через CIM тощо).

# Syslog severity (0=emergency … 7=debug, менше=критичніше) →
# CEF severity (0=low … 10=high, більше=критичніше). Інвертуємо й масштабуємо.
_CEF_SEVERITY = {0: 10, 1: 9, 2: 7, 3: 6, 4: 4, 5: 3, 6: 1, 7: 0}

_CEF_VENDOR = {"cisco": "Cisco", "mikrotik": "MikroTik"}


def _cef_esc_header(value: str) -> str:
    """Екранування для полів заголовка CEF: backslash і pipe; новий рядок → пробіл."""
    return (value.replace("\\", "\\\\").replace("|", "\\|")
                 .replace("\r", " ").replace("\n", " "))


def _cef_esc_ext(value: str) -> str:
    """Екранування для значень extension CEF: backslash, '=' та новий рядок."""
    return (value.replace("\\", "\\\\").replace("=", "\\=")
                 .replace("\n", "\\n").replace("\r", ""))


def _epoch_ms(dt: datetime) -> int:
    """Epoch-мілісекунди, трактуючи naive datetime як UTC (канонічний час)."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000)


def _cef_line(rec: LogRecord) -> str:
    vendor  = _CEF_VENDOR.get(rec.device_type,
                              rec.device_type.capitalize() or "Unknown")
    product = "Syslog"
    version = "1.0"
    sig_id  = rec.category or "event"
    name    = rec.message[:200] or rec.category or "event"
    sev     = _CEF_SEVERITY.get(rec.severity, 0)

    header = (f"CEF:0|{_cef_esc_header(vendor)}|{product}|{version}|"
              f"{_cef_esc_header(sig_id)}|{_cef_esc_header(name)}|{sev}")

    # Extension: метадані події.
    # rt/end в епосі (ms). Мітки часу naive й канонізовані в UTC, тож
    # трактуємо їх як UTC (а не локаль машини аналітика) — інакше epoch
    # «плив» би залежно від TZ системи, де формується звіт.
    ext_parts = [
        f"rt={_epoch_ms(rec.timestamp)}",                    # час події (epoch ms, UTC)
        f"dvchost={_cef_esc_ext(rec.hostname)}",             # хост-джерело
        f"cat={_cef_esc_ext(rec.category)}",                 # категорія події
        f"cnt={rec.count}",                                  # к-сть (після агрегації)
        f"LogFilterSyslogSeverity={rec.severity}",           # вихідний syslog-severity
    ]
    if rec.last_seen is not None:
        ext_parts.insert(1, f"end={_epoch_ms(rec.last_seen)}")

    # ── Нормалізовані типізовані поля (справжня нормалізація для SIEM) ──
    # src=, dst=, spt=, dpt=, proto=, suser=, act=, smac=, device*Interface=
    for cef_key, val in normalizer.to_cef_extension(rec.fields).items():
        ext_parts.append(f"{cef_key}={_cef_esc_ext(str(val))}")

    # Повний текст — після типізованих полів
    ext_parts.append(f"msg={_cef_esc_ext(rec.message)}")
    if rec.tags:
        ext_parts.append(f"cs1Label=tags")
        ext_parts.append(f"cs1={_cef_esc_ext(','.join(rec.tags))}")

    return f"{header}|{' '.join(ext_parts)}"


def format_cef(rec: LogRecord) -> str:
    """Публічний форматер: один LogRecord → CEF-рядок (без перенесення).

    Використовується онлайн-форвардером для надсилання нормалізованих
    подій у SIEM (замість сирого rec.raw)."""
    return _cef_line(rec)


def export_cef(records: list[LogRecord], path: str, split: bool = False):
    if not split:
        with open(path, "w", encoding="utf-8") as fh:
            for rec in records:
                fh.write(_cef_line(rec) + "\n")
    else:
        base = Path(path)
        by_host: dict[str, list[LogRecord]] = {}
        for rec in records:
            by_host.setdefault(rec.hostname, []).append(rec)
        for host, recs in by_host.items():
            out = base.parent / f"{base.stem}_{host}{base.suffix}"
            with open(out, "w", encoding="utf-8") as fh:
                for rec in recs:
                    fh.write(_cef_line(rec) + "\n")


# ── Єдина точка входу ─────────────────────────────────────────────────────

def export(
    records: list[LogRecord],
    path:    str,
    fmt:     str  = "xlsx",
    split:   bool = False,
    stats:   ParseStats | None = None,
):
    fmt = fmt.lower()
    if fmt == "xlsx":
        export_xlsx(records, path, split, stats=stats)
    elif fmt == "json":
        export_json(records, path, split)
        if stats is not None:
            _write_stats_companion(path, stats, records=records)
    elif fmt == "csv":
        export_csv(records, path, split)
        if stats is not None:
            _write_stats_companion(path, stats, records=records)
    elif fmt == "cef":
        export_cef(records, path, split)
        if stats is not None:
            _write_stats_companion(path, stats, records=records)
    else:
        raise ValueError(f"Невідомий формат: {fmt!r}")
