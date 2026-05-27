"""
core_offline/normalizer.py — справжня нормалізація: витяг типізованих полів
із тексту повідомлення у структуровані атрибути для SIEM.

Перетворює сирий message на 5-tuple + контекст:
    src, dst            — IP джерела/призначення
    spt, dpt            — порти
    proto               — транспортний протокол (TCP/UDP/ICMP/…)
    suser               — користувач (auth-події)
    act                 — дія: allow | deny
    smac                — MAC джерела (MikroTik firewall)
    in_if / out_if      — вхідний/вихідний інтерфейс

Працює крос-вендорно (Cisco IOS + MikroTik RouterOS) за формою тексту,
а не за вендором. Поля використовуються у CEF-extension (src=, dst=,
spt=, dpt=, proto=, suser=, act=, smac=, deviceInbound/OutboundInterface).
"""
from __future__ import annotations
import re

from .records import LogRecord

# Октет 0-255 — щоб не ловити «не-IP» на кшталт версій/білд-номерів (256.x, 999.x).
_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_IP = rf"{_OCTET}(?:\.{_OCTET}){{3}}"
_IP_RE = re.compile(_IP)        # перший IP у тексті (для peer/vpn-peer)

# 5-tuple у двох нотаціях:
#   MikroTik:  SRC:SPORT->DST:DPORT
#   Cisco ACL: SRC(SPORT) -> DST(DPORT)
_TUPLE_COLON = re.compile(rf"({_IP}):(\d{{1,5}})\s*->\s*({_IP}):(\d{{1,5}})")
_TUPLE_PAREN = re.compile(rf"({_IP})\((\d{{1,5}})\)\s*->\s*({_IP})\((\d{{1,5}})\)")
# Без портів: SRC -> DST  (рідше)
_TUPLE_BARE  = re.compile(rf"({_IP})\s*->\s*({_IP})")


def _valid_port(s: str) -> bool:
    """Порт у діапазоні 0..65535."""
    try:
        return 0 <= int(s) <= 65535
    except (TypeError, ValueError):
        return False

# Протокол: "proto TCP" (MikroTik) або після дії "denied tcp ..." (Cisco ACL)
_PROTO       = re.compile(r"\bproto(?:col)?[ :=]+([A-Za-z0-9]+)", re.I)
_CISCO_PROTO = re.compile(r"\b(?:permit|permitted|deny|denied)\s+([a-z0-9]+)\b", re.I)

# Користувач:
#   [user: X]                       — Cisco
#   for user X                      — MikroTik login failure
#   user X <logged|login|auth…>     — MikroTik account (вимагаємо auth-дієслово,
#                                     щоб "no such user found" НЕ давало suser=found)
_USER = re.compile(
    r"\[user:\s*([^\]]+)\]"
    r"|\bfor\s+user\s+([\w.\-]+)"
    r"|\buser\s+([\w.\-]+)\s+(?:logged|login|authenticat|connect|disconnect)", re.I)

# MikroTik audit/login формат "USER@IP" (winbox/ssh/tcp-msg):
#   "device changed by tcp-msg(winbox):admin@172.16.32.1 (...)"
# Дає водночас користувача (до @) і IP джерела (після @).
# IP-частина обов'язково числова, тож e-mail (user@example.com) не матчиться.
_USER_AT = re.compile(rf"([\w.\-]+)@({_IP})\b")

# IP джерела з міток (коли немає 5-tuple): [Source: X] | from X
_SRC_LABEL = re.compile(rf"\[Source:\s*({_IP})\]|\bfrom\s+({_IP})\b", re.I)

# MAC джерела — ЛИШЕ з явного "src-mac" (MikroTik firewall).
# Будь-який інший MAC у тексті (DHCP "assigned ... aa:bb", bridge "learned …")
# НЕ є MAC джерела, тож не мітимо його як smac.
_SRC_MAC = re.compile(r"\bsrc-mac\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})", re.I)

# Інтерфейси MikroTik firewall: "in:ether1 out:ether2," або в кінці рядка.
# [^\s,]+ працює і коли інтерфейс — останній токен (без коми/пробілу далі).
_IN_IF  = re.compile(r"\bin:([^\s,]+)")
_OUT_IF = re.compile(r"\bout:([^\s,]+)")

# Дія: deny vs allow (word-boundary, щоб уникнути "disallowed" → allow)
_DENY_RE  = re.compile(
    r"\b(?:den(?:y|ied)|drop(?:ped)?|reject(?:ed)?|block(?:ed)?|"
    r"fail(?:ed|ure)?)\b", re.I)
_ALLOW_RE = re.compile(
    r"\b(?:permit(?:ted)?|accept(?:ed)?|allow(?:ed)?|success(?:ful)?)\b", re.I)

# ── Routing-state (OSPF/BGP), крос-вендорно за формою тексту ───────────────
# OSPF: "Nbr <ip> ... to <STATE>" (Cisco зрізає мнемоніку %OSPF, тож ключ —
# структура "Nbr ... to STATE"; MikroTik має ще й слово "OSPF").
_OSPF_RE = re.compile(rf"\bNbr\b\s+({_IP})\b.{{0,80}}?\bto\s+([A-Za-z][\w-]*)", re.I)
# BGP: "neighbor|peer <ip> ... <STATE>" (Up/Down/established/idle/…)
_BGP_RE  = re.compile(
    rf"\b(?:neighbor|peer)\b\s+({_IP})\b.{{0,80}}?"
    rf"\b(up|down|established|idle|active|connect|opensent|openconfirm|"
    rf"reset|ceased|cleared|connected|disconnected)\b", re.I)

# ── VPN / IPsec ───────────────────────────────────────────────────────────
# Контекст (категорія або ключове слово) — щоб "peer <ip> established" з ipsec
# не сплутати з BGP. Слова ipsec/crypto часто лишаються в topic/мнемоніці,
# тож використовуємо і категорію, і ключові слова.
_VPN_CTX   = re.compile(r"\b(?:ipsec|crypto|isakmp|ike|esp|phase\s*\d)\b", re.I)
_VPN_STATE = re.compile(
    r"\b(established|down|deleted|connected|disconnected|terminated|"
    r"expired|installed|removed|up|active)\b", re.I)


def _first(m: re.Match | None) -> str | None:
    """Перша непорожня група збігу або None."""
    if m is None:
        return None
    for g in m.groups():
        if g:
            return g.strip()
    return None


def extract_fields(rec: LogRecord) -> dict[str, str]:
    """
    Витягує типізовані поля з rec.message. Повертає лише наявні ключі.
    Не кидає винятків — при невпізнаному форматі повертає порожній dict.
    """
    msg = rec.message
    f: dict[str, str] = {}

    # ── 5-tuple ──────────────────────────────────────────────────
    m = _TUPLE_COLON.search(msg) or _TUPLE_PAREN.search(msg)
    if m:
        src, spt, dst, dpt = m.groups()
        f["src"], f["dst"] = src, dst
        # Порти беремо лише якщо валідні (≤65535) — інакше це не справжній
        # connection-tuple (лишаємо хоча б напрямок src->dst).
        if _valid_port(spt) and _valid_port(dpt):
            f["spt"], f["dpt"] = spt, dpt
    else:
        mb = _TUPLE_BARE.search(msg)
        if mb:
            f["src"], f["dst"] = mb.groups()

    # ── src IP з мітки, якщо 5-tuple не дав ──────────────────────
    if "src" not in f:
        s = _first(_SRC_LABEL.search(msg))
        if s:
            f["src"] = s

    # ── протокол ─────────────────────────────────────────────────
    mp = _PROTO.search(msg)
    if mp:
        f["proto"] = mp.group(1).upper()
    else:
        mc = _CISCO_PROTO.search(msg)
        if mc:
            f["proto"] = mc.group(1).upper()

    # ── користувач ───────────────────────────────────────────────
    u = _first(_USER.search(msg))
    if u:
        f["suser"] = u

    # MikroTik "USER@IP" (winbox/ssh audit) — дає user і src водночас.
    mua = _USER_AT.search(msg)
    if mua:
        f.setdefault("suser", mua.group(1))
        f.setdefault("src",   mua.group(2))

    # ── MAC джерела (тільки явний src-mac) ───────────────────────
    mac = _SRC_MAC.search(msg)
    if mac:
        f["smac"] = mac.group(1)

    # ── інтерфейси ───────────────────────────────────────────────
    mi = _IN_IF.search(msg)
    if mi:
        f["in_if"] = mi.group(1)
    mo = _OUT_IF.search(msg)
    if mo:
        f["out_if"] = mo.group(1)

    # ── дія ──────────────────────────────────────────────────────
    # Виставляємо act ЛИШЕ за наявності контексту з'єднання/автентифікації,
    # інакше "NTP sync failed" / "OSPF process failed" / будь-яке сусіднє
    # "failed" хибно дало б act=deny. Контекст = firewall/auth-категорія
    # або вже витягнуті src / suser.
    has_ctx = (rec.category in ("firewall", "auth")
               or "src" in f or "suser" in f)
    if has_ctx:
        if _DENY_RE.search(msg):
            f["act"] = "deny"
        elif _ALLOW_RE.search(msg):
            f["act"] = "allow"

    # ── Routing-state (OSPF/BGP) / VPN-IPsec ──────────────────────
    # OSPF: "Nbr <ip> ... to <STATE>" — "Nbr" специфічне для OSPF, не
    # колідує з VPN/BGP, тож перевіряємо першим і безумовно.
    mo = _OSPF_RE.search(msg)
    if mo:
        f["routing_proto"] = "OSPF"
        f["peer"]          = mo.group(1)
        f["state"]         = mo.group(2)
    elif rec.category in ("ipsec", "crypto") or _VPN_CTX.search(msg):
        # VPN/IPsec — ПЕРЕД BGP, бо "peer" спільне. Беремо peer-IP + стан.
        mip = _IP_RE.search(msg)
        mst = _VPN_STATE.search(msg)
        if mip and mst:
            f["vpn_peer"]  = mip.group(0)
            f["vpn_state"] = mst.group(1)
    else:
        mb = _BGP_RE.search(msg)
        if mb:
            f["routing_proto"] = "BGP"
            f["peer"]          = mb.group(1)
            f["state"]         = mb.group(2)

    return f


# extract_fields() викликається ОДИН раз у cisco/mikrotik.parse_line, і
# результат кешується у rec.fields (поле LogRecord). Експортери (JSON/CEF/
# XLSX) та онлайн-форвардер читають rec.fields, а не рахують повторно.


# Відображення внутрішніх ключів → стандартні CEF-ключі extension
_CEF_KEYS = {
    "src":    "src",
    "dst":    "dst",
    "spt":    "spt",
    "dpt":    "dpt",
    "proto":  "proto",
    "suser":  "suser",
    "act":    "act",
    "smac":   "smac",
    "in_if":  "deviceInboundInterface",
    "out_if": "deviceOutboundInterface",
}

# Поля без стандартного CEF-ключа → кастомні string-слоти csN + csNLabel.
# cs1 зайнятий тегами в exporter._cef_line, тож тут — cs2..cs6.
# routing-* і vpn-* не співіснують в одному записі, тож слотів вистачає.
_CEF_CUSTOM = {
    "routing_proto": ("cs2", "RoutingProto"),
    "peer":          ("cs3", "Peer"),
    "state":         ("cs4", "State"),
    "vpn_peer":      ("cs5", "VpnPeer"),
    "vpn_state":     ("cs6", "VpnState"),
}


def to_cef_extension(fields: dict[str, str]) -> dict[str, str]:
    """
    Перетворює внутрішні ключі на CEF-ключі extension:
      • стандартні (src/dst/spt/…) — пряме перейменування;
      • кастомні (routing/vpn) — у csN + csNLabel (мітка пояснює сенс).
    """
    out: dict[str, str] = {}
    for k, v in fields.items():
        if k in _CEF_KEYS:
            out[_CEF_KEYS[k]] = v
        elif k in _CEF_CUSTOM:
            cs, label = _CEF_CUSTOM[k]
            out[cs] = v
            out[f"{cs}Label"] = label
    return out
