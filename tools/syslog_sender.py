"""
Тестовий syslog-генератор. Шле випадкові правдоподібні повідомлення
Cisco та/або MikroTik на UDP-порт вашої програми.

Використання:
    python tools/syslog_sender.py                          # обидва вендори, 10 рядків
    python tools/syslog_sender.py --vendor cisco           # тільки Cisco IOS
    python tools/syslog_sender.py --vendor mikrotik        # тільки MikroTik RouterOS
    python tools/syslog_sender.py --vendor mixed --cisco-ratio 0.7   # 70% Cisco, 30% MT
    python tools/syslog_sender.py --host 192.168.1.5 --port 514
    python tools/syslog_sender.py --rate 50 --duration 60  # 50 повідомл./с протягом 60 с
    python tools/syslog_sender.py --burst                  # одноразовий burst з 50 рядків
"""
from __future__ import annotations
import argparse
import random
import socket
import time
from datetime import datetime


#### Шаблони реалістичних повідомлень ####

CISCO_TEMPLATES = [
    # severity 3 (error)
    '<187>{month} {day:>2} {time} cisco-rtr-{n} %LINK-3-UPDOWN: Interface GigabitEthernet0/{port}, changed state to down',
    '<187>{month} {day:>2} {time} cisco-rtr-{n} %LINEPROTO-5-UPDOWN: Line protocol on Interface Gi0/{port}, changed state to up',
    # severity 5 (notice)
    '<189>{month} {day:>2} {time} cisco-rtr-{n} %SYS-5-CONFIG_I: Configured from console by admin',
    # severity 6 (info — фільтрується за замовч.)
    '<190>{month} {day:>2} {time} cisco-rtr-{n} %SEC-6-IPACCESSLOGP: list ACL_IN denied tcp {src_ip}({src_port}) -> {dst_ip}({dst_port})',
    # severity 3 — auth fail
    '<187>{month} {day:>2} {time} cisco-rtr-{n} %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: {user}] [Source: {src_ip}] on console',
]

# Реальні формати RouterOS remote syslog: BSD/RFC3164 (Mmm DD), ISO 8601,
# локальний /log print (mmm/dd). Числовий MM/DD RouterOS НЕ використовує.
MIKROTIK_TEMPLATES = [
    # firewall info — BSD/RFC3164
    '<134>{month} {day:>2} {time} mt-router-{n} firewall,info forward: in:ether{port} out:ether{port2} src-mac aa:bb:cc:dd:ee:{port:02x} proto TCP {src_ip}:{src_port}->{dst_ip}:{dst_port} len 60',
    # system error — BSD
    '<131>{month} {day:>2} {time} mt-router-{n} system,error login failure for user {user} from {src_ip} via ssh',
    # interface up/down — BSD
    '<132>{month} {day:>2} {time} mt-router-{n} interface,info ether{port} link up',
    '<131>{month} {day:>2} {time} mt-router-{n} interface,error ether{port} link down',
    # dhcp lease — BSD
    '<134>{month} {day:>2} {time} mt-router-{n} dhcp,info dhcp-server assigned {dst_ip} for {src_ip} aa:bb:cc:dd:ee:{port:02x}',
    # packet-trace (відфільтрується як protocol noise) — BSD
    '<143>{month} {day:>2} {time} mt-router-{n} dhcp,debug,packet secs = {sec_count}',
    '<143>{month} {day:>2} {time} mt-router-{n} dhcp,debug,packet xid = 0x{xid:08X}',
    # account login — ISO 8601
    '<134>{iso} mt-router-{n} system,info,account user {user} logged in from {src_ip} via winbox',
    # config change (audit) — ISO 8601
    '<134>{iso} mt-router-{n} system,info device changed by tcp-msg(winbox):{user}@{src_ip} (/interface set ether{port} disabled=no)',
    # OSPF — локальний /log print (mmm/dd)
    '<134>{ldate} {time} mt-router-{n} routing,info OSPF Nbr {nbr_ip} on ether{port} from Loading to Full',
]


# ── Гарячі джерела — реалістичні повторювані патерни ─────────────────────
# Чисто рандомні IP/MAC дають агрегацію x1.0 (нічого не повторюється). У
# реальних мережах є «гучні» учасники: брутфорс із одного IP, флапінг
# одного інтерфейсу, DHCP-renew одного клієнта, OSPF-сусід-флапер. З
# ймовірністю HOT_PROB подія генерується з фіксованого пулу — шаблон-
# агрегація стискає такі повтори в один запис із count=N (src_port
# маскується агрегатором, тож attacker→target:service дає одну групу).
HOT_PROB        = 0.5
_HOT_ATTACKERS  = ["10.0.0.66", "10.0.0.77"]   # повторюваний src (брутфорс/scan)
_HOT_TARGETS    = ["192.168.1.10"]              # цільовий хост
_HOT_SERVICES   = [22, 443]                     # SSH / HTTPS
_HOT_USERS      = ["admin", "root"]             # часті жертви брутфорсу
_HOT_NEIGHBORS  = ["10.1.1.5"]                  # OSPF-сусід-флапер
_HOT_IF_PORT    = 1                             # ether1 / Gi0/1 — інтерфейс-флапер
_HOT_IF_PORT2   = 2                             # ether2 — фіксований out-interface
_HOT_ROUTER_N   = 1                             # mt-router-1 / cisco-rtr-1


def _fmt_cisco(tpl: str) -> str:
    now = datetime.now()
    months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]
    hot = random.random() < HOT_PROB
    return tpl.format(
        month   = months[now.month - 1],
        day     = now.day,
        time    = now.strftime("%H:%M:%S"),
        n       = _HOT_ROUTER_N if hot else random.randint(1, 3),
        port    = _HOT_IF_PORT  if hot else random.randint(0, 24),
        src_ip  = (random.choice(_HOT_ATTACKERS) if hot
                   else f"10.0.{random.randint(0,255)}.{random.randint(1,254)}"),
        dst_ip  = (random.choice(_HOT_TARGETS)   if hot
                   else f"192.168.{random.randint(0,255)}.{random.randint(1,254)}"),
        src_port= random.randint(1024, 65535),     # лишаємо рандомним — агрегатор маскує
        dst_port= (random.choice(_HOT_SERVICES)  if hot
                   else random.choice([22, 53, 80, 443, 3389, 8080])),
        user    = (random.choice(_HOT_USERS)     if hot
                   else random.choice(["admin", "root", "user", "guest", "test"])),
    )


def _fmt_mikrotik(tpl: str) -> str:
    now = datetime.now()
    months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]
    mon = months[now.month - 1]
    hot = random.random() < HOT_PROB
    return tpl.format(
        month     = mon,                                  # BSD: Mmm
        day       = now.day,                              # BSD: DD
        iso       = now.strftime("%Y-%m-%dT%H:%M:%S+0200"),
        ldate     = f"{mon.lower()}/{now.day:02d}",
        mm        = f"{now.month:02d}",
        dd        = f"{now.day:02d}",
        time      = now.strftime("%H:%M:%S"),
        n         = _HOT_ROUTER_N if hot else random.randint(1, 3),
        port      = _HOT_IF_PORT  if hot else random.randint(1, 8),
        port2     = _HOT_IF_PORT2 if hot else random.randint(1, 8),
        src_ip    = (random.choice(_HOT_ATTACKERS) if hot
                     else f"10.0.{random.randint(0,255)}.{random.randint(1,254)}"),
        dst_ip    = (random.choice(_HOT_TARGETS)   if hot
                     else f"192.168.{random.randint(0,255)}.{random.randint(1,254)}"),
        src_port  = random.randint(1024, 65535),           # маскується агрегатором
        dst_port  = (random.choice(_HOT_SERVICES)  if hot
                     else random.choice([22, 53, 80, 443])),
        user      = (random.choice(_HOT_USERS)     if hot
                     else random.choice(["admin", "root", "user", "guest"])),
        sec_count = random.choice([2, 5, 10, 19, 32, 50, 73]),
        xid       = random.randint(0, 0xFFFFFFFF),
        nbr_ip    = (random.choice(_HOT_NEIGHBORS) if hot
                     else f"10.1.1.{random.randint(1, 254)}"),
    )


def gen_message(vendor: str = "mixed", cisco_ratio: float = 0.4) -> bytes:
    """
    Випадкове повідомлення обраного вендора.

    vendor:       "cisco" | "mikrotik" | "mixed"
    cisco_ratio:  ймовірність Cisco у режимі "mixed" (0.0..1.0)
    """
    if vendor == "cisco":
        tpl = random.choice(CISCO_TEMPLATES)
        return _fmt_cisco(tpl).encode("utf-8")
    if vendor == "mikrotik":
        tpl = random.choice(MIKROTIK_TEMPLATES)
        return _fmt_mikrotik(tpl).encode("utf-8")
    # mixed
    if random.random() < cisco_ratio:
        tpl = random.choice(CISCO_TEMPLATES)
        return _fmt_cisco(tpl).encode("utf-8")
    tpl = random.choice(MIKROTIK_TEMPLATES)
    return _fmt_mikrotik(tpl).encode("utf-8")


def main():
    p = argparse.ArgumentParser(description="Тестовий syslog-генератор")
    p.add_argument("--host", default="127.0.0.1", help="куди слати (default: 127.0.0.1)")
    p.add_argument("--port", type=int, default=5140 , help="UDP-порт (default: 5140)")
    p.add_argument("--rate", type=int, default=10, help="повідомлень/с (default: 10)")
    p.add_argument("--duration", type=float, default=1.0, help="тривалість у с (default: 1)")
    p.add_argument("--burst", action="store_true", help="разовий burst з 50 повідомлень")
    p.add_argument("--vendor", choices=("cisco", "mikrotik", "mixed"),
                   default="mixed", help="який вендор симулювати (default: mixed)")
    p.add_argument("--cisco-ratio", type=float, default=0.4,
                   help="у режимі mixed: частка Cisco (0.0..1.0, default: 0.4)")
    args = p.parse_args()

    if not 0.0 <= args.cisco_ratio <= 1.0:
        p.error("--cisco-ratio має бути в діапазоні 0.0..1.0")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    vendor_info = (f"vendor={args.vendor}"
                   + (f" (cisco {args.cisco_ratio:.0%}/mikrotik {1-args.cisco_ratio:.0%})"
                      if args.vendor == "mixed" else ""))
    print(f"→ {args.host}:{args.port} udp  [{vendor_info}]", flush=True)

    if args.burst:
        for _ in range(50):
            sock.sendto(gen_message(args.vendor, args.cisco_ratio),
                        (args.host, args.port))
        print("burst sent: 50 messages", flush=True)
        return

    total = int(args.rate * args.duration)
    interval = 1.0 / args.rate if args.rate > 0 else 0
    print(f"sending {total} messages @ {args.rate} msg/s …", flush=True)

    t0 = time.time()
    for i in range(total):
        sock.sendto(gen_message(args.vendor, args.cisco_ratio),
                    (args.host, args.port))
        if (i + 1) % 100 == 0:
            elapsed = time.time() - t0
            print(f"  {i+1}/{total}  ({(i+1)/elapsed:.0f} msg/s)", flush=True)
        if interval:
            time.sleep(interval)

    elapsed = time.time() - t0
    print(f"done: {total} msgs in {elapsed:.1f}s ({total/elapsed:.0f} msg/s)", flush=True)


if __name__ == "__main__":
    main()
