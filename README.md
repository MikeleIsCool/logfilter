# LogFilter

Syslog log analyzer and CEF forwarder for **Cisco IOS** and **MikroTik RouterOS** devices, with two modes of operation:

- **Offline** — batch analysis of `.log` files exported from devices
- **Online** — live UDP syslog listener with optional real-time forwarding to a SIEM (Splunk, ArcSight, QRadar, Elastic) in CEF format

Bachelor's thesis project.

---

## Features

- **5-stage pipeline**: pre-PRI severity gate → parse → protocol noise drop (DHCP packet-trace) → artificial ignorance (OSPF hello, BGP/peer keepalive, NTP, SNMP) → user filter (severity / category / substring) → template-based aggregation
- **Parsers** for multiple real-world syslog formats:
  - Cisco IOS: BSD (`<PRI>Mmm dd HH:MM:SS host %FAC-SEV-MNEM: msg`), service sequence-numbers, local buffer (`*Mar 1 00:00:00.123 UTC:`)
  - MikroTik RouterOS: BSD, ISO 8601, local `/log print` format
- **Normalizer** extracts typed fields (`src`, `dst`, `spt`, `dpt`, `proto`, `suser`, `act`) and routing/VPN state (OSPF, BGP, IPsec) into CEF `cs2`–`cs6` custom strings
- **CEF (ArcSight Common Event Format)** output with proper severity mapping (syslog 0–7 → CEF 0–10), escape handling, and epoch-ms timestamps
- **Brief Info** — captures real network state (link up/down, OSPF adjacency, logins) *independent* of the user severity filter
- **Template-based aggregation** masks volatile parts (ports, hex IDs) but keeps identity (IPs, MACs) — typical compression x2.6–4.3 on realistic corpora
- **Security exemption** — denied/drop/reject events bypass severity filtering (firewall denials never silently dropped)
- **PyQt6 GUI** with offline and online tabs, throttled UI updates for high-volume online mode (`SO_RCVBUF = 8 MB`)
- **Reports**: XLSX (Summary, All events, Statistics, per-device sheets), JSON, CSV, raw CEF

---

## Architecture

```
core_offline/   Offline pipeline: cisco.py, mikrotik.py, detector.py,
                filter.py (stages 2a/2b/2c), aggregator.py, normalizer.py,
                engine.py (orchestrator), exporter.py (XLSX/JSON/CSV/CEF)
core_online/    Live UDP listener (syslog_server.py) + per-record pipeline
                (live_engine.py)
forwarder/      QUdpSocket-based CEF forwarder to remote SIEM
ui/             PyQt6 GUI (main_window.py, offline_tab.py, online_tab.py)
tools/          syslog_sender.py — synthetic syslog generator for demos
```

---

## Quick start

### From source

```bash
pip install PyQt6 openpyxl
python main.py
```

### Pre-built binary

Download `LogFilter.exe` from the [Releases](../../releases) page. Single-file Windows binary, no install needed.

---

## Offline analysis

1. Click **Add files** and select one or more `.log` files exported from Cisco or MikroTik devices
2. Adjust severity threshold and category/substring filters in the **Filter** group
3. Click **Analyze** — results appear in the events table and Brief Info panel
4. Click **Export** to save XLSX / JSON / CSV / CEF

## Online mode

1. Configure devices to send syslog to the host machine (UDP, port 514 or as configured)
2. In the **Online** tab, set listening port and click **Start listener**
3. (Optional) Enable **Forward to** with target SIEM host/port for real-time CEF relay
4. Click **Snapshot** at any time to export current buffer

---

## SIEM integration

CEF output is tested with Splunk (sourcetype `cef`). Standard CEF parsers in ArcSight, QRadar, Elastic, and Microsoft Sentinel should accept the same format.

Example event:

```
CEF:0|Cisco|Syslog|1.0|auth|Login failed [user: guest] [Source: 10.0.16.93]|4|rt=1779808394000 dvchost=o-rtr-1 cat=auth cnt=1 src=10.0.16.93 suser=guest act=deny msg=Login failed [user: guest] [Source: 10.0.16.93] on console
```

---

## Acknowledgments

- **Artificial ignorance** technique — Marcus Ranum, "Artificial Ignorance: How-To Guide", 1997
- **CEF specification** — ArcSight / Micro Focus, 2009
- **Syslog formats** — RFC 3164 (BSD), RFC 5424

---

## License

MIT — see [LICENSE](LICENSE).
