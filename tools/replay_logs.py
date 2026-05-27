"""
Replay лог-файлу через UDP. Кожен рядок шлеться як окремий syslog-датаграм.

Використання:
    python tools/replay_logs.py path/to/log.txt
    python tools/replay_logs.py log.txt --host 127.0.0.1 --port 5140 --rate 100
    python tools/replay_logs.py log.txt --realtime    # дотримуватись інтервалів timestamp'ів
"""
import argparse
import socket
import sys
import time
from pathlib import Path


def main():
    p = argparse.ArgumentParser()
    p.add_argument("file", help="лог-файл для відтворення")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5140)
    p.add_argument("--rate", type=int, default=100, help="макс. рядків/с")
    p.add_argument("--start-line", type=int, default=0, help="пропустити N перших рядків")
    p.add_argument("--limit", type=int, default=0, help="0 = всі")
    args = p.parse_args()

    path = Path(args.file)
    if not path.is_file():
        print(f"[!] файл не знайдено: {path}", file=sys.stderr)
        sys.exit(1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    interval = 1.0 / args.rate if args.rate > 0 else 0
    sent = 0
    skipped = 0
    t0 = time.time()

    print(f"→ {args.host}:{args.port} udp  ({path.name})", flush=True)

    with open(path, encoding="utf-8-sig", errors="replace") as fh:
        for i, line in enumerate(fh):
            line = line.rstrip()
            if not line or line.startswith("#"):
                skipped += 1
                continue
            if i < args.start_line:
                continue
            if args.limit and sent >= args.limit:
                break

            sock.sendto(line.encode("utf-8", errors="replace"),
                        (args.host, args.port))
            sent += 1
            if sent % 500 == 0:
                elapsed = time.time() - t0
                print(f"  {sent} sent  ({sent/elapsed:.0f} msg/s)", flush=True)
            if interval:
                time.sleep(interval)

    elapsed = time.time() - t0
    print(f"\nDone: {sent} надіслано, {skipped} пропущено  ({sent/elapsed:.0f} msg/s)",
          flush=True)


if __name__ == "__main__":
    main()
