"""
dev.py — авто-перезапуск при збереженні будь-якого .py файлу у проекті.

Запуск:  python dev.py
Вихід:   Ctrl+C
"""
import subprocess
import sys
import time
import os
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

ENTRY_POINT = "main.py"
WATCH_EXTS  = {".py"}         
CYAN   = "\033[96m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
RED    = "\033[91m"
RESET  = "\033[0m"


class Handler(FileSystemEventHandler):
    def __init__(self):
        self.proc: subprocess.Popen | None = None
        self._restart()

    def _restart(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()

        print(f"{GREEN}[dev] ▶ Запуск {ENTRY_POINT}...{RESET}")
        self.proc = subprocess.Popen([sys.executable, ENTRY_POINT])

    def on_modified(self, event):
        if event.is_directory:
            return
        _, ext = os.path.splitext(event.src_path)
        if ext in WATCH_EXTS:
            rel = os.path.relpath(event.src_path)
            print(f"{YELLOW}[dev] {rel} → перезапуск{RESET}")
            time.sleep(0.15)   
            self._restart()


def main():
    watch_dir = os.path.dirname(os.path.abspath(ENTRY_POINT)) or "."
    handler = Handler()

    observer = Observer()
    observer.schedule(handler, path=watch_dir, recursive=True)  # recursive=True — стежить і за ui/
    observer.start()

    print(f"{CYAN}[dev] Слідкую за *.py у '{watch_dir}' (рекурсивно). "
          f"Збережи файл — вікно перезапуститься. Ctrl+C для виходу.{RESET}")

    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print(f"\n{RED}[dev] Зупинка...{RESET}")
        observer.stop()
        if handler.proc and handler.proc.poll() is None:
            handler.proc.terminate()

    observer.join()
    print("[dev] Вихід.")


if __name__ == "__main__":
    main()
