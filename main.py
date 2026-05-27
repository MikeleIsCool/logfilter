"""
main.py — entry point. Bootstraps QApplication and shows the main window.
"""
import sys

from PyQt6.QtWidgets import QApplication

from ui.main_window import MainWindow
from ui.theme import build_palette, build_stylesheet


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setPalette(build_palette())
    app.setStyleSheet(build_stylesheet())

    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
