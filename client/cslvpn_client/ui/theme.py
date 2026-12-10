"""Цветовая схема и таблица стилей (тёмная, в духе Radmin VPN)."""
from __future__ import annotations

from PySide6.QtGui import QColor

BG = "#0f1620"
BG2 = "#18212d"
BG3 = "#212d3c"
BORDER = "#2a3849"
FG = "#e6edf3"
MUTED = "#8b98a5"
ACCENT = "#2f9dff"
GREEN = "#2ecc8f"
RED = "#ef5b5b"
YELLOW = "#e8b339"

# В продукте остался один протокол — WireGuard (плюс профиль выхода в интернет).
PROTOCOL_COLORS = {
    "wireguard": "#2ecc8f",
    "wireguard-exit": "#2f9dff",
}

LEVEL_COLORS = {
    "TRACE": MUTED,
    "DEBUG": MUTED,
    "INFO": FG,
    "WARN": YELLOW,
    "ERROR": RED,
}


def protocol_color(protocol: str) -> str:
    return PROTOCOL_COLORS.get(protocol, ACCENT)


def with_alpha(color: str, alpha: int) -> str:
    c = QColor(color)
    return f"rgba({c.red()}, {c.green()}, {c.blue()}, {alpha / 255:.3f})"


STYLESHEET = f"""
QWidget {{
    background-color: {BG};
    color: {FG};
    font-family: "Segoe UI", "Noto Sans", "DejaVu Sans", sans-serif;
    font-size: 10pt;
}}
QLabel, QCheckBox, QGroupBox {{ background-color: transparent; }}
QMenuBar {{ background-color: {BG2}; border-bottom: 1px solid {BORDER}; padding: 1px; }}
QMenuBar::item {{ padding: 3px 9px; }}
QMenuBar::item {{ padding: 4px 10px; background: transparent; border-radius: 4px; }}
QMenuBar::item:selected {{ background-color: {BG3}; }}
QMenu {{ background-color: {BG2}; border: 1px solid {BORDER}; padding: 4px; }}
QMenu::item {{ padding: 6px 22px; border-radius: 4px; }}
QMenu::item:selected {{ background-color: {ACCENT}; color: #ffffff; }}
QMenu::separator {{ height: 1px; background: {BORDER}; margin: 4px 6px; }}
QFrame#card {{ background-color: {BG2}; border: 1px solid {BORDER}; border-radius: 10px; }}
QFrame#section {{ background-color: {BG2}; border: 1px solid {BORDER}; border-radius: 6px; }}
QLabel#pcname {{ font-size: 13pt; }}
QPushButton#flat {{ padding: 0 2px; font-size: 12pt; }}
QFrame#logpane {{ background-color: #0b1016; border-top: 1px solid {BORDER}; }}
QFrame#topbar {{ background-color: {BG2}; border-bottom: 1px solid {BORDER}; }}
QLabel#title {{ font-size: 15pt; font-weight: 600; color: {ACCENT}; }}
QLabel#pcname {{ font-size: 16pt; font-weight: 600; color: {ACCENT}; }}
QLabel#ip {{ font-size: 12pt; font-weight: 600; }}
QLabel#muted {{ color: {MUTED}; }}
QLabel#sectionname {{ font-weight: 600; font-size: 10pt; }}
QLabel#ip {{ font-size: 10pt; }}
QLabel#hint {{ color: {MUTED}; font-size: 9pt; }}
QPushButton {{
    background-color: {BG3}; border: 1px solid {BORDER}; border-radius: 6px;
    padding: 6px 14px; color: {FG};
}}
QPushButton:hover {{ border-color: {ACCENT}; }}
QPushButton:pressed {{ background-color: {BG2}; }}
QPushButton:disabled {{ color: {MUTED}; border-color: {BORDER}; }}
QPushButton#accent {{ background-color: {ACCENT}; border-color: {ACCENT}; color: #ffffff;
                      font-weight: 600; }}
QPushButton#accent:hover {{ background-color: #47b3ff; }}
QPushButton#danger {{ background-color: #3a1f24; border-color: #6b2f36; color: #ff9aa2; }}
QPushButton#flat {{ background: transparent; border: none; padding: 2px 6px; color: {MUTED}; }}
QPushButton#flat:hover {{ color: {FG}; background-color: {BG3}; border-radius: 4px; }}
QPushButton#link {{ background: transparent; border: none; color: {ACCENT}; padding: 2px 4px; }}
QLineEdit, QComboBox, QSpinBox, QPlainTextEdit, QTextEdit {{
    background-color: {BG2}; border: 1px solid {BORDER}; border-radius: 6px;
    padding: 6px 8px; color: {FG}; selection-background-color: {ACCENT};
}}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus, QTextEdit:focus {{
    border-color: {ACCENT};
}}
QComboBox::drop-down {{ border: none; width: 22px; }}
QComboBox QAbstractItemView {{ background-color: {BG2}; border: 1px solid {BORDER};
                               selection-background-color: {ACCENT}; color: {FG}; }}
QCheckBox {{ spacing: 8px; }}
QCheckBox::indicator {{ width: 18px; height: 18px; border: 1px solid {BORDER};
                        border-radius: 4px; background-color: {BG2}; }}
QCheckBox::indicator:checked {{ background-color: {ACCENT}; border-color: {ACCENT}; }}
QScrollArea {{ border: none; background: transparent; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 0; }}
QScrollBar::handle:vertical {{ background: {BORDER}; border-radius: 5px; min-height: 30px; }}
QScrollBar::handle:vertical:hover {{ background: {MUTED}; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{ background: transparent; }}
QProgressBar {{ background-color: {BG2}; border: 1px solid {BORDER}; border-radius: 6px;
                text-align: center; height: 18px; }}
QProgressBar::chunk {{ background-color: {ACCENT}; border-radius: 5px; }}
QToolTip {{ background-color: {BG3}; color: {FG}; border: 1px solid {BORDER}; padding: 4px; }}
QStatusBar {{ background-color: {BG2}; border-top: 1px solid {BORDER}; color: {MUTED}; }}
QStatusBar::item {{ border: none; }}
QDialog {{ background-color: {BG}; }}
QGroupBox {{ border: 1px solid {BORDER}; border-radius: 8px; margin-top: 10px; padding-top: 8px; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 10px; padding: 0 6px; color: {MUTED}; }}
"""
