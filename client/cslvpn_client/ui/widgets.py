"""Виджеты главного окна: кнопка питания, карточка ПК, секция сети, строка участника."""
from __future__ import annotations

from PySide6.QtCore import QPoint, QPointF, QRect, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QLayout, QMenu, QPushButton,
                               QSizePolicy, QVBoxLayout, QWidget)


from ..settings import NetworkProfile
from ..tunnel import protocol_label
from .theme import ACCENT, BG2, BG3, BORDER, FG, GREEN, MUTED, RED, YELLOW, protocol_color, with_alpha


class FlowLayout(QLayout):
    """Раскладывает элементы в строку с переносом на следующую (для индикаторов)."""

    def __init__(self, parent: QWidget | None = None, spacing: int = 6):
        super().__init__(parent)
        self._items: list = []
        self._spacing = spacing
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, item) -> None:  # noqa: N802
        self._items.append(item)

    def count(self) -> int:
        return len(self._items)

    def itemAt(self, index: int):  # noqa: N802
        return self._items[index] if 0 <= index < len(self._items) else None

    def takeAt(self, index: int):  # noqa: N802
        if 0 <= index < len(self._items):
            return self._items.pop(index)
        return None

    def expandingDirections(self):  # noqa: N802
        return Qt.Orientation(0)

    def hasHeightForWidth(self) -> bool:  # noqa: N802
        return True

    def heightForWidth(self, width: int) -> int:  # noqa: N802
        return self._layout(QRect(0, 0, width, 0), test_only=True)

    def setGeometry(self, rect: QRect) -> None:  # noqa: N802
        super().setGeometry(rect)
        self._layout(rect, test_only=False)

    def sizeHint(self) -> QSize:  # noqa: N802
        return self.minimumSize()

    def minimumSize(self) -> QSize:  # noqa: N802
        size = QSize()
        for item in self._items:
            size = size.expandedTo(item.minimumSize())
        return size

    def clear(self) -> None:
        while self._items:
            item = self.takeAt(0)
            widget = item.widget() if item is not None else None
            if widget is not None:
                widget.hide()
                widget.deleteLater()

    def _layout(self, rect: QRect, test_only: bool) -> int:
        x, y, line_height = rect.x(), rect.y(), 0
        for item in self._items:
            hint = item.sizeHint()
            next_x = x + hint.width() + self._spacing
            if next_x - self._spacing > rect.right() and line_height > 0:
                x = rect.x()
                y += line_height + self._spacing
                next_x = x + hint.width() + self._spacing
                line_height = 0
            if not test_only:
                item.setGeometry(QRect(QPoint(x, y), hint))
            x = next_x
            line_height = max(line_height, hint.height())
        return y + line_height - rect.y()


class PowerButton(QWidget):
    """Круглая кнопка включения/отключения (как в Radmin VPN)."""

    clicked = Signal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setFixedSize(62, 62)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip("Подключить или отключить все сети")
        self._state = "off"
        self._hover = False
        self._angle = 0
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)

    def set_state(self, state: str) -> None:
        if state == self._state:
            return
        self._state = state
        if state == "connecting":
            self._timer.start(40)
        else:
            self._timer.stop()
        self.update()

    def _tick(self) -> None:
        self._angle = (self._angle + 2) % 24
        self.update()

    def enterEvent(self, event) -> None:  # noqa: N802
        self._hover = True
        self.update()

    def leaveEvent(self, event) -> None:  # noqa: N802
        self._hover = False
        self.update()

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(
                event.position().toPoint()):
            self.clicked.emit()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        center = QPointF(self.width() / 2, self.height() / 2)
        outer = self.width() / 2 - 3
        color = {"off": MUTED, "connecting": ACCENT, "on": GREEN, "error": RED}.get(
            self._state, MUTED)

        painter.setPen(QPen(QColor(BORDER), 2))
        painter.setBrush(QColor(BG3))
        painter.drawEllipse(center, outer, outer)

        pen = QPen(QColor(color), 3)
        if self._state == "connecting":
            pen.setStyle(Qt.PenStyle.DashLine)
            pen.setDashOffset(self._angle)
        painter.setPen(pen)
        painter.setBrush(QColor(BG3 if self._hover else BG2))
        inner = outer - 6
        painter.drawEllipse(center, inner, inner)

        pen = QPen(QColor(color if self._state != "off" else FG), 3.2)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(pen)
        radius = inner * 0.48
        painter.drawArc(QRectF(center.x() - radius, center.y() - radius + 1,
                               radius * 2, radius * 2), 130 * 16, 280 * 16)
        painter.drawLine(QPointF(center.x(), center.y() - radius * 0.2),
                         QPointF(center.x(), center.y() - radius * 1.05))


class StatusIcon(QWidget):
    """Значок участника: «лесенка» сигнала (онлайн) или × (не в сети)."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setFixedSize(20, 16)
        self._online = False
        self._is_self = False
        self._latency: float | None = None

    def set_status(self, online: bool, is_self: bool = False,
                   latency: float | None = None) -> None:
        self._online, self._is_self, self._latency = online, is_self, latency
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        if self._online:
            color = GREEN
            if self._latency is not None:
                color = GREEN if self._latency < 60 else YELLOW if self._latency < 150 else RED
            painter.setBrush(QColor(color))
            for i in range(4):
                height = 4 + i * 3
                painter.drawRoundedRect(QRectF(2 + i * 4.5, 14 - height, 3, height), 1, 1)
        else:
            pen = QPen(QColor(MUTED), 1.6)
            painter.setPen(pen)
            painter.drawLine(QPointF(6, 4), QPointF(14, 12))
            painter.drawLine(QPointF(14, 4), QPointF(6, 12))
        if self._is_self:
            painter.setPen(QPen(QColor(ACCENT), 1.2))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(QRectF(0.5, 0.5, self.width() - 1, self.height() - 1), 3, 3)


class NetworkIcon(QWidget):
    """Квадратная иконка сети перед названием: сетка (в сети) или замок (не в сети)."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setFixedSize(16, 16)
        self._online = False
        self._connecting = False
        self._error = False

    def set_status(self, online: bool, connecting: bool = False, error: bool = False) -> None:
        self._online, self._connecting, self._error = online, connecting, error
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        color = RED if self._error else GREEN if self._online else MUTED
        if self._connecting:
            color = ACCENT
        pen = QPen(QColor(color), 1.4)
        painter.setPen(pen)
        painter.setBrush(QColor(with_alpha(color, 40)))
        painter.drawRoundedRect(QRectF(0.7, 0.7, 14.6, 14.6), 3, 3)
        painter.setBrush(QColor(color))
        if self._online or self._connecting:
            # три «узла» сети
            for x, y in ((4.5, 5.0), (11.5, 5.0), (8.0, 11.0)):
                painter.drawEllipse(QPointF(x, y), 1.5, 1.5)
            painter.setPen(QPen(QColor(color), 1.0))
            painter.drawLine(QPointF(4.5, 5.0), QPointF(11.5, 5.0))
            painter.drawLine(QPointF(4.5, 5.0), QPointF(8.0, 11.0))
            painter.drawLine(QPointF(11.5, 5.0), QPointF(8.0, 11.0))
        else:
            # замок
            painter.setPen(QPen(QColor(color), 1.2))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawArc(QRectF(5.0, 3.0, 6.0, 6.0), 0, 180 * 16)
            painter.setBrush(QColor(color))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(QRectF(4.2, 6.6, 7.6, 6.0), 1.2, 1.2)


class Pill(QLabel):
    """Небольшая «таблетка» с цветом: протокол, статус."""

    def __init__(self, text: str = "", color: str = ACCENT, parent: QWidget | None = None):
        super().__init__(text, parent)
        self.set_color(color)

    def set_color(self, color: str) -> None:
        self.setStyleSheet(
            f"background-color: {with_alpha(color, 40)}; color: {color}; "
            f"border: 1px solid {with_alpha(color, 120)}; border-radius: 10px; "
            "padding: 2px 10px; font-weight: 600;")


class MemberRow(QWidget):
    """Строка участника сети: статус, имя, адрес, задержка."""

    action = Signal(str, str, str)  # ip, hostname, action

    def __init__(self, peer: dict, parent: QWidget | None = None):
        super().__init__(parent)
        self.ip = peer.get("vpn_ip", "")
        self.hostname = peer.get("hostname", "")
        self.is_self = bool(peer.get("is_self"))
        self.server_online = bool(peer.get("online"))
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 2, 12, 2)
        layout.setSpacing(8)
        self.setMinimumHeight(26)
        self.icon = StatusIcon()
        self.icon.set_status(bool(peer.get("online")), self.is_self)
        self._full_name = self.hostname + ("  (это вы)" if self.is_self else "")
        self.name = QLabel(self._full_name)
        # Имя не должно распирать окно: лишнее уходит в многоточие.
        self.name.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.name.setToolTip(self.hostname)
        if self.is_self:
            font = self.name.font()
            font.setBold(True)
            self.name.setFont(font)
        self.ip_label = QLabel(self.ip)
        self.ip_label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.latency = QLabel("")
        self.latency.setObjectName("muted")
        self.latency.setFixedWidth(62)
        self.latency.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(self.icon)
        layout.addWidget(self.name, 1)
        layout.addWidget(self.latency)
        layout.addWidget(self.ip_label)
        if peer.get("blocked"):
            self.name.setToolTip("Устройство заблокировано администратором")
            self.name.setStyleSheet(f"color: {RED};")
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._menu)

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        width = max(40, self.name.width())
        elided = self.name.fontMetrics().elidedText(
            self._full_name, Qt.TextElideMode.ElideRight, width)
        if elided != self.name.text():
            self.name.setText(elided)

    def set_latency(self, rtt: float | None, online: bool = True) -> None:
        # Reachability is distinct from the server heartbeat status. A firewall
        # can block ICMP/TCP without disconnecting the VPN client.
        self.icon.set_status(self.server_online, self.is_self, rtt if online else None)
        self.latency.setText(f"{rtt:.0f} мс" if online and rtt is not None else "")
        self.latency.setToolTip("" if online else "Не отвечает на проверку доступности")

    def _menu(self, pos) -> None:
        menu = QMenu(self)
        menu.addAction("Проверить доступность", lambda: self.action.emit(self.ip, self.hostname, "ping"))
        menu.addAction("Тест скорости…", lambda: self.action.emit(self.ip, self.hostname, "speedtest"))
        menu.addSeparator()
        menu.addAction("Копировать IP-адрес", lambda: self.action.emit(self.ip, self.hostname, "copy_ip"))
        menu.addAction("Копировать имя", lambda: self.action.emit(self.ip, self.hostname, "copy_name"))
        menu.addSeparator()
        menu.addAction("Подключиться по RDP",
                       lambda: self.action.emit(self.ip, self.hostname, "rdp"))
        menu.addAction(f"Открыть папку \\\\{self.ip}",
                       lambda: self.action.emit(self.ip, self.hostname, "folder"))
        menu.exec(self.mapToGlobal(pos))


class _Header(QWidget):
    clicked = Signal()
    double_clicked = Signal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()

    def mouseDoubleClickEvent(self, event) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton:
            self.double_clicked.emit()



class NetworkSection(QFrame):
    """Секция одной сети: заголовок (свернуть/развернуть) и список участников."""

    toggle = Signal(str)
    configure = Signal(str)
    member_action = Signal(str, str, str, str)  # slug, ip, hostname, action
    # Правый клик по заголовку сети: (slug, действие)
    #   exit_on | exit_off — выход в интернет через узел сервера
    #   exit_node:<имя>    — выход через конкретный узел из каталога
    section_action = Signal(str, str)

    def __init__(self, slug: str, profile: NetworkProfile, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("section")
        self.slug = slug
        self.profile = profile
        self.rows: dict[str, MemberRow] = {}
        self._state = "idle"
        self._filter = ""
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        header = _Header(self)
        header.clicked.connect(self._toggle_collapse)
        header.double_clicked.connect(lambda: self.toggle.emit(self.slug))
        self._header = header
        head = QHBoxLayout(header)
        head.setContentsMargins(8, 5, 6, 5)
        head.setSpacing(7)
        self.exit_pill = Pill("интернет через узел", ACCENT)
        self.exit_pill.setVisible(bool(getattr(profile, "exit_internet", False)))
        self.arrow = QLabel("▾")
        self.arrow.setFixedWidth(10)
        self.arrow.setObjectName("muted")
        self.icon = NetworkIcon()
        self._full_name = profile.name or slug
        self.name = QLabel(self._full_name)
        self.name.setObjectName("sectionname")
        self.name.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.name.setMinimumWidth(40)
        self.name.setToolTip(self._full_name)
        self.proto = Pill(protocol_label(profile.protocol), protocol_color(profile.protocol))
        self.count = QLabel("")
        self.count.setObjectName("muted")
        self.count.setToolTip("Участников в сети / всего")
        # Кнопки подключения в шапке нет, как в Radmin VPN: сеть подключается
        # кнопкой питания, двойным щелчком по шапке или из контекстного меню.
        self.gear = QPushButton("⚙")
        self.gear.setObjectName("flat")
        self.gear.setFixedWidth(24)
        self.gear.setToolTip("Параметры сети")
        self.gear.clicked.connect(lambda: self.configure.emit(self.slug))
        head.addWidget(self.arrow)
        head.addWidget(self.icon)
        head.addWidget(self.name, 1)
        head.addWidget(self.count)
        head.addWidget(self.exit_pill)
        head.addWidget(self.gear)
        # Контекстное меню заголовка: «Интернет через этот узел»
        header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        header.customContextMenuRequested.connect(self._header_menu)

        self.body = QWidget()
        self.body_layout = QVBoxLayout(self.body)
        self.body_layout.setContentsMargins(4, 0, 4, 6)
        self.body_layout.setSpacing(0)
        self.empty = QLabel("Список участников появится после подключения")
        self.empty.setObjectName("hint")
        self.empty.setContentsMargins(8, 4, 8, 6)
        self.body_layout.addWidget(self.empty)

        root.addWidget(header)
        root.addWidget(self.body)
        self.set_collapsed(profile.collapsed)

    # ------------------------------------------------------------------ #
    def _toggle_collapse(self) -> None:
        self.set_collapsed(not self.profile.collapsed)

    def set_collapsed(self, collapsed: bool) -> None:
        self.profile.collapsed = collapsed
        self.body.setVisible(not collapsed)
        self.arrow.setText("▸" if collapsed else "▾")
        # Свёрнутая секция не должна держать высоту списка участников.
        self.body.updateGeometry()
        self.updateGeometry()

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        elided = self.name.fontMetrics().elidedText(
            self._full_name, Qt.TextElideMode.ElideRight, max(40, self.name.width()))
        if elided != self.name.text():
            self.name.setText(elided)

    def set_protocol(self, protocol: str) -> None:
        self.proto.setText(protocol_label(protocol))
        self.proto.set_color(protocol_color(protocol))

    def _header_menu(self, pos) -> None:
        menu = QMenu(self)
        on = bool(getattr(self.profile, "exit_internet", False))
        menu.addAction("Выход в интернет через этот узел",
                       lambda: self.section_action.emit(self.slug, "exit_on"))
        act_off = menu.addAction("Выключить выход в интернет",
                                 lambda: self.section_action.emit(self.slug, "exit_off"))
        act_off.setEnabled(on)
        menu.addSeparator()
        menu.addAction("Подключить" if not on else "Подключить сеть",
                       lambda: self.toggle.emit(self.slug))
        menu.addAction("Параметры сети…", lambda: self.configure.emit(self.slug))
        menu.exec(self.mapToGlobal(pos))

    def set_state(self, state: str) -> None:
        self._state = state
        connected = state == "connected"
        self.icon.set_status(connected, connecting=state == "connecting", error=state == "error")
        self.name.setStyleSheet(f"color: {FG};" if connected else "")
        self._header.setToolTip({
            "connected": "Подключено — двойной щелчок отключит сеть",
            "connecting": "Подключение…",
            "error": "Ошибка — двойной щелчок повторит подключение",
        }.get(state, "Не подключено — двойной щелчок подключит сеть"))
        self.update()

    def set_error(self, text: str) -> None:
        self.name.setToolTip(text)
        self.name.setStyleSheet(f"color: {RED};" if text else "")

    def set_peers(self, peers: list[dict], self_id: int | None = None) -> None:
        for row in self.rows.values():
            self.body_layout.removeWidget(row)
            row.deleteLater()
        self.rows.clear()
        items = sorted(peers, key=lambda p: (not p.get("online"), (p.get("hostname") or "").lower()))
        online = sum(1 for p in items if p.get("online"))
        self.count.setText(f"{online}/{len(items)}")
        for index, peer in enumerate(items):
            row = MemberRow(peer)
            row.action.connect(lambda ip, host, act, s=self.slug: self.member_action.emit(s, ip, host, act))
            if index % 2:
                # Полоса, как в списке пиров Radmin: только фон строки.
                row.setStyleSheet(
                    f"MemberRow {{ background-color: {BG3}; border: none; }} "
                    "MemberRow QLabel { background: transparent; }")
            self.body_layout.addWidget(row)
            self.rows[peer.get("vpn_ip", "")] = row
        self.empty.setVisible(not items)
        if not items:
            self.empty.setText("Список участников появится после подключения"
                               if self._state != "connected" else "В сети пока нет участников")
        self.apply_filter(self._filter)

    def set_latency(self, ip: str, rtt: float | None, online: bool = True) -> None:
        row = self.rows.get(ip)
        if row is not None:
            row.set_latency(rtt, online)

    def apply_filter(self, text: str) -> None:
        self._filter = (text or "").strip().lower()
        visible = 0
        for row in self.rows.values():
            match = (not self._filter or self._filter in row.hostname.lower()
                     or self._filter in row.ip)
            row.setVisible(match)
            visible += int(match)
        if self.rows:
            self.setVisible(visible > 0 or not self._filter)
        else:
            self.setVisible(True)


class PcCard(QFrame):
    """Карточка устройства: круглая кнопка, имя, адреса, статус."""

    power = Signal()

    def __init__(self, hostname: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("card")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 9, 12, 9)
        layout.setSpacing(12)
        self.button = PowerButton()
        self.button.clicked.connect(self.power.emit)
        column = QVBoxLayout()
        column.setSpacing(2)
        self.name = QLabel(hostname)
        self.name.setObjectName("pcname")
        self.ips = QLabel("нет адресов")
        self.ips.setObjectName("ip")
        self.ips.setStyleSheet("font-size: 10pt; font-weight: 600;")
        self.ips.setWordWrap(True)
        row = QHBoxLayout()
        row.setSpacing(8)
        self.badge = Pill("Не в сети", MUTED)
        self.summary = QLabel("")
        self.summary.setObjectName("muted")
        row.addWidget(self.badge)
        row.addWidget(self.summary)
        row.addStretch(1)
        column.addWidget(self.name)
        column.addWidget(self.ips)
        column.addLayout(row)
        layout.addWidget(self.button)
        layout.addLayout(column, 1)
        self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)

    def set_status(self, state: str, addresses: list[str], summary: str) -> None:
        self.button.set_state(state)
        self.ips.setText("\n".join(addresses) if addresses else "нет адресов")
        if state == "on":
            self.badge.setText("В сети")
            self.badge.set_color(GREEN)
        elif state == "connecting":
            self.badge.setText("Подключение…")
            self.badge.set_color(ACCENT)
        elif state == "error":
            self.badge.setText("Ошибка")
            self.badge.set_color(RED)
        else:
            self.badge.setText("Не в сети")
            self.badge.set_color(MUTED)
        self.summary.setText(summary)


def make_font(size: int = 10, bold: bool = False) -> QFont:
    font = QFont("Segoe UI", size)
    font.setBold(bold)
    return font
