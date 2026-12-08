"""Secret-minimising, read-only diagnostic report for the experimental service.

Only fixed strings and bounded counts are emitted. Service-provided labels,
addresses, exceptions, profile contents and logs must never be copied.
This is a status summary, not an active network or handshake test.
"""
from __future__ import annotations

_STATES = {
    'idle': 'не подключён',
    'connecting': 'подключается',
    'connected': 'туннель запущен',
    'disconnecting': 'отключается',
    'cleanup': 'очистка ресурсов',
    'retrying': 'ожидание повторной попытки',
    'blocked': 'доступ запрещён',
    'error': 'ошибка туннеля',
}
_PROTOCOLS = {
    'wireguard': 'WireGuard',
    'softether-sstp': 'SSTP',
    'softether-l2tp': 'L2TP/IPsec (SoftEther)',
    'l2tp-ipsec': 'L2TP/IPsec',
    'softether-openvpn': 'OpenVPN',
    'softether-udp': 'SoftEther UDP',
}


def _toggle(value):
    return 'включено' if value is True else 'выключено' if value is False else 'неизвестно'


def diagnostic_report(snapshot, settings=None):
    """Build a bounded report from allowlisted fields, without personal data."""
    lines = ['CSL-VPN — диагностика экспериментальной службы']
    if type(snapshot) is not dict:
        lines += ['Служба: недоступна или отказала в доступе.',
                  'Состояние сетей: неизвестно.']
    else:
        lines.append('Служба: ответила на запрос состояния.')
        if type(settings) is not dict:
            settings = {}
        lines.append('Автоподключение при запуске службы: ' + _toggle(settings.get('auto_connect')))
        lines.append('Автоповтор после обрыва: ' + _toggle(settings.get('auto_reconnect')))
        networks = snapshot.get('networks')
        if type(networks) is not list or len(networks) > 8:
            lines.append('Состояние сетей: неизвестно.')
        else:
            lines.append('Сетей в отчёте: ' + str(len(networks)))
            if snapshot.get('truncated') is True:
                lines.append('Показана только часть сетей.')
            for i, item in enumerate(networks, 1):
                item = item if type(item) is dict else {}
                protocol = item.get('protocol')
                protocol = _PROTOCOLS.get(protocol, 'неизвестно') if type(protocol) is str else 'неизвестно'
                tunnel = item.get('tunnel')
                tunnel = tunnel if type(tunnel) is dict else {}
                state = tunnel.get('state')
                state = _STATES.get(state, 'неизвестно') if type(state) is str else 'неизвестно'
                lines.append(f'Сеть {i}: протокол {protocol}; состояние: {state}; '
                             f'автоподключение профиля: {_toggle(item.get("auto_connect"))}.')
    lines += ['Доступность сервера, handshake и прохождение трафика: не проверены.',
              'Адреса, имена сетей, конфигурации, ключи и журналы в отчёт не включены.']
    return '\n'.join(lines)
