"""Conservative tray summaries of service state, not connection validation.

No user-provided strings, identifiers, addresses or exceptions are emitted.
Missing or partial state is unknown, not proof of either connection or failure.
"""

_STATES = frozenset({'idle', 'connecting', 'connected', 'disconnecting', 'cleanup',
                     'retrying', 'blocked', 'error'})


def tray_summary(snapshot):
    """Return (category, icon, tooltip), using only validated status fields."""
    unknown = ('unknown', 'off', 'CSL-VPN — состояние службы или сетей неизвестно')
    if type(snapshot) is not dict or snapshot.get('truncated') is not False:
        return unknown
    networks = snapshot.get('networks')
    total = snapshot.get('total_networks')
    if (type(networks) is not list or type(total) is not int or total < 0
            or total != len(networks) or total > 8):
        return unknown
    states = []
    for item in networks:
        if type(item) is not dict or type(item.get('enrolled')) is not bool:
            return unknown
        if not item['enrolled']:
            continue
        tunnel = item.get('tunnel')
        if (type(tunnel) is not dict or set(tunnel) != {'state', 'desired'}
                or type(tunnel['state']) is not str or tunnel['state'] not in _STATES
                or type(tunnel['desired']) is not bool):
            return unknown
        states.append(tunnel['state'])
    if any(state in {'blocked', 'error'} for state in states):
        return ('problem', 'error', 'CSL-VPN — ошибка или отказ в подключении')
    if 'retrying' in states or 'cleanup' in states:
        return ('problem', 'error', 'CSL-VPN — очистка или ожидание повторной попытки')
    if any(state in {'connecting', 'disconnecting'} for state in states):
        return ('working', 'connecting', 'CSL-VPN — подключение или отключение')
    if 'connected' in states:
        # Do not use a green "connected" indicator based solely on process state.
        return ('started', 'connecting', 'CSL-VPN — туннель запущен, handshake не проверен')
    return ('idle', 'off', 'CSL-VPN — нет запущенных туннелей')
