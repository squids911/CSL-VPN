from cslvpn_client.service_tray_status import tray_summary


def snapshot(*states):
    return {'networks': [{'enrolled': True, 'tunnel': {'state': state, 'desired': True}}
                         for state in states], 'total_networks': len(states), 'truncated': False}


def test_started_is_not_claimed_as_verified_connection():
    category, icon, tooltip = tray_summary(snapshot('connected'))
    assert category == 'started' and icon != 'on'
    assert 'handshake не проверен' in tooltip


def test_problem_takes_precedence_and_values_are_not_echoed():
    assert tray_summary(snapshot('connected', 'error'))[0] == 'problem'
    assert tray_summary(snapshot('retrying'))[0] == 'problem'
    assert tray_summary(snapshot('connecting'))[0] == 'working'
    assert tray_summary(snapshot('idle'))[0] == 'idle'
    data = snapshot('unknown-secret')
    data['networks'][0]['name'] = 'private-address'
    result = tray_summary(data)
    assert result[0] == 'unknown' and 'private' not in str(result) and 'secret' not in str(result)


def test_missing_partial_or_invalid_data_is_unknown():
    for data in (None, {}, {'networks': [], 'total_networks': 0, 'truncated': True},
                 {'networks': [], 'total_networks': 1, 'truncated': False},
                 {'networks': [{'enrolled': True}], 'total_networks': 1, 'truncated': False},
                 snapshot([])):
        assert tray_summary(data)[0] == 'unknown'
    assert tray_summary({'networks': [], 'total_networks': 0, 'truncated': False})[0] == 'idle'
