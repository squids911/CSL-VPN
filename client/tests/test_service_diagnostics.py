from cslvpn_client.service_diagnostics import diagnostic_report


def test_report_is_allowlisted_and_never_claims_handshake_or_traffic():
    secret = 'DO_NOT_COPY_privatekey_name_10.93.0.4'
    snapshot = {'networks': [{'slug': secret, 'name': secret, 'vpn_ip': secret,
                              'protocol': 'wireguard', 'auto_connect': True,
                              'tunnel': {'state': 'connected', 'desired': True},
                              'config': secret}], 'truncated': False, 'server': secret}
    report = diagnostic_report(snapshot, {'auto_connect': True, 'auto_reconnect': False, 'secret': secret})
    assert secret not in report
    assert 'WireGuard' in report
    assert 'туннель запущен' in report
    assert 'handshake и прохождение трафика: не проверены' in report
    assert 'Автоподключение при запуске службы: включено' in report
    assert 'Автоповтор после обрыва: выключено' in report


def test_untrusted_and_malformed_values_are_not_echoed():
    secret = 'DONT_ECHO'
    snapshot = {'networks': [{'protocol': secret, 'auto_connect': secret,
                              'tunnel': {'state': secret}}, None], 'truncated': True}
    report = diagnostic_report(snapshot, {'auto_connect': secret})
    assert secret not in report
    assert 'неизвестно' in report
    assert 'только часть сетей' in report
    assert diagnostic_report({'networks': [{}] * 9}).count('Сеть ') == 0
    assert 'недоступна или отказала' in diagnostic_report(None)
    assert 'неизвестно' in diagnostic_report(None)


def test_invalid_unhashable_fields_do_not_raise():
    report = diagnostic_report({'networks': [{'protocol': [], 'tunnel': {'state': {}}}]}, [])
    assert 'неизвестно' in report
