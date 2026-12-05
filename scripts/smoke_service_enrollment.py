"""CI only: enroll against the local fixture through the SYSTEM service pipe."""
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_pipe import (start_service_enrollment, service_enrollment_status,
                                        service_enrollment_recovery, query_application_snapshot)

assert service_enrollment_recovery() == {'state': 'clear'}
if '--check' not in sys.argv:
    job_id = start_service_enrollment('office', 'wireguard', 'ci-invite', '', 'ci-password')
    deadline = time.monotonic() + 30
    while True:
        job = service_enrollment_status(job_id)
        assert time.monotonic() < deadline, 'enrollment did not finish'
        if job['state'] != 'running':
            break
        time.sleep(.1)
    assert job == {'state': 'complete', 'result': {'outcome': 'complete'}}
    assert 'secret' not in str(job)
    assert service_enrollment_recovery() == {'state': 'clear'}
snapshot = query_application_snapshot()
assert snapshot['total_networks'] == 2
network = next(item for item in snapshot['networks'] if item['slug'] == 'office')
assert network['enrolled'] is True and network['vpn_ip'] == '10.93.0.42'
assert network['protocol'] == 'wireguard' and network['protocol_mask'] == 1
assert all(secret not in str(snapshot) for secret in ('ci-agent-secret', 'ci-private-secret', 'ci-password', 'ci-invite'))
print('Service enrollment using CI fixture and protected profile:', 'after restart' if '--check' in sys.argv else 'OK')
