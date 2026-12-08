"""CI-only check/holder for the shared Windows core-owner mutex."""
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.core_lease import CoreInUse, WindowsCoreLease

if sys.argv[1] == '--blocked':
    try:
        with WindowsCoreLease():
            raise AssertionError('second core owner acquired the mutex')
    except CoreInUse:
        print('Second core owner rejected: OK')
elif sys.argv[1] == '--hold':
    with WindowsCoreLease():
        Path(sys.argv[2]).write_text('locked', encoding='ascii')
        while True:
            time.sleep(1)
elif sys.argv[1] == '--free':
    with WindowsCoreLease():
        print('Core owner mutex can be acquired: OK')
else:
    raise ValueError('unknown check')
