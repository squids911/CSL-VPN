"""Select a tunnel driver at connect time and retain it for cleanup."""
from dataclasses import dataclass

from .service_tunnels import PermanentTunnelError, TunnelCleanupRequired


@dataclass(frozen=True)
class RoutedTunnel:
    protocol: str
    inner: object


class ProtocolTunnelRouter:
    def __init__(self, profile, drivers):
        if type(drivers) is not dict or not drivers:
            raise ValueError('invalid tunnel drivers')
        self._profile, self._drivers = profile, dict(drivers)
        self.supported_protocols = frozenset(self._drivers)

    def recover(self):
        # Different protocols may share one driver/journal. Recover each once.
        seen = set()
        for driver in self._drivers.values():
            if id(driver) not in seen:
                seen.add(id(driver))
                driver.recover()

    def connect(self, slug, cancel):
        protocol = self._profile(slug).protocol
        driver = self._drivers.get(protocol)
        if driver is None: raise PermanentTunnelError('unsupported protocol')
        try:
            return RoutedTunnel(protocol, driver.connect(slug, cancel))
        except TunnelCleanupRequired as exc:
            raise TunnelCleanupRequired(RoutedTunnel(protocol, exc.handle), retry=exc.retry) from None

    def _driver(self, handle):
        if not isinstance(handle, RoutedTunnel) or handle.protocol not in self._drivers:
            raise ValueError('invalid tunnel handle')
        return self._drivers[handle.protocol]

    def disconnect(self, slug, handle):
        self._driver(handle).disconnect(slug, handle.inner)

    def alive(self, slug, handle):
        return self._driver(handle).alive(slug, handle.inner)
