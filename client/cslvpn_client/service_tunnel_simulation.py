"""In-memory tunnel driver, exclusively for the disposable CI service host.

It performs no network, OS, file, or tunnel operations. It must not be used by
Setup or a normal service mode and can never demonstrate a real handshake.
"""


class SimulatedTunnelDriver:
    def connect(self, slug, cancel):
        return object()

    def disconnect(self, slug, handle):
        pass

    def alive(self, slug, handle):
        return True
