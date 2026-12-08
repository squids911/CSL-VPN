"""Inactive legacy-profile migration primitives; not wired into Setup.

These functions do not authenticate a source or make it safe to import. In
particular, successful parsing is NOT administrator approval, race-safe file
capture, endpoint authentication, or authority to start privileged tunnels.
No registry, file, service, or network mutations occur in this module.
"""
from dataclasses import dataclass, field

from .service_app import parse_client_state_bytes
from .service_profile import _decode, _encode
from .settings import ClientState


@dataclass(frozen=True, repr=False)
class LegacyCandidate:
    """One immutable, validated *shape*, containing sensitive profile data."""
    _encoded: bytes = field(repr=False)

    def copy_state(self) -> ClientState:
        """Return a new independent copy. Do not log or send over public IPC."""
        return _decode(self._encoded)

    def __repr__(self):
        return '<LegacyCandidate redacted; not approved>'


def prepare_legacy_candidate(raw: bytes) -> LegacyCandidate:
    """Parse an already-captured byte snapshot; never open the source again.

    Validates legacy structure and service-store field types. This is NOT a
    full semantic validation of endpoints or protocol configurations, and does
    not authorize import. A future Windows implementation must separately
    establish capture integrity, consent, source trust and destination safety.
    """
    state = parse_client_state_bytes(raw)
    encoded = _encode(state)
    _decode(encoded)
    return LegacyCandidate(encoded)
