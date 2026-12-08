"""Numeric, best-effort tracing for disposable Windows CI only.

Not used by installed services. A trace cannot prove RAS cleanup or change its
rules. It deliberately records no handles, names, credentials or error text.
"""


def trace_session(session, write):
    """Instrument an already-started CI session without changing its outcome."""
    def emit(name, value):
        try:
            if type(value) is int and 0 <= value <= 0x7fffffff:
                write(name, value)
        except Exception:
            pass  # diagnostics must not affect resource ownership

    original_status = session._status
    original_listed = session._listed
    original_close = session.close
    api = session._api

    class TracedApi:
        def __getattr__(self, name):
            return getattr(api, name)

        def RasHangUpW(self, handle):
            emit('Stage', 5)  # entering native hangup
            result = api.RasHangUpW(handle)
            emit('HangResult', int(result))
            emit('Stage', 6)  # native hangup returned
            return result

    def status():
        emit('Stage', 1)  # entering native status
        try:
            result = original_status()
        except Exception:
            emit('Stage', 10)
            raise
        emit('StatusValid', int(result is not None))
        if result is not None:
            emit('StatusState', int(result[0]))
            emit('StatusError', int(result[1]))
        emit('StatusObserved', int(session._status_observed))
        emit('Stage', 2)
        return result

    def listed():
        emit('Stage', 3)
        try:
            result = original_listed()
        except Exception:
            emit('Stage', 11)
            raise
        emit('Listed', int(result))
        emit('Stage', 4)
        return result

    def close(*args, **kwargs):
        emit('Stage', 7)
        try:
            result = original_close(*args, **kwargs)
        except Exception:
            emit('HungUp', int(session._hung_up))
            emit('StatusObserved', int(session._status_observed))
            emit('CloseResult', 2)
            raise
        emit('CloseResult', 1)
        emit('Stage', 8)
        return result

    session._api = TracedApi()
    session._status = status
    session._listed = listed
    session.close = close
    return session
