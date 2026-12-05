"""Strict JSON protocol for the experimental local service channel.

Health, a redacted snapshot and restricted settings are supported. Optional
application settings exist only in the isolated service-core test mode. No
paths, shell, profile configuration or secrets are accepted.
"""
from __future__ import annotations

import json

MAX_MESSAGE = 4096
PROTOCOL_VERSION = 1


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate request field")
        result[key] = value
    return result


def response_for(data: bytes, snapshot_provider=None, preferences=None, application=None) -> bytes:
    """Process one bounded frame without returning input data or exceptions."""
    try:
        if not data or len(data) > MAX_MESSAGE:
            raise ValueError("bad length")
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object)
        if not isinstance(value, dict) or type(value.get("version")) is not int or value["version"] != PROTOCOL_VERSION:
            raise ValueError("bad request")
        method = value.get("method")
        if type(method) is not str:
            raise ValueError("bad method")
        required = {"version", "method"}
        if method in {"set_preferences", "set_app_settings"}:
            required |= {"changes"}
        elif method in {"set_network_auto_connect", "set_tunnel_desired"}:
            required |= {"slug", "enabled"}
        elif method == "set_network_office":
            required |= {"slug", "changes"}
        elif method == "remove_inactive_network":
            required |= {"slug"}
        elif method == "set_network_protocol":
            required |= {"slug", "protocol"}
        elif method == "discovery_status":
            required |= {"job_id"}
        elif method == "set_server":
            required |= {"server"}
        elif method == "start_enrollment":
            required |= {"enrollment"}
        elif method == "enrollment_status":
            required |= {"job_id"}
        if set(value) != required:
            raise ValueError("bad arguments")
        if method == "status":
            capabilities = ["status"] + (["app_snapshot"] if snapshot_provider else [])
            if preferences:
                capabilities += ["get_preferences", "set_preferences"]
            if application:
                capabilities += ["get_app_settings", "set_app_settings", "set_network_auto_connect",
                                 "start_discovery", "discovery_status", "get_server", "set_server",
                                 "set_network_office", "set_network_protocol", "remove_inactive_network"]
                if getattr(application, 'supports_tunnels', False):
                    capabilities += ["set_tunnel_desired"]
                if getattr(application, 'supports_enrollment', False):
                    capabilities += ["start_enrollment", "enrollment_status", "enrollment_recovery",
                                     "acknowledge_saved_enrollment"]
            result = {"ok": True, "version": PROTOCOL_VERSION,
                      "service": "running", "capabilities": capabilities}
        elif method == "app_snapshot" and snapshot_provider:
            try:
                app = snapshot_provider()
                if preferences:
                    app["preferences"] = preferences.get()
                result = {"ok": True, "version": PROTOCOL_VERSION, "app": app}
            except Exception:
                result = {"ok": False, "error": "application state unavailable"}
        elif method == "get_server" and application:
            try:
                result = {"ok": True, "version": PROTOCOL_VERSION, "server": application.get_server()}
            except Exception:
                result = {"ok": False, "error": "server setting unavailable"}
        elif method == "set_server" and application:
            try:
                result = {"ok": True, "version": PROTOCOL_VERSION, "server": application.set_server(value["server"])}
            except ValueError:
                raise
            except Exception:
                result = {"ok": False, "error": "server setting unavailable"}
        elif method == "start_discovery" and application:
            try:
                result = {"ok": True, "version": PROTOCOL_VERSION, "job_id": application.start_discovery()}
            except Exception:
                result = {"ok": False, "error": "discovery unavailable"}
        elif method == "discovery_status" and application:
            try:
                result = {"ok": True, "version": PROTOCOL_VERSION,
                          "job": application.discovery_status(value["job_id"])}
            except ValueError:
                raise
            except Exception:
                result = {"ok": False, "error": "discovery unavailable"}
        elif method == "start_enrollment" and application and getattr(application, 'supports_enrollment', False):
            try:
                enrollment = value["enrollment"]
                if type(enrollment) is not dict or set(enrollment) != {"slug", "protocol", "token", "email", "password"}:
                    raise ValueError('invalid enrollment request')
                job_id = application.start_enrollment(enrollment['slug'], enrollment['protocol'],
                                                      enrollment['token'], enrollment['email'], enrollment['password'])
                result = {"ok": True, "version": PROTOCOL_VERSION, "job_id": job_id}
            except ValueError:
                raise
            except Exception:
                result = {"ok": False, "error": "enrollment unavailable"}
        elif method == "enrollment_status" and application and getattr(application, 'supports_enrollment', False):
            try:
                result = {"ok": True, "version": PROTOCOL_VERSION, "job": application.enrollment_status(value['job_id'])}
            except ValueError:
                raise
            except Exception:
                result = {"ok": False, "error": "enrollment unavailable"}
        elif method in {"enrollment_recovery", "acknowledge_saved_enrollment"} and application and getattr(application, 'supports_enrollment', False):
            try:
                recovery = (application.enrollment_recovery() if method == 'enrollment_recovery'
                            else application.acknowledge_saved_enrollment())
                result = {"ok": True, "version": PROTOCOL_VERSION, "recovery": recovery}
            except Exception:
                result = {"ok": False, "error": "enrollment unavailable"}
        elif method == "remove_inactive_network" and application:
            try:
                application.remove_inactive_network(value['slug'])
                result = {"ok": True, "version": PROTOCOL_VERSION, "removed": True}
            except ValueError:
                raise
            except Exception:
                result = {"ok": False, "error": "network unavailable"}
        elif method == "set_network_protocol" and application:
            try:
                protocol = application.update_network_protocol(value["slug"], value["protocol"])
                result = {"ok": True, "version": PROTOCOL_VERSION, "protocol": protocol}
            except ValueError:
                raise
            except Exception:
                result = {"ok": False, "error": "network setting unavailable"}
        elif method == "set_network_office" and application:
            try:
                network = application.update_network_office(value["slug"], value["changes"])
                result = {"ok": True, "version": PROTOCOL_VERSION, "office": network}
            except ValueError:
                raise
            except Exception:
                result = {"ok": False, "error": "network setting unavailable"}
        elif method == "set_tunnel_desired" and application and getattr(application, 'supports_tunnels', False):
            try:
                tunnel = application.set_tunnel_desired(value['slug'], value['enabled'])
                result = {"ok": True, "version": PROTOCOL_VERSION, "tunnel": tunnel}
            except ValueError:
                raise
            except Exception:
                result = {"ok": False, "error": "tunnel unavailable"}
        elif method == "set_network_auto_connect" and application:
            try:
                network = application.update_network_auto_connect(value["slug"], value["enabled"])
                result = {"ok": True, "version": PROTOCOL_VERSION, "network": network}
            except ValueError:
                raise
            except Exception:
                result = {"ok": False, "error": "network setting unavailable"}
        elif method == "get_app_settings" and application:
            try:
                result = {"ok": True, "version": PROTOCOL_VERSION, "settings": application.get_settings()}
            except Exception:
                result = {"ok": False, "error": "application settings unavailable"}
        elif method == "set_app_settings" and application:
            try:
                result = {"ok": True, "version": PROTOCOL_VERSION,
                          "settings": application.update_settings(value["changes"])}
            except ValueError:
                raise
            except Exception:
                result = {"ok": False, "error": "application settings unavailable"}
        elif method == "get_preferences" and preferences:
            result = {"ok": True, "version": PROTOCOL_VERSION, "preferences": preferences.get()}
        elif method == "set_preferences" and preferences:
            try:
                updated = preferences.update(value["changes"])
                result = {"ok": True, "version": PROTOCOL_VERSION, "preferences": updated}
            except ValueError:
                raise
            except Exception:
                result = {"ok": False, "error": "preferences unavailable"}
        else:
            raise ValueError("unknown method")
        encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_MESSAGE:
            return b'{"ok":false,"error":"response too large"}'
        return encoded
    except (ValueError, UnicodeError, RecursionError):
        return b'{"ok":false,"error":"invalid request"}'


def response_for_unprivileged(data: bytes, snapshot_provider=None) -> bytes:
    """Strict local-user read-only view; never dispatch with an application."""
    try:
        if not data or len(data) > MAX_MESSAGE:
            raise ValueError('bad request')
        value = json.loads(data.decode('utf-8'), object_pairs_hook=_unique_object)
        if (type(value) is not dict or set(value) != {'version', 'method'}
                or type(value['version']) is not int or value['version'] != PROTOCOL_VERSION
                or value['method'] not in {'status', 'app_snapshot'}):
            raise ValueError('bad request')
        return response_for(data, snapshot_provider)
    except (ValueError, UnicodeError, RecursionError, TypeError):
        return b'{"ok":false,"error":"invalid request"}'
