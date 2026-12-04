"""WireGuard reconciliation must not roll agent presence back to an old handshake."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from cslvpn import sync_wireguard as sync
from cslvpn.config import settings
from cslvpn.models import Network
from cslvpn.service import create_member, create_network


def test_wireguard_sync_preserves_newer_heartbeat_and_offline(db, monkeypatch, tmp_path):
    net = create_network(db, name="Sync Presence", cidr="10.179.0.0/24", admin="test")
    member, _ = create_member(db, network=net, hostname="sync-presence", admin="test")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    member.status = "online"
    member.last_seen_at = now
    member.last_handshake_at = now
    db.commit()
    old_setting = settings.wg_mode
    object.__setattr__(settings, "wg_mode", "real")
    config = tmp_path / "wg.conf"
    config.touch()
    handshake = now - timedelta(minutes=8)
    class Adapter:
        config_path = config
        def __init__(self, *args):
            pass
        def dump_peer_stats(self):
            return {member.wg_public_key: {"rx": 10, "tx": 20, "endpoint": "",
                                           "handshake": int(handshake.timestamp())}}
    monkeypatch.setattr(sync, "WireGuardAdapter", Adapter)
    monkeypatch.setattr(sync, "render_network_server_config", lambda *args: None)
    monkeypatch.setattr(sync, "apply_server_config", lambda *args: (True, ""))
    # Limit reconciliation to this test network; other tests share this database.
    monkeypatch.setattr(sync, "select", lambda model: select(model).where(Network.id == net.id)
                        if model is Network else select(model))
    try:
        sync.sync_wireguard(db)
        db.refresh(member)
        assert member.last_seen_at == now
        assert member.last_handshake_at == now
        assert member.status == "online"
        member.status = "offline"
        db.commit()
        sync.sync_wireguard(db)
        db.refresh(member)
        assert member.status == "offline"
        assert member.last_seen_at == now
        handshake = now + timedelta(seconds=1)
        sync.sync_wireguard(db)
        db.refresh(member)
        assert member.status == "online"
        assert member.last_seen_at == handshake
        member.status = "blocked"
        db.commit()
        handshake += timedelta(seconds=1)
        sync.sync_wireguard(db)
        db.refresh(member)
        assert member.status == "blocked"
    finally:
        object.__setattr__(settings, "wg_mode", old_setting)
