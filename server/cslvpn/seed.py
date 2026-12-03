"""Демо-данные для стенда (CSLVPN_DEMO=1 по умолчанию).

Создаёт три сети и несколько устройств, чтобы панель и клиент были
наполнены сразу после установки. В продакшене: CSLVPN_DEMO=0.
"""
from __future__ import annotations

import random
from datetime import timedelta

from sqlalchemy.orm import Session

from .models import AuditEvent, Member, Network, User, utcnow
from .service import create_member, create_network


def seed_demo(db: Session) -> None:
    offices = create_network(
        db,
        name="Офис Минск",
        cidr="10.255.0.0/24",
        description="Основной офис: связанность устройств внутри подсети 10.255.0.0/24",
        allow_internet=False,
        allow_lan=True,
        dns_servers="1.1.1.1, 8.8.8.8",
        master_password="CSL-OFFICE-2026",
        master_password_hint="у администратора офиса",
        admin="bootstrap",
    )
    dev = create_network(
        db,
        name="Разработка",
        cidr="10.255.10.0/24",
        description="Инженерный сегмент: сплит-туннель, только внутренние подсети",
        allow_internet=False,
        split_tunnel_cidrs="10.0.0.0/8, 172.16.0.0/12",
        master_password="CSL-DEV-2026",
        master_password_hint="в тикете DevOps",
        admin="bootstrap",
    )
    create_network(
        db,
        name="Филиал Гомель",
        cidr="10.255.20.0/24",
        description="Удалённый филиал, доступ только по приглашению",
        allow_internet=False,
        is_hidden=True,
        master_password="CSL-GOMEL-2026",
        master_password_hint="только для филиала",
        admin="bootstrap",
    )

    users = []
    for mail, name in [
        ("a.petrov@csl.by", "Алексей Петров"),
        ("m.ivanova@csl.by", "Мария Иванова"),
        ("s.kozlov@csl.by", "Сергей Козлов"),
    ]:
        u = User(email=mail, display_name=name)
        db.add(u)
        users.append(u)
    db.commit()

    demo = [
        (offices, "DESKTOP-AP7Q2", "windows", "x64", "a.petrov", "online", "10.255.0.0"),
        (offices, "BOOK-MARIA", "windows", "x64", "m.ivanova", "offline", "10.255.0.0"),
        (offices, "srv-nas-01", "linux", "x64", None, "online", "10.255.0.0"),
        (dev, "dev-kozlov", "linux", "x64", "s.kozlov", "online", "10.255.10.0"),
        (dev, "WIN-SRV-2016", "windows", "x64", None, "offline", "10.255.10.0"),
    ]
    rnd = random.Random(42)
    for net, host, os_name, arch, owner, status, _ in demo:
        user = next((u for u in users if owner and u.email.startswith(owner)), None)
        member, _secrets = create_member(
            db,
            network=net,
            hostname=host,
            device_os=os_name,
            device_arch=arch,
            protocol="wireguard",
            user=user,
            admin="bootstrap",
        )
        member.status = status
        if status == "online":
            member.last_seen_at = utcnow() - timedelta(seconds=rnd.randint(5, 60))
            member.last_endpoint = f"95.46.{rnd.randint(1, 250)}.{rnd.randint(2, 250)}:{rnd.randint(1024, 65000)}"
            member.rx_bytes = rnd.randint(10**6, 10**9)
            member.tx_bytes = rnd.randint(10**6, 10**9)
        else:
            member.last_seen_at = utcnow() - timedelta(hours=rnd.randint(2, 96))
    db.commit()

    db.add(
        AuditEvent(
            actor="bootstrap",
            action="system.seed",
            target="demo",
            details="Созданы демонстрационные сети и устройства",
            source="system",
        )
    )
    db.commit()
