# Разработка CSL-VPN

## Локальный стенд

```bash
# сервер (демо-данные, lab-режим)
cd server && python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt pytest
uvicorn cslvpn.main:app --no-proxy-headers --reload --port 8000

# клиент
cd client && python3 -m pytest -q
python -m cslvpn_client --cli --server http://127.0.0.1:8000 networks
```

Логин в панель: `admin` / `Admin!2345` (переопределяется `CSLVPN_ADMIN_*`).

## Тесты

```bash
cd server && python3 -m pytest -q          # 64 теста
cd client && python3 -m pytest -q          # 19 тестов (нужен запущенный сервер)
CSLVPN_TEST_SERVER=http://127.0.0.1:8000 python3 -m pytest client/tests -q
```

## Соглашения

* Python 3.10+, типизация, `from __future__ import annotations`.
* Ветка на задачу, осмысленные коммиты (`feat:`, `fix:`, `docs:`).
* Новый протокол = новый адаптер в `protocols.py` + тест + запись в `SOFTETHER_PROTOCOLS`/фабрике.
* Изменения схемы БД сопровождаются миграцией (пока `create_all`, далее Alembic).
* Всё, что меняет состояние, пишется в журнал через `service.audit(...)`.
* Секреты — только в `/etc/cslvpn/server.env`, никогда в репозитории.
