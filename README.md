# CSL-VPN

**Аналог Radmin VPN для корпоративного использования**: собственный сервер на Ubuntu 26.04 с админ-панелью
и клиенты для Windows 10/11/Server 2016+, Ubuntu 24.04/26.04 и Rocky Linux 9/10.
Мультипротокольный транспорт: **WireGuard** + **SoftEther VPN** (SSTP/443, L2TP/IPsec, собственный UDP),
автоматическая регистрация устройств по коду приглашения, выпадающий список сетей в установщике.

Панель: `https://v.csl.by` · API: `/api/v1` · Документы API: `/api/docs`

---

## Что уже работает (MVP этого репозитория)

| Блок | Состояние |
|---|---|
| Сервер (FastAPI + SQLAlchemy, SQLite/PostgreSQL) | ✅ сети, IPAM, устройства, токены, аудит, роли |
| Админ-панель (Jinja2, тёмная тема, без JS-сборки) | ✅ дашборд, сети, устройства, приглашения, заявки, журнал, настройки |
| WireGuard: генерация ключей, серверные и клиентские конфиги, применение (`wg syncconf`) | ✅ режимы `lab`/`real` |
| SoftEther: хабы и учётные записи, профили SSTP/L2TP/OpenVPN/SE-UDP | ✅ режимы `lab`/`real` |
| Регистрация клиента по API, heartbeat, статистика, блокировка | ✅ |
| Заявка «＋ Добавить новую сеть» из установщика → одобрение в панели | ✅ |
| Клиент: GUI (Tkinter) + CLI, Win/Ubuntu/Rocky, dry-run | ✅ (GUI требует графической сессии) |
| Пакеты: MSI/Inno Setup, .deb, .rpm, systemd, polkit | ✅ сборочные скрипты |
| Тесты | ✅ 64 серверных + 19 клиентских |
| Документация | `docs/` — архитектура, адресация, API, установка, безопасность, roadmap |

## Быстрый старт (стенд, 2 минуты)

```bash
# 1. сервер
cd server
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
uvicorn cslvpn.main:app --host 0.0.0.0 --port 8000
# панель: http://127.0.0.1:8000  → admin / Admin!2345  (демо-данные включены)

# 2. клиент (второй терминал)
cd client
python -m cslvpn_client --cli --server http://127.0.0.1:8000 networks
python -m cslvpn_client --cli enroll --network ofis-minsk --protocol wireguard
CSLVPN_DRY_RUN=1 python -m cslvpn_client --cli connect --foreground
```

`CSLVPN_DRY_RUN=1` — туннель не поднимается, но весь цикл (регистрация → конфиг → heartbeat → статистика
в панели) проходит. Для реального туннеля нужен `wireguard-tools` и права root/CAP_NET_ADMIN.

## Установка в бой

```bash
sudo ./scripts/install-server.sh --domain v.csl.by --email admin@csl.by
```

Скрипт ставит Python/nginx/certbot/WireGuard, собирает и запускает SoftEther, создаёт systemd-юниты,
выпускает TLS-сертификат, настраивает ufw и генерирует пароль администратора в `/etc/cslvpn/server.env`.

Клиенты:

```bash
./scripts/build-client-deb.sh 0.1.0     # Ubuntu 24/26
./scripts/build-client-rpm.sh 0.1.0     # Rocky 9/10
powershell -File scripts\build-client-windows.ps1 -Version 0.1.0   # Windows MSI/Setup.exe
```

Подробности: [docs/install-server.md](docs/install-server.md), [docs/client-install.md](docs/client-install.md).

## Структура репозитория

```
server/
  cslvpn/            ядро сервера: модели, IPAM, протоколы, API, админка, аудит
  templates/ static/ админ-панель (Jinja2 + CSS)
  tests/             64 теста: IPAM, криптография, сервисы, API, панель
client/
  cslvpn_client/     клиент: api, core, tunnel (WireGuard/SoftEther/L2TP), GUI (Tkinter), CLI
  tests/             19 тестов клиента (в т.ч. против живого сервера)
scripts/             install-server.sh, сборка MSI/DEB/RPM
packaging/           windows (WiX, Inno Setup), debian, rpm
deploy/server/       systemd-юниты, nginx, SoftEther unit
docs/                архитектура, сеть, API, безопасность, roadmap, вопросы
```

## Почему такая связка протоколов

| Протокол | Плюсы | Минусы | Роль в CSL-VPN |
|---|---|---|---|
| **WireGuard** | максимальная скорость, минимум кода, ядро Linux, все ОС | UDP/51820 заметен DPI, ключи без паролей | **основной** транспорт |
| **SoftEther SSTP/443** | TLS-порт 443, обходит блокировки, стабилен на Windows | медленнее, TCP-over-TCP | **резервный** для «сложных» сетей |
| **SoftEther L2TP/IPsec** | нативный клиент Windows без ПО | PSK слабее, UDP/500,1701 | «подключайся без установки» |
| SoftEther SE-UDP / OpenVPN | UDP-акселерация, мобильные клиенты | нужен клиент SoftEther | опция |
| AmneziaWG (обфусцированный WG) | обход DPI при скорости WG | патченное ядро/клиент | следующий шаг (см. roadmap) |
| Xray/VLESS+Reality | максимальная маскировка | не L3-VPN «из коробки», сложнее | резерв на будущее |

Сервер одновременно обслуживает все протоколы: одна сеть = один L3-сегмент + набор листенеров
(`Listener`), клиент переключает протокол без переустановки и перерегистрации.

## Открытые вопросы к заказчику

1. **Сетевая адресация** — черновик и варианты в [docs/addressing.md](docs/addressing.md).
2. Ожидаемое число устройств и сетей (влияет на выбор PostgreSQL, HA и лицензирование SoftEther).
3. Нужны ли мобильные клиенты (iOS/Android) в первой очереди.
4. Интеграция с AD/LDAP/Keycloak для входа в панель и клиента.
5. Резервирование: второй узел + плавающий адрес или DNS-балансировка?
6. Требования к глубокому аудиту (хранение сессий, экспорт в SIEM).

Полный список и принятые решения — [docs/decisions.md](docs/decisions.md).
