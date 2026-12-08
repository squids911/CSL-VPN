# CSL-VPN

**Аналог Radmin VPN для корпоративного использования**: собственный сервер на Ubuntu 26.04 с админ-панелью
и клиенты для Windows 10/11/Server 2016+, Ubuntu 24.04/26.04, Rocky Linux 9/10 и **Android**.
В проекте предусмотрены WireGuard и варианты подключений SoftEther/IPsec; наличие профиля
или конфигурации не означает готовность клиентского транспорта. Сервер выбирает **один** стек
L2TP/IPsec: SoftEther **или** xl2tpd + strongSwan, поскольку они используют общие UDP-порты.
Поддержка и проверенность протоколов зависят от режима сервера и версии клиента.
Присоединение к сети — по **мастер-паролю** (или персональному коду приглашения),
выпадающий список сетей в установщике, QR-код для Android.
Сеть даёт **связанность устройств внутри подсети по IP** (без выхода в интернет через VPN).
TLS панели — на внешнем **Nginx Proxy Manager**.

Панель: `https://v.csl.by` · API: `/api/v1` · Документы API: `/api/docs`

---

## Состав проекта и ограничения

**Статус Windows-службы:** она экспериментальная. Подключены пути WireGuard,
нативного L2TP/IPsec, SoftEther L2TP и SSTP, но испытания реального трафика,
надёжного восстановления RAS и переходов между сетями не завершены. OpenVPN и
нативный SoftEther/UDP в Windows-службу **не подключены**. Автоматический выбор
офисного/публичного WireGuard — прототип, не функция готового релиза. CI smoke с
имитацией или loopback не подтверждает работу в рабочей сети.


| Блок | Состояние |
|---|---|
| Сервер (FastAPI + SQLAlchemy, SQLite/PostgreSQL) | ✅ сети, IPAM, устройства, токены, аудит, роли |
| Админ-панель (Jinja2, тёмная тема, без JS-сборки) | ✅ дашборд, сети, устройства, приглашения, заявки, журнал, настройки |
| WireGuard: генерация ключей, серверные и клиентские конфиги, применение (`wg syncconf`) | ✅ режимы `lab`/`real` |
| SoftEther: хабы и учётные записи, профили SSTP/L2TP/OpenVPN/SE-UDP | ✅ режимы `lab`/`real` |
| Регистрация клиента по API, heartbeat, статистика, блокировка | ✅ |
| Заявка «＋ Добавить новую сеть» из установщика → одобрение в панели | ✅ |
| Мастер-пароль сети (нормализация регистра/дефисов, смена и генерация в панели) | ✅ |
| Android: WireGuard (QR/.conf), L2TP/IPsec PSK, OpenVPN, SSTP | ✅ onboarding-страница и API |
| Клиент: GUI (PySide6) + CLI, Win/Ubuntu/Rocky, dry-run | Код и сборочные скрипты; доступность протоколов зависит от платформы |
| Windows-клиент и экспериментальная служба | WireGuard и RAS требуют проверок на целевых машинах; см. ограничения выше |
| Маршруты только внутрь сети (split tunnel, без `0.0.0.0/0`) | ✅ клиент + сервер |
| Удалённое развёртывание с ПК по SSH (PowerShell) | ✅ `scripts/Deploy-CslVpn.ps1`, `Connect-CslServer.ps1` |
| Развёртывание «одной командой» с ключом и паролем панели | ✅ `scripts/Bootstrap-CslVpn.ps1` |
| Установка прямо по SSH (git по deploy key/токену, архив, `--update`) | ✅ `scripts/bootstrap-ssh.sh`, `scripts/install-server.sh` |
| Агент настройки клиента на ПК + диагностика | ✅ `scripts/Start-CslVpnAgent.ps1`, `Get-CslVpnDiagnostics.ps1` |
| Порты протоколов: WireGuard — свой у каждой сети; узловые (SSTP 4443 и др.) — общие, только вкл/выкл | ✅ панель → Сеть → «Протоколы и порты» |
| Пакеты: MSI/Inno Setup, .deb, .rpm, systemd, polkit | ✅ сборочные скрипты |
| Режим сети: только связанность устройств внутри подсети, без NAT и транзита | ✅ (по умолчанию) |
| TLS: внешний Nginx Proxy Manager (Let's Encrypt), панель на `:8080` | ✅ |
| Тесты | `server/tests/` и `client/tests/`; количество и охват зависят от конфигурации |
| Сборка установщиков в CI (Windows MSI/Setup.exe, .deb, .rpm) | ✅ `.github/workflows/ci.yml`, `release.yml` |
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

**С вашего ПК (PowerShell), удалённо по SSH:**

```powershell
# скрипт спросит пароль SSH (или используйте -IdentityFile)
.\scripts\Deploy-CslVpn.ps1 -Server 185.10.20.30 -Domain v.csl.by -Email admin@csl.by

# повседневные операции
.\scripts\Connect-CslServer.ps1 -Server v.csl.by -Command "wg show; systemctl status softether-vpnserver --no-pager"
```

Подробно: [docs/deploy-remote.md](docs/deploy-remote.md).

**Или прямо на сервере:**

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

Или **без своего ПК** — сборка в GitHub Actions, готовые файлы в Artifacts/Releases:
[`docs/ci-cd.md`](docs/ci-cd.md).

Готовые установщики раздаёт сам сервер — страница `https://v.csl.by/install`.
Залить свежую сборку одной командой:
`bash scripts/upload-client-artifacts.sh -H <IP> -p <порт> -u root -k <ключ> --branch <ветка>`
(подробно — [`docs/upload-clients.md`](docs/upload-clients.md)).

Подробности: [docs/install-server.md](docs/install-server.md), [docs/client-install.md](docs/client-install.md).

## Структура репозитория

```
server/
  cslvpn/            ядро сервера: модели, IPAM, протоколы, API, админка, аудит
  templates/ static/ админ-панель (Jinja2 + CSS)
  tests/             тесты IPAM, криптографии, сервисов, API и панели
client/
  cslvpn_client/     клиент: api, core, tunnel (WireGuard/SoftEther/L2TP), GUI (PySide6), CLI
  tests/             тесты клиента (в т.ч. против тестового сервера)
scripts/             install-server.sh, Deploy-CslVpn.ps1 (SSH), сборка MSI/DEB/RPM
packaging/           windows (WiX, Inno Setup), debian, rpm
deploy/server/       systemd-юниты, nginx, SoftEther unit, cslvpn-l2tp-setup.sh
docs/                архитектура, сеть, API, безопасность, roadmap, вопросы
```

## Почему такая связка протоколов

| Протокол | Плюсы | Минусы | Роль в CSL-VPN |
|---|---|---|---|
| **WireGuard** | максимальная скорость, минимум кода, ядро Linux, все ОС | UDP/51820 заметен DPI, ключи без паролей | **основной** транспорт |
| **SoftEther SSTP** | TLS-порт (4443), обходит блокировки, стабилен на Windows | медленнее, TCP-over-TCP | **резервный** для «сложных» сетей |
| **L2TP/IPsec (нативный)** | без ПО на Windows/Android/iOS, свой стек xl2tpd+strongSwan | PSK слабее сертификатов | «подключайся без установки» |
| **SoftEther L2TP/IPsec** | реализация внутри хаба SoftEther | требует SoftEther-сервер | альтернативный вход |
| SoftEther SE-UDP / OpenVPN | UDP-акселерация, Android через OpenVPN | нужен клиент | опция |
| AmneziaWG (обфусцированный WG) | обход DPI при скорости WG | патченное ядро/клиент | следующий шаг (см. roadmap) |
| Xray/VLESS+Reality | максимальная маскировка | не L3-VPN «из коробки», сложнее | резерв на будущее |

Доступные слушатели зависят от конфигурации сервера и установленного ПО. Два варианта
L2TP/IPsec на одном узле взаимно исключаются. Переключение и работоспособность
каждого клиентского транспорта требуют отдельной проверки; конфиг сам по себе не
является доказательством соединения.

## Принятые решения заказчика (декабрь 2026)

| Вопрос | Решение |
|---|---|
| Протоколы | Целевой набор: WireGuard, SSTP, L2TP/IPsec, OpenVPN и SoftEther UDP; реализации и доступность различаются, стек L2TP выбирается один |
| Адресация | пул **10.255.0.0/16**, пиковая нагрузка **~300 устройств** (`/24` на сеть, до 256 сетей) |
| IPv6 | **не нужен** (явно выключен) |
| Мобильные клиенты | **только Android** (WireGuard + L2TP/IPsec PSK + OpenVPN + SSTP) |
| Присоединение к сети | **мастер-пароль** сети (персональные коды приглашения сохранены как альтернатива) |
| Развёртывание | SSH на сервер (Ubuntu 26.04) + запуск агента с ПК в PowerShell |

Осталось уточнить (не блокирует работу): AD/LDAP для панели, резервирование второго узла,
срок хранения журналов, принудительность обновлений клиента — см. [docs/decisions.md](docs/decisions.md).

Полный список и принятые решения — [docs/decisions.md](docs/decisions.md).
