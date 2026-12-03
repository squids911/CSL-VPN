# Установка серверной части (Ubuntu 26.04 LTS)

## 1. Требования

| Параметр | Минимум | Рекомендуется |
|---|---|---|
| CPU | 2 vCPU | 4 vCPU (шифрование WireGuard/SoftEther) |
| RAM | 2 ГБ | 4 ГБ |
| Диск | 20 ГБ | 40 ГБ + бэкап БД |
| Сеть | публичный IPv4 | IPv4 + IPv6, 1 Гбит/с |
| ОС | Ubuntu 24.04/26.04 | Ubuntu 26.04 LTS, kernel с WireGuard |

Порты: `443/tcp` (панель + SSTP), `80/tcp` (ACME), `51820+N/udp` (WireGuard, по одному на сеть),
`1701/udp` + `500/udp` + `4500/udp` (L2TP/IPsec — SoftEther и нативный), `1194/udp` (OpenVPN),
`52000+N/udp` (нативный L2TP по сетям), `5555/udp` (SE-UDP).

## 2. Автоматическая установка

```bash
git clone https://github.com/squids911/CSL-VPN.git
cd CSL-VPN
sudo ./scripts/install-server.sh --domain v.csl.by --email admin@csl.by
```

Что делает скрипт:

1. Ставит пакеты: Python, nginx, certbot, WireGuard, strongSwan, ufw, инструменты сборки.
2. Создаёт системного пользователя `cslvpn` и разворачивает код в `/opt/cslvpn`.
3. Готовит venv и зависимости (`server/requirements.txt`).
4. Генерирует `/etc/cslvpn/server.env` со случайным `CSLVPN_SECRET` и паролем админа.
5. Настраивает **нативный L2TP/IPsec** (`deploy/server/cslvpn-l2tp-setup.sh`: xl2tpd + strongSwan,
   include-директивы, NAT, sysctl) и собирает/запускает **SoftEther VPN Server** (~5 минут).
6. Включает `cslvpn-server.service` и таймер `cslvpn-wg-sync.timer`.
7. Настраивает nginx как reverse proxy и выпускает сертификат Let's Encrypt.
8. Включает `ufw` и `ip_forward`.

После установки: `https://v.csl.by` → логин `admin`, пароль — в `/etc/cslvpn/server.env`
(`CSLVPN_ADMIN_PASSWORD`). **Смените пароль** на странице «Настройки».

## 3. Ручная установка (если нужен контроль)

```bash
sudo apt update
sudo apt install -y python3 python3-venv nginx certbot python3-certbot-nginx \
                   wireguard wireguard-tools strongswan iptables
sudo useradd --system --home /opt/cslvpn --shell /usr/sbin/nologin cslvpn
sudo git clone https://github.com/squids911/CSL-VPN.git /opt/cslvpn
cd /opt/cslvpn
sudo python3 -m venv .venv && sudo .venv/bin/pip install -r server/requirements.txt
sudo mkdir -p /var/lib/cslvpn /etc/cslvpn && sudo chown -R cslvpn:cslvpn /var/lib/cslvpn

sudo tee /etc/cslvpn/server.env >/dev/null <<'EOF'
CSLVPN_DOMAIN=v.csl.by
CSLVPN_PUBLIC_URL=https://v.csl.by
CSLVPN_DATA=/var/lib/cslvpn
CSLVPN_DB=sqlite:////var/lib/cslvpn/cslvpn.db
CSLVPN_SECRET=замените-на-64-символа
CSLVPN_ADMIN_USER=admin
CSLVPN_ADMIN_PASSWORD=замените-на-стойкий-пароль
CSLVPN_WG_MODE=real
CSLVPN_SE_MODE=real
CSLVPN_COOKIE_SECURE=1
CSLVPN_DEMO=0
EOF
sudo chmod 600 /etc/cslvpn/server.env

sudo cp deploy/server/cslvpn-server.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now cslvpn-server
```

nginx: скопируйте `deploy/server/nginx-cslvpn.conf`, замените `__DOMAIN__`, включите сайт,
затем `sudo certbot --nginx -d v.csl.by`.

## 4. Переменные окружения

| Переменная | По умолчанию | Описание |
|---|---|---|
| `CSLVPN_DOMAIN` | `v.csl.by` | домен, отдаётся клиентам как endpoint |
| `CSLVPN_DATA` | `data` | каталог БД и сгенерированных конфигов |
| `CSLVPN_DB` | SQLite в `DATA` | `postgresql+psycopg://user:pass@host/db` |
| `CSLVPN_SECRET` | dev-значение | ключ подписи и шифрования секретов (>= 32 символа) |
| `CSLVPN_ADMIN_USER` / `_PASSWORD` | admin / Admin!2345 | создаются при первом старте |
| `CSLVPN_WG_MODE` | `lab` | `real` — применять WireGuard |
| `CSLVPN_SE_MODE` | `lab` | `real` — управлять SoftEther через `vpncmd` |
| `CSLVPN_L2TP_MODE` | `lab` | `real` — применять нативный L2TP/IPsec (xl2tpd+strongSwan) |
| `CSLVPN_MASTER_PASSWORD_REQUIRED` | `1` | `0` — разрешить сети без мастер-пароля |
| `CSLVPN_SSTP_PORT` | `443` | порт SSTP для новых сетей (443 занят HTTPS панели → 4443/992) |
| `CSLVPN_WG_PORT` | `51820` | базовый UDP-порт (сеть N → 51820+N) |
| `CSLVPN_COOKIE_SECURE` | `0` | `1` за HTTPS |
| `CSLVPN_DEMO` | `1` | демо-сети; **выключить в бою** |
| `CSLVPN_STORE_KEYS` | `1` | хранить приватные ключи клиентов в зашифрованном виде |

## 5. Нативный L2TP/IPsec (отдельно от SoftEther)

```bash
sudo ./deploy/server/cslvpn-l2tp-setup.sh       # идемпотентно
sudo ./deploy/server/cslvpn-l2tp-setup.sh   # повторный запуск безопасен
```

Скрипт ставит `xl2tpd`/`strongSwan`, добавляет в `/etc/ipsec.conf` и `/etc/ipsec.secrets`
строки `include /etc/ipsec.d/cslvpn/*` (с пометкой `cslvpn managed`, перед правкой — `.bak`),
включает `ip_forward`, NAT `10.255.0.0/16` и порты `500/4500/1701 udp`.

Файлы конкретных сетей генерирует приложение при `CSLVPN_L2TP_MODE=real`:
`/etc/ipsec.d/cslvpn/<slug>.conf`, `/etc/xl2tpd/xl2tpd-<slug>.conf`,
`/etc/ppp/options.cslvpn-<slug>`, `/etc/ppp/chap-secrets.d/<slug>`.
PSK — на сеть (виден в панели), учётные записи — по устройству (MSCHAPv2).

Проверка:
```bash
ipsec statusall | head -20
systemctl status xl2tpd strongswan-starter --no-pager
journalctl -u xl2tpd -n 30 --no-pager
```

## 6. PostgreSQL вместо SQLite (свыше ~500 устройств)

```bash
sudo apt install -y postgresql
sudo -u postgres createuser cslvpn -P
sudo -u postgres createdb cslvpn -O cslvpn
# /etc/cslvpn/server.env:
CSLVPN_DB=postgresql+psycopg://cslvpn:ПАРОЛЬ@127.0.0.1/cslvpn
sudo .venv/bin/pip install "psycopg[binary]"
sudo systemctl restart cslvpn-server
```

## 7. Проверка после установки

```bash
systemctl status cslvpn-server
curl -s https://v.csl.by/api/v1/health          # {"status":"ok",...}
wg show                                          # интерфейсы csl1, csl2 …
/opt/cslvpn/.venv/bin/python -m cslvpn.sync_wireguard --dry-run
journalctl -u cslvpn-server -n 50 --no-pager
```

## 8. Обновление и бэкап

```bash
# обновление
sudo /opt/cslvpn/scripts/install-server.sh --domain v.csl.by   # идемпотентно

# бэкап (БД + ключи + конфиги)
sudo tar czf /root/cslvpn-$(date +%F).tgz /var/lib/cslvpn /etc/cslvpn /etc/wireguard
```

Секрет `CSLVPN_SECRET` обязателен для восстановления: без него не расшифруются приватные ключи
клиентов и пароли SoftEther (серверные ключи WireGuard хранятся в БД в открытом виде, как в `wg`).

## 9. Частые проблемы

| Симптом | Причина / решение |
|---|---|
| «wg(8) не найден» в панели | не установлен `wireguard-tools` → `apt install wireguard-tools` |
| интерфейс не поднимается | `wg-quick up /etc/wireguard/cslN.conf` вручную, смотреть вывод |
| SSTP и панель делят 443 | на одном IP порт занят nginx | панель → Сеть → «Протоколы и порты» → SSTP **4443** (или `CSLVPN_SSTP_PORT=4443` до создания сетей) |
| `certbot` не выпустил сертификат | нет A-записи `v.csl.by` → DNS, затем `certbot --nginx -d v.csl.by` |
| клиенты не подключаются по L2TP | открыть `500/udp`, `4500/udp`, `1701/udp`; в Windows разрешить IPsec-службу |
| панель отдаёт 500 после обновления | `journalctl -u cslvpn-server`; чаще всего несовпадение схемы БД (пересоздать dev-БД) |
| SoftEther не отвечает | `systemctl status softether-vpnserver`, логи в `/usr/local/vpnserver/server_log/` |
