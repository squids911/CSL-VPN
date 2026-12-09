# Установка серверной части (Ubuntu 26.04 LTS)

## 1. Требования

| Параметр | Минимум | Рекомендуется |
|---|---|---|
| CPU | 2 vCPU | 4 vCPU (шифрование WireGuard) |
| RAM | 2 ГБ | 4 ГБ |
| Диск | 20 ГБ | 40 ГБ + бэкап БД |
| Сеть | публичный IPv4 | IPv4 + IPv6, 1 Гбит/с |
| ОС | Ubuntu 24.04/26.04 | Ubuntu 26.04 LTS, kernel с WireGuard |
Порты: `443/tcp` (панель через Nginx Proxy Manager), `80/tcp` (ACME) и
`51820+N/udp` (WireGuard, по одному на сеть). Других VPN-портов нет: L2TP/SSTP/OpenVPN
и SoftEther удалены из продукта, а «выход в интернет через узел» работает через тот же
порт сети — отдельный слушатель для него не нужен.

## 2. Автоматическая установка

```bash
git clone https://github.com/squids911/CSL-VPN.git
cd CSL-VPN
sudo ./scripts/install-server.sh --domain v.csl.by --email admin@csl.by
```

Что делает скрипт:

1. Ставит пакеты: Python, WireGuard, iptables/nftables, chrony, ufw.
2. Создаёт системного пользователя `cslvpn` и разворачивает код в `/opt/cslvpn`.
3. Готовит venv и зависимости (`server/requirements.txt`).
4. Генерирует `/etc/cslvpn/server.env` со случайным `CSLVPN_SECRET` и паролем админа.
5. Включает `ip_forward=1`, `rp_filter=2` и `ufw` (только порты WireGuard и панели).
6. Включает `cslvpn-server.service` и таймер `cslvpn-wg-sync.timer` (каждые 2 минуты:
   интерфейсы WireGuard, правила пересылки `CSLVPN-FWD` / `CSLVPN-POST` и MASQUERADE для
   подсетей с включённым выходом в интернет), затем один раз запускает синхронизацию.
9. TLS и публичный адрес — на внешнем **Nginx Proxy Manager** (сертификат Let's Encrypt).

После установки: `https://v.csl.by` → логин `admin`, пароль — в `/etc/cslvpn/server.env`
(`CSLVPN_ADMIN_PASSWORD`). **Смените пароль** на странице «Настройки».

## 3. Ручная установка (если нужен контроль)

```bash
sudo apt update
sudo apt install -y python3 python3-venv nginx certbot python3-certbot-nginx \
                   wireguard wireguard-tools iptables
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
CSLVPN_COOKIE_SECURE=1
CSLVPN_DEMO=0
EOF
sudo chmod 600 /etc/cslvpn/server.env

sudo cp deploy/server/cslvpn-server.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now cslvpn-server
```

TLS: на узле nginx/certbot не требуются — сертификатом и публичным адресом занимается
**Nginx Proxy Manager** (см. раздел 3.1). `deploy/server/nginx-cslvpn.conf` остаётся как
вариант для «ручного» nginx без NPM.

### 3.1. TLS через Nginx Proxy Manager (принятая схема)

```
Клиент ──HTTPS(443)──▶ Nginx Proxy Manager (сертификат Let's Encrypt) ──HTTP(8080)──▶ cslvpn-server
                                                                                     └── WireGuard (сеть + выход в интернет)
```

1. Поддомен `v.csl.by` заведён (A-запись → **IP NPM-сервера**, NPM стоит отдельно от VPN-узла).
2. В NPM: **Hosts → Proxy Hosts → Add Proxy Host**
   * Domain Names: `v.csl.by`
   * Scheme: `http`, Forward Hostname: **IP VPN-узла** (доступный с NPM-сервера), Forward Port: `8080`
   * ✅ **Block Common Exploits**, ✅ **Websockets Support**
   * SSL: Request a new certificate (Let's Encrypt), Force SSL, HTTP/2
   * Advanced: `client_max_body_size 20m;`
3. На узле панель слушает `0.0.0.0:8080` (юнит `cslvpn-server.service`), ufw открывает `8080/tcp`.
4. Доступ к порту 8080 — только с NPM-сервера:
   `ufw allow from <IP NPM-сервера> to any port 8080 proto tcp` (и не открывать 8080 в интернет).
5. Проверка: `curl -sI https://v.csl.by/login` → `200`, `curl -s https://v.csl.by/api/v1/health`.

Адрес панели для клиентов и endpoint протоколов — `v.csl.by`; при недоступности DNS
конфиги используют IP узла.

## 4. Переменные окружения

| Переменная | По умолчанию | Описание |
|---|---|---|
| `CSLVPN_DOMAIN` | `v.csl.by` | домен, отдаётся клиентам как endpoint |
| `CSLVPN_DATA` | `data` | каталог БД и сгенерированных конфигов |
| `CSLVPN_DB` | SQLite в `DATA` | `postgresql+psycopg://user:pass@host/db` |
| `CSLVPN_SECRET` | dev-значение | ключ подписи и шифрования секретов (>= 32 символа) |
| `CSLVPN_ADMIN_USER` / `_PASSWORD` | admin / Admin!2345 | создаются при первом старте |
| `CSLVPN_WG_MODE` | `lab` | `real` — применять WireGuard |
| `CSLVPN_LAN_SUBNETS` | пусто | подсети LAN сервера через запятую (установщик подставляет подсеть интерфейса маршрута по умолчанию) |
| `CSLVPN_LAN_NAT` | `1` | `1` — masquerade VPN→LAN на сервере (работает без маршрута на шлюзе LAN); `0` — маршрутизация без NAT |
| `CSLVPN_MASTER_PASSWORD_REQUIRED` | `1` | `0` — разрешить сети без мастер-пароля |
| `CSLVPN_WG_PORT` | `51820` | базовый UDP-порт (сеть N → 51820+N) |
| `CSLVPN_PASSWORD_MIN` | `8` | минимальная длина пароля администратора панели |
| `CSLVPN_COOKIE_SECURE` | `auto` | `auto` — Secure только за HTTPS; `1` — всегда; `0` — никогда |
| `CSLVPN_DEMO` | `1` | демо-сети; **выключить в бою** |
| `CSLVPN_TRUSTED_HOSTS` | пусто | `*` за Nginx Proxy Manager или список доменов через запятую |
| `CSLVPN_ADMIN_ALLOWED_NETS` | пусто | CIDR через запятую, с которых разрешён доступ к панели; пусто — без ограничений (см. 4.1) |
| `CSLVPN_TRUSTED_PROXY_NETS` | пусто | Только IP/CIDR непосредственных доверенных обратных прокси; пусто — заголовки прокси игнорируются |
| `CSLVPN_STORE_KEYS` | `1` | хранить приватные ключи клиентов в зашифрованном виде |

### 4.1. Доступ к панели только с разрешённых подсетей

`CSLVPN_ADMIN_ALLOWED_NETS` — список CIDR через запятую. Читается при старте
сервиса: после изменения нужен `systemctl restart cslvpn-server`.

* Закрываются: все страницы панели (включая `/login`), `/api/admin/*`, `/api/docs`.
* Остаются открытыми: клиентский API `/api/v1/*`, `/install`, `/download/<файл>`,
  `/static/*` — ими пользуются VPN-клиенты. Страница со списком файлов
  (`/download`) остаётся админской.
* Для работы через прокси укажите в `CSLVPN_TRUSTED_PROXY_NETS` только IP/CIDR
  **непосредственного** доверенного прокси. Приложение принимает правую часть
  `X-Forwarded-For` только от него; прокси обязан добавлять реальный адрес
  клиента справа и задавать `X-Forwarded-Proto` самостоятельно. Если заголовок
  отсутствует или некорректен, доступ к панели запрещается. Для прямого
  подключения используется адрес сокета, клиентские заголовки игнорируются.
* Uvicorn обязательно запускать с `--no-proxy-headers`: иначе его middleware
  изменит адрес сокета до проверки. Не доверяйте всем адресам (`0.0.0.0/0`,
  `::/0`) и закройте порт приложения firewall от всех кроме доверенного прокси.
  В цепочке нескольких прокси ближайший должен передавать проверенный адрес
  конечного клиента, а не адрес предыдущего прокси, иначе allowlist ненадёжен.
* При обновлении сначала настройте доверенный прокси и firewall; иначе при
  включённом allowlist доступ к панели через прокси может быть заблокирован.
  Не добавляйте IP прокси в список разрешённых клиентов: при пустом списке
  доверенных прокси приложение видит сам прокси, и доступ получат все его клиенты.
  Некорректный CIDR приводит к отказу запуска, а не отключению фильтра.
  При `CSLVPN_COOKIE_SECURE=auto` без доверенного прокси приложение видит HTTP
  от NPM и не ставит Secure на cookie: используйте `CSLVPN_COOKIE_SECURE=1`
  для HTTPS и проверьте результат на реальном прокси до развёртывания.
* Отказ пишется в журнал: `панель: доступ запрещён для <IP>`.

Отключить: удалить строку из `/etc/cslvpn/server.env` и перезапустить сервис.

## 5. Сети, адресация и настройка ядра

L2TP/IPsec, SSTP, OpenVPN и SoftEther удалены из продукта, поэтому установщик больше не
собирает SoftEther, не ставит `strongSwan`/`xl2tpd` и не открывает порты 500/4500, 1701,
1194, 4443, 5555. Сетевую часть настраивает только `cslvpn-wg-sync`.

### 5.1. Как устроены сети и доступ в LAN

* Каждая сеть панели — одна подсеть. Все адреса выдаёт только WireGuard
  (шлюз — первый адрес подсети); деления на «половины» и мостов `tap_csl*` больше нет,
  минимальный размер сети — `/29`.
* `cslvpn-wg-sync` каждые 2 минуты пересобирает цепочки iptables:
  * `CSLVPN-FWD` (в `FORWARD`): разрешён трафик между интерфейсами VPN-сетей и, при
    `allow_lan`, в подсети `CSLVPN_LAN_SUBNETS`; остальное — `DROP`;
  * `CSLVPN-POST` (в `POSTROUTING`): masquerade трафика VPN→LAN при `CSLVPN_LAN_NAT=1`
    и masquerade трафика узла выхода (`0.0.0.0/0`) в интернет для подсетей, где включён
    «выход через узел». Без NAT на шлюзе LAN должен быть маршрут в подсети VPN.
* Правила не сохраняются в `iptables-save`: при перезагрузке их восстановит первый запуск
  таймера. Проверка:

```bash
sysctl net.ipv4.ip_forward                       # 1
iptables -S CSLVPN-FWD; iptables -t nat -S CSLVPN-POST
ip -4 -o addr show | grep -E 'csl[0-9]+'
```

Транзит в интернет по умолчанию не предоставляется. Он появляется только когда у сети
включён **выход через узел**: клиент поднимает второй профиль `wireguard-exit` с
`AllowedIPs = 0.0.0.0/0`, а ядро узла делает MASQUERADE. Каталог узлов отдаёт
`GET /api/v1/exit-nodes`, выбор — в клиенте (правый клик по сети) или `cslvpn exit --on`.
Для узла выхода нужен публичный адрес и открытый UDP-порт сети.

## 5.2. Если панель не запускается (`status=1/FAILURE`)

Установщик теперь сам проверяет импорт приложения **до** запуска службы и печатает
traceback. Ручная диагностика одной командой (секреты не выводятся):

```bash
sudo bash /opt/cslvpn/deploy/server/cslvpn-diagnose.sh
```

Что скрипт показывает: версии, состояние служб, последние 60 строк журнала,
прямой запуск `import cslvpn.main` с боевыми переменными, права на файлы, порты,
WireGuard, NAT/`ip_forward`, место на диске.

Самая частая причина — неверный рабочий каталог: пакет `cslvpn` лежит в
`/opt/cslvpn/server`, поэтому в юните обязательно
`WorkingDirectory=/opt/cslvpn/server` (и `Environment=PYTHONPATH=/opt/cslvpn/server`),
иначе uvicorn падает с `ModuleNotFoundError: No module named 'cslvpn'`.
Статические файлы и шаблоны находятся рядом с пакетом и подхватываются автоматически.

**Вход не пускает, хотя пароль верный?** Почти всегда это `CSLVPN_COOKIE_SECURE=1`
при заходе по `http://<IP>:8080`: браузер не присылает Secure-cookie и сессия не создаётся.
С версии `0af5c82`+ значение по умолчанию — `auto`: cookie помечается Secure только когда
запрос реально пришёл по HTTPS (за Nginx Proxy Manager). Проверка в браузере:
DevTools → Application → Cookies → `cslvpn_session` содержит `Secure`?

### `PermissionError: ... /opt/cslvpn/server/data`

Симптом (установка падает на предстартовой проверке):

```
File "/opt/cslvpn/server/cslvpn/db.py", line 16, in <module>
    settings.prepare()
PermissionError: [Errno 13] Permission denied: '/opt/cslvpn/server/data'
[ошибка] приложение не стартует (см. traceback выше).
```

Причина: проверка шла через `sudo -u cslvpn -E …`, а `sudo` **вычищает окружение**
(`-E` при `env_reset` игнорируется и печатает «preserving the entire environment is not
supported»). Без `CSLVPN_DATA` приложение брало `data/` рядом с кодом, а `/opt/cslvpn`
принадлежит root → `PermissionError`.

Исправлено с двух сторон (версия `f…` от 2026-12-03):

* установщик и `cslvpn-diagnose.sh` передают переменные явно
  (`sudo -u cslvpn env -i … $(grep -vE '^\s*(#|$)' /etc/cslvpn/server.env)`) — ровно как
  это делает systemd через `EnvironmentFile`;
* `Settings.prepare()` больше не роняет импорт: если каталог данных недоступен,
  выбирается `/var/lib/cslvpn` → `~/.cslvpn` → `./.cslvpn` и в stderr пишется причина.

Быстрая проверка вручную:

```bash
journalctl -u cslvpn-server -n 40 --no-pager      # traceback
sudo -u cslvpn env -i HOME=/var/lib/cslvpn PATH=/usr/local/bin:/usr/bin:/bin \
  LANG=C.UTF-8 PYTHONPATH=/opt/cslvpn/server \
  $(grep -vE '^\s*(#|$)' /etc/cslvpn/server.env) \
  /opt/cslvpn/.venv/bin/python -c "import cslvpn.main; print('OK')"
```

Если `Permission denied` осталось на `/var/lib/cslvpn` — проверьте владельца:
`chown -R cslvpn:cslvpn /var/lib/cslvpn`.

Права: каталог кода `/opt/cslvpn` принадлежит **root**, служба работает под `cslvpn`
(ей достаточно чтения), данные — `/var/lib/cslvpn` (владелец `cslvpn`).

## 5.2b. `server.env: line 9: syntax error near unexpected token '('`

Симптом — установка обрывается на первой же строке после «Код уже загружен с ПК»:

```
/etc/cslvpn/server.env: line 9: syntax error near unexpected token `('
```

Причина: в `CSLVPN_ADMIN_PASSWORD` записан пароль со скобкой/пробелом без кавычек
(например `Ex4mple*(+`). Файл читают **три** разных парсера: `bash` (`set -a; . file`),
`systemd` (`EnvironmentFile=`) и python-скрипты. Без кавычек bash видит `(` и падает —
и установка, и `reset-admin-password.sh` не работают.

Исправлено в трёх местах записи (проверка — `make check-env`):

* `install-server.sh` при генерации пишет `CSLVPN_ADMIN_PASSWORD="…"`, а перед первым
  `source` нормализует файл (`cslvpn_fix_env`): значения со спецсимволами берутся в
  одинарные кавычки, безопасные остаются как есть. Права и владелец сохраняются;
* `reset-admin-password.sh` и `Bootstrap-CslVpn.ps1` пишут значение уже в кавычках;
* если в пароле есть **одинарная кавычка**, файл не трогается, скрипт предупреждает —
  такой пароль лучше сменить (bash и systemd не разберут его одинаково).

Починить вручную (одна строка, файл уже перезаписывать не нужно):

```bash
sudo sed -i "s|^CSLVPN_ADMIN_PASSWORD=.*|CSLVPN_ADMIN_PASSWORD='Ex4mple*(+'|" /etc/cslvpn/server.env
sudo bash -c 'set -a; . /etc/cslvpn/server.env; set +a; echo "ok: $CSLVPN_ADMIN_USER"'   # проверка
```

## 5.3. Пароль администратора панели

* **Смена своего пароля** — панель → **Настройки → «Мой пароль»** (нужен текущий пароль,
  минимум 8 символов, настраивается `CSLVPN_PASSWORD_MIN`). Действующая сессия сохраняется.
* **Сброс другому администратору** — там же, в таблице администраторов, кнопка
  «Сбросить пароль» (доступна роли `admin`).
* **Забыли пароль (нет доступа)** — с сервера:

```bash
sudo bash /opt/cslvpn/scripts/reset-admin-password.sh            # admin + случайный пароль
sudo bash /opt/cslvpn/scripts/reset-admin-password.sh admin 'МойНовыйПароль1'
```

Скрипт правит `password_hash` в БД, включает учётку, пишет событие `admin.password.reset`
в журнал и обновляет `CSLVPN_ADMIN_PASSWORD` в `/etc/cslvpn/server.env`.
Перезапуск службы не требуется. Пароль можно брать в одинарные кавычки и вставлять
любые символы — `|`, `&`, `$`, `\`, `"` обрабатываются корректно (`server.env`
перезаписывается Python-ом, а не `sed`).

Сброс пароля **одной командой с ПК** (пароль SSH уже не нужен, если стоит ключ):

```powershell
ssh -p 55777 root@37.17.55.196 "sudo bash /opt/cslvpn/scripts/reset-admin-password.sh admin 'Ex4mple*(+'"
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
клиентов (серверные и клиентские ключи WireGuard хранятся в БД в открытом виде, как в `wg`).

## 9. Частые проблемы

| Симптом | Причина / решение |
|---|---|
| «wg(8) не найден» в панели | не установлен `wireguard-tools` → `apt install wireguard-tools` |
| интерфейс не поднимается | `wg-quick up /etc/wireguard/cslN.conf` вручную, смотреть вывод |
| панель не открывается по домену | в Nginx Proxy Manager прокси на `http://<IP узла>:8080`, WebSocket-поддержка включена, `CSLVPN_TRUSTED_HOSTS=*` |
| `certbot` не выпустил сертификат | сертификат выписывается в Nginx Proxy Manager (Let's Encrypt, DNS-01/HTTP-01), на узле certbot не нужен |
| клиент подключился, но интернет не идёт через узел | у сети не включён выход, нет MASQUERADE в `iptables -t nat -S CSLVPN-POST`, или узел недоступен по UDP-порту сети |
| из VPN не пингуется LAN | `CSLVPN_LAN_NAT=1`, `CSLVPN_LAN_SUBNETS` содержит нужную подсеть, у сети включён доступ в LAN; `iptables -S CSLVPN-FWD` |
| панель отдаёт 500 после обновления | `journalctl -u cslvpn-server`; чаще всего несовпадение схемы БД (пересоздать dev-БД) |
