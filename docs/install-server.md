# Установка серверной части (Ubuntu 26.04 LTS)

## 1. Требования

| Параметр | Минимум | Рекомендуется |
|---|---|---|
| CPU | 2 vCPU | 4 vCPU (шифрование WireGuard/SoftEther) |
| RAM | 2 ГБ | 4 ГБ |
| Диск | 20 ГБ | 40 ГБ + бэкап БД |
| Сеть | публичный IPv4 | IPv4 + IPv6, 1 Гбит/с |
| ОС | Ubuntu 24.04/26.04 | Ubuntu 26.04 LTS, kernel с WireGuard |

Порты: `443/tcp` (панель), `80/tcp` (ACME), `4443/tcp` (SSTP; меняется `CSLVPN_SSTP_PORT`),
`51820+N/udp` (WireGuard, по одному на сеть), `500/udp` + `4500/udp` (L2TP/IPsec — общий для
SoftEther и нативного стека), `1194/udp` (OpenVPN), `5555/udp` (SoftEther UDP).
`1701/udp` нужен только нативному стеку (`CSLVPN_L2TP_STACK=native`) — «сырой» L2TP без IPsec
не используется и закрыт.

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
5. Собирает и запускает **SoftEther VPN Server** 5.2.5192 (~5–15 минут) с патчем
   `deploy/softether/0001-ppp-do-not-starve-the-receive-tube.patch` — без него L2TP-сессии
   зависают на IPCP (см. 5.1).
6. Настраивает L2TP/IPsec (`deploy/server/cslvpn-l2tp-setup.sh`): по умолчанию стек
   `softether` — xl2tpd и strongSwan отключаются, открываются UDP 500/4500. Стек `native`
   (xl2tpd + strongSwan) включается переменной `CSLVPN_L2TP_STACK=native`.
7. Включает `ip_forward=1`, `rp_filter=2` и `ufw`.
8. Включает `cslvpn-server.service` и таймер `cslvpn-wg-sync.timer` (каждые 2 минуты:
   WireGuard, хабы/мосты/DHCP/пользователи SoftEther, L2TP/IPsec, правила пересылки
   `CSLVPN-FWD` / `CSLVPN-POST`), затем один раз запускает синхронизацию вручную.
9. TLS и публичный адрес — на внешнем **Nginx Proxy Manager** (сертификат Let's Encrypt).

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

TLS: на узле nginx/certbot не требуются — сертификатом и публичным адресом занимается
**Nginx Proxy Manager** (см. раздел 3.1). `deploy/server/nginx-cslvpn.conf` остаётся как
вариант для «ручного» nginx без NPM.

### 3.1. TLS через Nginx Proxy Manager (принятая схема)

```
Клиент ──HTTPS(443)──▶ Nginx Proxy Manager (сертификат Let's Encrypt) ──HTTP(8080)──▶ cslvpn-server
                                                                                     └── WireGuard / SoftEther / L2TP/IPsec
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

### 3.2. Сертификат для SSTP/OpenVPN (SoftEther)

Панель и L2TP/IPsec сертификата не требуют, а SSTP и OpenVPN в SoftEther показывают
клиенту TLS-сертификат. Пока файлы не заданы, SoftEther отдаёт самоподписанный
(`CN=<имя узла>`), и клиенту приходится подтверждать его вручную. Чтобы отдавать
тот же сертификат Let's Encrypt, что и Nginx Proxy Manager:

1. Скопируйте `fullchain.pem` и `privkey.pem` домена в `/etc/cslvpn/se/`
   (каталог `0700`, ключ `0600`) и укажите их в `/etc/cslvpn/server.env`:

   ```
   CSLVPN_SE_CERT=/etc/cslvpn/se/fullchain.pem
   CSLVPN_SE_KEY=/etc/cslvpn/se/privkey.pem
   ```

   Подходят ключи RSA и ECDSA (NPM по умолчанию выпускает ECDSA P-384).
2. `sudo systemctl restart cslvpn-server && sudo systemctl start cslvpn-wg-sync` —
   reconciler загрузит пару в SoftEther и перезапустит его. Проверка:

   ```
   echo | openssl s_client -connect 127.0.0.1:4443 -servername v.csl.by 2>/dev/null \
     | openssl x509 -noout -subject -issuer
   ```

Сертификат Let's Encrypt живёт ~90 дней, и NPM продлевает его сам, поэтому копию
на VPN-узле нужно обновлять. Для этого есть таймер `cslvpn-cert-pull.timer`
(дважды в сутки) и скрипт `/usr/local/sbin/cslvpn-cert-pull` — они устанавливаются
вместе с панелью. Скрипт забирает по SSH файлы, которые NPM использует для домена,
проверяет пару (X.509, совпадение ключа, срок, имя) и заменяет `/etc/cslvpn/se/*`;
reconciler подхватывает новый сертификат в ближайшем запуске.

На VPN-узле:

```
sudo install -d -m 700 /etc/cslvpn/se
sudo ssh-keygen -t ed25519 -N '' -C cslvpn-cert-pull -f /etc/cslvpn/cert-pull.key
sudo ssh-keyscan -t ed25519 10.254.100.251 | sudo tee /etc/cslvpn/cert-pull.known_hosts >/dev/null
sudo tee /etc/cslvpn/cert-pull.env >/dev/null <<'EOF'
CSLVPN_CERT_PULL_SRC=root@10.254.100.251
CSLVPN_CERT_PULL_DOMAIN=v.csl.by
EOF
sudo chmod 600 /etc/cslvpn/cert-pull.env /etc/cslvpn/cert-pull.key
sudo cat /etc/cslvpn/cert-pull.key.pub
```

На узле NPM (от имени root):

```
install -m 755 deploy/npm/cslvpn-cert-export.sh /usr/local/sbin/cslvpn-cert-export
echo 'from="10.254.100.252",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty,command="/usr/local/sbin/cslvpn-cert-export" <содержимое cert-pull.key.pub>' >> /root/.ssh/authorized_keys
```

`from=` ограничивает ключ адресом VPN-узла, `command=` — только выдачей сертификата.
Проверка: `sudo systemctl start cslvpn-cert-pull && sudo journalctl -u cslvpn-cert-pull -n 5`.
Чтобы отключить автообновление, достаточно удалить `/etc/cslvpn/cert-pull.env`.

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
| `CSLVPN_L2TP_MODE` | `lab` | `real` — применять L2TP/IPsec (любой стек) |
| `CSLVPN_L2TP_STACK` | `softether` | `softether` — L2TP/IPsec встроен в SoftEther (любое число сетей); `native` — xl2tpd + strongSwan (один LNS на сеть) |
| `CSLVPN_L2TP_PSK` | `cslvpn-l2tp-psk` | общий IPsec PSK узла для стека `softether` (установщик генерирует 9 символов; у нативного стека PSK свой на каждую сеть) |
| `CSLVPN_LAN_SUBNETS` | пусто | подсети LAN сервера через запятую (установщик подставляет подсеть интерфейса маршрута по умолчанию) |
| `CSLVPN_LAN_NAT` | `1` | `1` — masquerade VPN→LAN на сервере (работает без маршрута на шлюзе LAN); `0` — маршрутизация без NAT |
| `CSLVPN_SE_CERT` / `CSLVPN_SE_KEY` | пусто | PEM-файлы TLS-сертификата для SSTP/OpenVPN в SoftEther (RSA или ECDSA, см. 3.2); пусто или файлы отсутствуют — остаётся самоподписанный сертификат |
| `CSLVPN_SE_PATCH` | `1` | `0` — собирать SoftEther без патча PPP (не рекомендуется) |
| `CSLVPN_MASTER_PASSWORD_REQUIRED` | `1` | `0` — разрешить сети без мастер-пароля |
| `CSLVPN_SSTP_PORT` | `4443` | порт SSTP для новых сетей (443 занят Nginx Proxy Manager) |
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

## 5. L2TP/IPsec

Стек выбирается переменной `CSLVPN_L2TP_STACK` в `/etc/cslvpn/server.env`; скрипт
идемпотентен и при смене стека приводит службы и firewall в соответствие:

```bash
sudo ./deploy/server/cslvpn-l2tp-setup.sh                 # стек из server.env
sudo CSLVPN_L2TP_STACK=native ./deploy/server/cslvpn-l2tp-setup.sh
```

### 5.0. Стек `softether` (по умолчанию)

L2TP/IPsec — встроенная функция SoftEther, поэтому **xl2tpd и strongSwan отключаются**
(порт UDP 500/4500 один на весь узел, «сырой» L2TP на UDP 1701 не включается и закрыт в ufw).
Один и тот же PSK (`CSLVPN_L2TP_PSK`) и хаб по умолчанию настраивает `cslvpn-wg-sync`:

```
IPsecEnable /L2TP:yes /L2TPRAW:no /ETHERIP:no /PSK:<9 символов> /DEFAULTHUB:<первый хаб>
```

Пользователи подключаются как `uXXXXXXXX@<имя хаба>` (логин и пароль — из карточки
участника в панели), адреса выдаёт виртуальный DHCP хаба.

Проверка:
```bash
ss -lunp | grep -E ':(500|4500)\b'
vpncmd /SERVER localhost /CMD IPsecGet
journalctl -u cslvpn-wg-sync -n 40 --no-pager
```

### 5.0.1. Стек `native` (xl2tpd + strongSwan)

Скрипт ставит `xl2tpd`/`strongSwan`, добавляет в `/etc/ipsec.conf` и `/etc/ipsec.secrets`
строки `include /etc/ipsec.d/cslvpn/*` (с пометкой `cslvpn managed`, перед правкой — `.bak`),
готовит `/etc/xl2tpd/cslvpn.d/`, открывает порты `500/4500/1701 udp`.
У нативного стека один LNS на одну сеть, PSK — на сеть (виден в панели), учётные записи —
по устройству (MSCHAPv2). NAT для `10.255.0.0/16` не включается; если остался от прежней
версии — удаляется.

Файлы конкретных сетей генерирует приложение при `CSLVPN_L2TP_MODE=real`:
`/etc/ipsec.d/cslvpn/<slug>.conf`, `/etc/xl2tpd/cslvpn.d/<slug>.conf`,
`/etc/ppp/options.cslvpn-<slug>`, `/etc/ppp/chap-secrets.d/<slug>`.

Проверка:
```bash
ipsec statusall | head -20
systemctl status xl2tpd strongswan-starter --no-pager
journalctl -u xl2tpd -n 30 --no-pager
```

## 5.1. SoftEther: сборка из исходников

Готовых Linux-бинарников SoftEther не публикует, поэтому сервер собирается из tarball
(~5–15 минут на 2 vCPU). Перед сборкой установщик применяет патч
`deploy/softether/0001-ppp-do-not-starve-the-receive-tube.patch` (`patch -p1`, с проверкой
`--dry-run`). Установщик сам ставит зависимости и **проверяет их до сборки**:

```
cmake, make, gcc, pkg-config, libssl-dev, libsodium-dev, libreadline-dev, zlib1g-dev, xz-utils
```

Если чего-то нет, установка останавливается сразу с текстом: `не хватает для сборки
SoftEther: cmake pkg-config … Установите: apt-get install -y …` — без десятиминутного
ожидания и разбора логов cmake.

Сборка идёт через CMake (их `./configure` — только обёртка), поэтому Makefile лежит
в подкаталоге `build/`, и все команды выполняются с `-C build`:

```bash
patch -p1 -d <src> < deploy/softether/0001-ppp-do-not-starve-the-receive-tube.patch
cmake -S <src> -B <src>/build -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_INSTALL_PREFIX=/usr/local
make -C <src>/build -j$(nproc)
make -C <src>/build install
```

### Зачем нужен патч PPP (`PPPGetNextPacket`)

В SoftEther 5.02.5192 клиентский IPCP/IPv6CP Configure-Request откладывается
(`DelayTicks = 1`), и `PPPGetNextPacket()` возвращал отложенный пакет **раньше**, чем
опрашивал очередь приёма. Когда отложенных пакетов два (IPCP + IPV6CP), один из них
всегда был «готов», очередь больше не читалась, и подтверждение клиента
(ConfAck на запрос сервера) оставалось непрочитанным: сессия зависала в состоянии
`CONFIG` и через 20 секунд обрывалась («A timeout on the PPP data transmitting occurred»).
Сбой зависел от порядка постановки пакетов, поэтому проявлялся случайно.

Исправление: сначала читается очередь приёма, и только если нового пакета нет —
берётся первый «созревший» отложенный. Проверка на трассировочной сборке: 10/10 успешных
подключений (до патча — 2/10), на боевой: 8/8 «сырой» L2TP и 6/6 L2TP/IPsec.

Установщик помечает собранную версию файлом `.cslvpn-ppp-fix` (sha256 патча) рядом с
`vpnserver`. Если метка отсутствует или не совпадает (например, SoftEther поставили
вручную), установщик пересоберёт сервер. Отключить: `CSLVPN_SE_PATCH=0`.

Бинарники ставятся в `${CMAKE_INSTALL_LIBEXECDIR}/softether/vpnserver` —
на Debian/Ubuntu это `/usr/local/libexec/softether/vpnserver/vpnserver`
(не `/usr/local/vpnserver`). Установщик ищет их, создаёт симлинк
`/usr/local/vpnserver`, подставляет пути в systemd-юнит и `CSLVPN_VPNCMD` в
`/etc/cslvpn/server.env`.

```bash
sudo ./scripts/install-server.sh              # ставит cmake, собирает SoftEther с патчем
sudo ./scripts/install-server.sh --no-softether   # пропустить сборку
```

### 5.1.1. Как устроены сети и доступ в LAN

* Каждая сеть панели — одна подсеть. **Нижняя половина** адресов используется WireGuard
  (шлюз — первый адрес), **верхняя половина** — SoftEther: мост `tap_csl<N>` получает
  первый адрес верхней половины, виртуальный DHCP хаба выдаёт клиентам остальные адреса
  (SecureNAT host — последний адрес подсети, NAT в SoftEther выключен, маршрутизирует ядро).
  Минимальный размер сети для SoftEther — `/28`.
* `cslvpn-wg-sync` каждые 2 минуты пересобирает цепочки iptables:
  * `CSLVPN-FWD` (в `FORWARD`): разрешён трафик между интерфейсами VPN-сетей и, при
    `allow_lan`, в подсети `CSLVPN_LAN_SUBNETS`; остальное — `DROP`;
  * `CSLVPN-POST` (в `POSTROUTING`): masquerade трафика VPN→LAN при `CSLVPN_LAN_NAT=1`.
    Без NAT на шлюзе LAN должен быть маршрут в подсети VPN.
* Правила не сохраняются в `iptables-save`: при перезагрузке их восстановит первый запуск
  таймера. Проверка:

```bash
sysctl net.ipv4.ip_forward                       # 1
iptables -S CSLVPN-FWD; iptables -t nat -S CSLVPN-POST
ip -4 -o addr show | grep -E 'csl[0-9]+|tap_csl'
```

Транзит в интернет не предоставляется: `allow_internet` у сетей всегда выключен.

Что даёт SoftEther и что работает без него:

| Без SoftEther | С SoftEther |
|---|---|
| WireGuard, нативный L2TP/IPsec, панель | + SSTP, OpenVPN, SoftEther-UDP, L2TP через SoftEther |

Если сборка падает — в лог печатается хвост `configure`/`make`; типичные причины:
нет `cmake` (ставится установщиком), нет места на диске (`df -h`), старый компилятор.
Повторный запуск `install-server.sh` безопасен: уже собранный SoftEther пропускается.

## 5.2. Если панель не запускается (`status=1/FAILURE`)

Установщик теперь сам проверяет импорт приложения **до** запуска службы и печатает
traceback. Ручная диагностика одной командой (секреты не выводятся):

```bash
sudo bash /opt/cslvpn/deploy/server/cslvpn-diagnose.sh
```

Что скрипт показывает: версии, состояние служб, последние 60 строк журнала,
прямой запуск `import cslvpn.main` с боевыми переменными, права на файлы, порты,
SoftEther (`vpnserver`/`vpncmd`), WireGuard, IPsec, NAT/`ip_forward`, место на диске.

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
клиентов и пароли SoftEther (серверные ключи WireGuard хранятся в БД в открытом виде, как в `wg`).

## 9. Частые проблемы

| Симптом | Причина / решение |
|---|---|
| «wg(8) не найден» в панели | не установлен `wireguard-tools` → `apt install wireguard-tools` |
| интерфейс не поднимается | `wg-quick up /etc/wireguard/cslN.conf` вручную, смотреть вывод |
| SSTP и панель делят 443 | 443/tcp занят Nginx Proxy Manager | SSTP по умолчанию **4443** (`CSLVPN_SSTP_PORT`), в панели порт узловых протоколов не меняется |
| панель не открывается по домену | в Nginx Proxy Manager прокси на `http://<IP узла>:8080`, WebSocket-поддержка включена, `CSLVPN_TRUSTED_HOSTS=*` |
| `certbot` не выпустил сертификат | сертификат выписывается в Nginx Proxy Manager (Let's Encrypt, DNS-01/HTTP-01), на узле certbot не нужен |
| клиенты не подключаются по L2TP | открыть `500/udp`, `4500/udp`; в Windows разрешить IPsec-службу; логин — `uXXXXXXXX@<хаб>`, PSK — `CSLVPN_L2TP_PSK` |
| L2TP подключается, но через ~20 с обрывается, адрес не получен | установлен SoftEther без патча PPP → `sudo ./scripts/install-server.sh` (пересоберёт) |
| UDP 500/4500 не слушают | `systemctl restart softether-vpnserver`; настройка IPsec выполняется только после перезапуска |
| из VPN не пингуется LAN | `CSLVPN_LAN_NAT=1`, `CSLVPN_LAN_SUBNETS` содержит нужную подсеть, у сети включён доступ в LAN; `iptables -S CSLVPN-FWD` |
| панель отдаёт 500 после обновления | `journalctl -u cslvpn-server`; чаще всего несовпадение схемы БД (пересоздать dev-БД) |
| SoftEther не отвечает | `systemctl status softether-vpnserver`, логи в `/usr/local/vpnserver/server_log/` |
