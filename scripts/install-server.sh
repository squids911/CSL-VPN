#!/usr/bin/env bash
# Установка серверной части CSL-VPN на Ubuntu 26.04 LTS.
#
#   sudo ./scripts/install-server.sh --domain v.csl.by --email admin@csl.by
#   # без SoftEther (быстрее; WireGuard и нативный L2TP/IPsec остаются)
#   sudo ./scripts/install-server.sh --no-softether
#   # NPM на отдельном сервере: порт панели открывается только для него
#   sudo CSLVPN_NPM_IP=10.0.0.5 ./scripts/install-server.sh
#
# Скрипт идемпотентен: повторный запуск обновляет код и перезапускает сервис.
set -Eeuo pipefail

DOMAIN="${CSLVPN_DOMAIN:-v.csl.by}"
EMAIL="${CSLVPN_EMAIL:-admin@csl.by}"

# Разбор аргументов: --domain, --email, --branch, --no-certbot, --no-softether
while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    --branch) BRANCH="$2"; shift 2 ;;
    --no-certbot) WITH_CERTBOT=0; shift ;;
    --no-softether) WITH_SOFTETHER=0; shift ;;
    -h|--help)
      echo "usage: $0 [--domain v.csl.by] [--email admin@csl.by] [--branch <ветка>] [--no-certbot] [--no-softether]"
      exit 0 ;;
    *) echo "неизвестный аргумент: $1"; exit 2 ;;
  esac
done
APPDIR="${CSLVPN_APPDIR:-/opt/cslvpn}"
REPO="${CSLVPN_REPO:-https://github.com/squids911/CSL-VPN.git}"
WG_PORT_BASE="${CSLVPN_WG_PORT:-51820}"
# Ветка репозитория: по умолчанию рабочая ветка проекта (в main код ещё не слит)
BRANCH="${CSLVPN_BRANCH:-arena/4ce070d3-csl-vpn}"
WITH_SOFTETHER="${CSLVPN_SOFTETHER:-1}"
WITH_CERTBOT="${CSLVPN_CERTBOT:-1}"


log() { printf '\033[1;34m[cslvpn]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[ошибка]\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "запустите от root (sudo)"

# ---------------------------------------------------------------- пакеты
log "Установка системных пакетов"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
  python3 python3-venv python3-pip git curl ca-certificates \
  wireguard wireguard-tools iptables nftables iproute2 \
  strongswan strongswan-pki libstrongswan-extra-plugins xl2tpd ppp libcharon-extra-plugins \
  build-essential cmake pkg-config libssl-dev libsodium-dev libreadline-dev zlib1g-dev \
  chrony unattended-upgrades xz-utils

# ---------------------------------------------------------------- пользователь
if ! id cslvpn >/dev/null 2>&1; then
  log "Создание системного пользователя cslvpn"
  useradd --system --home "$APPDIR" --shell /usr/sbin/nologin cslvpn
fi

# ---------------------------------------------------------------- код
log "Развёртывание кода в $APPDIR (ветка $BRANCH)"
if [[ -f "$APPDIR/.cslvpn-source" ]]; then
  # Исходники залиты с ПК через Deploy-CslVpn.ps1 (репозиторий приватный — git не нужен)
  log "Код уже загружен с ПК (маркер .cslvpn-source) — git не используется"
elif [[ -d "$APPDIR/.git" ]]; then
  git -C "$APPDIR" fetch --quiet origin "$BRANCH"
  git -C "$APPDIR" checkout --quiet "$BRANCH"
  git -C "$APPDIR" pull --quiet --ff-only origin "$BRANCH"
else
  git clone --quiet --depth 1 --branch "$BRANCH" "$REPO" "$APPDIR"
fi

python3 -m venv "$APPDIR/.venv"
"$APPDIR/.venv/bin/pip" install --quiet --upgrade pip wheel
"$APPDIR/.venv/bin/pip" install --quiet -r "$APPDIR/server/requirements.txt"
chown -R cslvpn:cslvpn "$APPDIR"
mkdir -p /var/lib/cslvpn /etc/cslvpn "$APPDIR/data/downloads"
chown -R cslvpn:cslvpn /var/lib/cslvpn "$APPDIR/data"

# ---------------------------------------------------------------- секреты
if [[ ! -f /etc/cslvpn/server.env ]]; then
  ADMIN_PASSWORD="$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-18)"
  SECRET="$(openssl rand -hex 32)"
  cat > /etc/cslvpn/server.env <<EOF
# CSL-VPN · конфигурация сервера (сгенерировано $(date -u +%FT%TZ))
CSLVPN_DOMAIN=$DOMAIN
CSLVPN_PUBLIC_URL=https://$DOMAIN
CSLVPN_DATA=/var/lib/cslvpn
CSLVPN_DOWNLOADS=/var/lib/cslvpn/downloads
CSLVPN_DB=sqlite:////var/lib/cslvpn/cslvpn.db
CSLVPN_SECRET=$SECRET
CSLVPN_ADMIN_USER=admin
CSLVPN_ADMIN_PASSWORD=$ADMIN_PASSWORD
CSLVPN_WG_MODE=real
CSLVPN_SE_MODE=$([[ "$WITH_SOFTETHER" == "1" ]] && echo real || echo lab)
CSLVPN_L2TP_MODE=real
CSLVPN_MASTER_PASSWORD_REQUIRED=1
CSLVPN_COOKIE_SECURE=1
CSLVPN_DEMO=0
CSLVPN_WG_PORT=$WG_PORT_BASE
# SSL-порт 443 занят Nginx Proxy Manager → SSTP слушает 4443 (меняется в панели)
CSLVPN_SSTP_PORT=${CSLVPN_SSTP_PORT:-4443}
CSLVPN_TRUSTED_HOSTS=*
EOF
  chmod 600 /etc/cslvpn/server.env
  chown root:root /etc/cslvpn/server.env
  log "Пароль администратора панели: $ADMIN_PASSWORD  (сохранён в /etc/cslvpn/server.env)"
  log "Смените его после первого входа: /settings"
fi
set -a; source /etc/cslvpn/server.env; set +a

# ---------------------------------------------------------------- systemd
log "Установка systemd-юнитов"
install -m 644 "$APPDIR/deploy/server/cslvpn-server.service" /etc/systemd/system/
install -m 644 "$APPDIR/deploy/server/cslvpn-wg-sync.service" /etc/systemd/system/ 2>/dev/null || true
install -m 644 "$APPDIR/deploy/server/cslvpn-wg-sync.timer" /etc/systemd/system/ 2>/dev/null || true
systemctl daemon-reload
systemctl enable --now cslvpn-server.service
systemctl enable --now cslvpn-wg-sync.timer 2>/dev/null || true

# ---------------------------------------------------------------- WireGuard
log "Подготовка ядра для WireGuard"
install -d -m 700 /etc/wireguard
# Транзит между сетями и NAT не включаем: VPN нужен только для связанности
# устройств внутри подсетей (решение заказчика). Маршрутизацию внутри одной
# подсети обеспечивает сам интерфейс сети, ip_forward для этого не нужен.
cat > /etc/sysctl.d/90-cslvpn.conf <<'SYSCTL'
net.ipv4.ip_forward=0
net.ipv6.conf.all.forwarding=0
SYSCTL
sysctl --system >/dev/null

# ---------------------------------------------------------------- Нативный L2TP/IPsec
log "Настройка нативного L2TP/IPsec (xl2tpd + strongSwan)"
bash "$APPDIR/deploy/server/cslvpn-l2tp-setup.sh" || log "L2TP-настройка завершилась с замечаниями — см. вывод"

# ---------------------------------------------------------------- SoftEther (опционально)
# Свежих готовых бинарников под Linux SoftEther не публикует, поэтому сборка из
# исходников — но с понятной диагностикой и правильными зависимостями (cmake).
if [[ "$WITH_SOFTETHER" == "1" ]]; then
  if [[ ! -x /usr/local/vpnserver/vpnserver ]]; then
    log "Установка зависимостей сборки SoftEther (cmake, pkg-config, компилятор)"
    apt-get install -y -qq build-essential cmake pkg-config libssl-dev libsodium-dev \
      libreadline-dev zlib1g-dev git xz-utils pkgconf \
      || die "не удалось установить зависимости сборки SoftEther"

    # проверяем всё до старта сборки: экономит 10 минут на неудачном configure
    missing=()
    for tool in cmake make cc pkg-config; do
      command -v "$tool" >/dev/null || missing+=("$tool")
    done
    # имена пакетов Debian/Ubuntu (не собираем из имён pkg-config: liblibsodium-dev)
    declare -A se_pkg=([openssl]=libssl-dev [libsodium]=libsodium-dev [zlib]=zlib1g-dev
                       [readline]=libreadline-dev)
    for mod in "${!se_pkg[@]}"; do
      pkg-config --exists "$mod" 2>/dev/null || missing+=("${se_pkg[$mod]}")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
      die "не хватает для сборки SoftEther: ${missing[*]}. Установите: apt-get install -y ${missing[*]}"
    fi
    log "инструменты сборки: $(cmake --version | head -1), $(pkg-config --version | head -1) (pkg-config)"

    log "Сборка SoftEther VPN Server из исходников (5-15 минут)"
    tmp="$(mktemp -d)"
    SE_URL="${CSLVPN_SE_TARBALL:-https://github.com/SoftEtherVPN/SoftEtherVPN/releases/download/5.2.5192/SoftEtherVPN-5.2.5192.tar.xz}"
    if ! curl -fsSL --retry 3 -o "$tmp/se.tar.xz" "$SE_URL"; then
      die "не удалось скачать исходники SoftEther: $SE_URL"
    fi
    mkdir -p "$tmp/src"
    # -a: автоопределение сжатия (tar.xz по умолчанию, .tar.gz — через CSLVPN_SE_TARBALL)
    tar -xaf "$tmp/se.tar.xz" -C "$tmp/src" --strip-components=1 || die "архив SoftEther повреждён"

    pushd "$tmp/src" >/dev/null
    if ! ./configure --prefix=/usr/local >"$tmp/configure.log" 2>&1; then
      tail -30 "$tmp/configure.log"
      die "configure SoftEther завершился ошибкой (лог выше)"
    fi
    if ! make -j"$(nproc)" >"$tmp/make.log" 2>&1; then
      tail -40 "$tmp/make.log"
      die "сборка SoftEther завершилась ошибкой (лог выше). Хост без SoftEther: WireGuard,
нативный L2TP/IPsec и панель работают, а протоколы SSTP/OpenVPN/SE-UDP — нет."
    fi
    make install >"$tmp/install.log" 2>&1 || { tail -20 "$tmp/install.log"; die "make install SoftEther"; }
    popd >/dev/null
    rm -rf "$tmp"

    install -m 644 "$APPDIR/deploy/server/softether-vpnserver.service" /etc/systemd/system/ || true
    systemctl daemon-reload
    systemctl enable --now softether-vpnserver.service 2>/dev/null || true
    if [[ -x /usr/local/vpnserver/vpnserver ]] && [[ -x /usr/local/vpnserver/vpncmd ]]; then
      log "SoftEther установлен: /usr/local/vpnserver/vpnserver (хабы создаются панелью)"
    else
      log "SoftEther собран, но бинарники не найдены в /usr/local/vpnserver — проверьте make install"
    fi
  else
    log "SoftEther уже установлен: пропускаю сборку"
  fi
fi

# ---------------------------------------------------------------- TLS
# TLS обслуживает внешний Nginx Proxy Manager (свой сертификат), поэтому на узле
# нет ни nginx, ни certbot: приложение слушает 8080 и доступно напрямую по IP.
# Проверка host-заголовка отключена, чтобы работать за reverse-proxy заказчика.
if grep -q "^CSLVPN_TRUSTED_HOSTS=" /etc/cslvpn/server.env 2>/dev/null; then
  sed -i "s|^CSLVPN_TRUSTED_HOSTS=.*|CSLVPN_TRUSTED_HOSTS=*|" /etc/cslvpn/server.env
else
  echo "CSLVPN_TRUSTED_HOSTS=*" >> /etc/cslvpn/server.env
fi
if [[ "$WITH_CERTBOT" == "1" ]]; then
  log "TLS настраивается на внешнем Nginx Proxy Manager ($DOMAIN → $APPDIR, порт 8080)"
fi

# ---------------------------------------------------------------- firewall
log "Настройка ufw"
if command -v ufw >/dev/null; then
  ufw allow 22/tcp >/dev/null || true
  # 8080 — панель. Если задан IP Nginx Proxy Manager (CSLVPN_NPM_IP), открываем
  # порт только для него; иначе — на всё (стенд/тест).
  if [[ -n "${CSLVPN_NPM_IP:-}" ]]; then
    ufw allow from "$CSLVPN_NPM_IP" to any port 8080 proto tcp >/dev/null || true
    log "8080/tcp открыт только для Nginx Proxy Manager ($CSLVPN_NPM_IP)"
  else
    ufw allow 8080/tcp >/dev/null || true
    log "8080/tcp открыт для всех — ограничьте: CSLVPN_NPM_IP=<IP NPM-сервера>"
  fi
  ufw allow 80/tcp >/dev/null || true
  ufw allow 443/tcp >/dev/null || true
  ufw allow 443/udp >/dev/null || true
  ufw allow "${WG_PORT_BASE}:$((WG_PORT_BASE + 200))/udp" >/dev/null || true
  ufw allow 1701/udp >/dev/null || true
  ufw allow 500/udp >/dev/null || true
  ufw allow 4500/udp >/dev/null || true
  ufw allow 1194/udp >/dev/null || true
  ufw allow 5555/udp >/dev/null || true
  ufw --force enable >/dev/null || true
fi

log "Готово. Панель на узле: http://$(hostname -I | awk '{print $1}'):8080  (логин admin, пароль — в /etc/cslvpn/server.env)"
log "Внешний адрес https://$DOMAIN настраивается в Nginx Proxy Manager: proxy_pass http://<IP узла>:8080"
log "Проверка: curl -s http://127.0.0.1:8080/api/v1/health"
