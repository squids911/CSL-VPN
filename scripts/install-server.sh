#!/usr/bin/env bash
# Установка серверной части CSL-VPN на Ubuntu 26.04 LTS.
#
#   sudo ./scripts/install-server.sh --domain v.csl.by --email admin@csl.by
#
# Скрипт ставит только WireGuard: SSTP/L2TP/OpenVPN/SoftEther и нативный
# L2TP/IPsec (xl2tpd + strongSwan) удалены из продукта.
#   # NPM на отдельном сервере: порт панели открывается только для него
#   sudo CSLVPN_NPM_IP=10.0.0.5 ./scripts/install-server.sh
#
# Если скрипта на сервере ещё нет (ставите прямо по SSH):
#   # публичный репозиторий
#   sudo git clone --depth 1 -b main https://github.com/squids911/CSL-VPN.git /opt/cslvpn
#   # приватный (это ваш репозиторий) — со своим токеном, токен в историю не попадает:
#   read -rsp 'GitHub token: ' GH_TOKEN; echo
#   sudo GIT_ASKPASS=/bin/true git -c credential.helper= clone --depth 1 \
#        -b main "https://x-access-token:$GH_TOKEN@github.com/squids911/CSL-VPN.git" /opt/cslvpn
#   unset GH_TOKEN
#   sudo bash /opt/cslvpn/scripts/install-server.sh --domain v.csl.by --no-certbot
#
# Скрипт идемпотентен: повторный запуск обновляет код и перезапускает сервис.
set -Eeuo pipefail

# Кодировка вывода: скрипт ругается по-русски, а PowerShell на той стороне ждёт
# UTF-8. Без этого в консоли Windows видно «╨Я╤А╨╛╨▓╨╡╤А╨║╨░» вместо кириллицы.
if locale -a 2>/dev/null | grep -qi '^C.utf-\?8$'; then
  export LC_ALL=C.UTF-8 LANG=C.UTF-8
fi

ORIG_ARGS=("$@")
CODE_READY="${CSLVPN_CODE_READY:-0}"

DOMAIN="${CSLVPN_DOMAIN:-v.csl.by}"
EMAIL="${CSLVPN_EMAIL:-admin@csl.by}"

APPDIR="${CSLVPN_APPDIR:-/opt/cslvpn}"
# Адрес репозитория НЕ перетираем: если в /opt/cslvpn уже настроен origin
# (например git@github.com:… с deploy key), работаем с ним. Явный --repo
# имеет приоритет, https — только значение по умолчанию для чистого каталога.
REPO="${CSLVPN_REPO:-}"
REPO_EXPLICIT=0
[[ -n "$REPO" ]] && REPO_EXPLICIT=1
[[ -n "$REPO" ]] || REPO="https://github.com/squids911/CSL-VPN.git"
WG_PORT_BASE="${CSLVPN_WG_PORT:-51820}"
# Основная ветка по умолчанию; явный аргумент имеет приоритет над окружением.
BRANCH="${CSLVPN_BRANCH:-main}"
WITH_CERTBOT="${CSLVPN_CERTBOT:-1}"
# 0 — никогда не трогать git (код уже на месте: залит с ПК или распакован вручную)
WITH_GIT="${CSLVPN_GIT:-1}"
GIT_SSH_KEY="${CSLVPN_GIT_SSH_KEY:-}"
# 1 — обновить код из git, даже если стоит маркер «залито с ПК» (.cslvpn-source)
REFETCH="${CSLVPN_REFETCH:-0}"

# Разбор аргументов: --domain, --email, --branch, --repo, --ssh-key, --refetch,
# --no-git, --no-certbot
while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    --branch) BRANCH="$2"; shift 2 ;;
    --no-certbot) WITH_CERTBOT=0; shift ;;
    --no-softether) shift ;;   # устаревший флаг: SoftEther в продукте больше нет
    --repo) REPO="$2"; REPO_EXPLICIT=1; shift 2 ;;
    --ssh-key) GIT_SSH_KEY="$2"; shift 2 ;;
    --refetch) REFETCH=1; shift ;;
    --code-ready) CODE_READY=1; shift ;;   # внутренний: код уже обновлён
    --no-git) WITH_GIT=0; shift ;;
    -h|--help)
      echo "usage: $0 [--domain v.csl.by] [--email admin@csl.by] [--branch <ветка>] [--repo <url>] [--ssh-key <ключ>] [--refetch] [--no-git] [--no-certbot]
       (--code-ready — служебный: код уже обновлён, блок git пропускается)"
      exit 0 ;;
    *) echo "неизвестный аргумент: $1"
       echo "используйте --help: возможно, запущен СТАРЫЙ скрипт из прошлой копии" >&2
       exit 2 ;;
  esac
done
if [[ -n "$GIT_SSH_KEY" ]]; then
  [[ -f "$GIT_SSH_KEY" ]] || { echo "нет ключа $GIT_SSH_KEY" >&2; exit 2; }
  # sudo вычищает окружение, поэтому GIT_SSH_COMMAND задаём здесь, а не снаружи
  export GIT_SSH_COMMAND="ssh -i $GIT_SSH_KEY -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
fi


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
  chrony unattended-upgrades

# ---------------------------------------------------------------- пользователь
if ! id cslvpn >/dev/null 2>&1; then
  log "Создание системного пользователя cslvpn"
  useradd --system --home "$APPDIR" --shell /usr/sbin/nologin cslvpn
fi

# ---------------------------------------------------------------- код
log "Развёртывание кода в $APPDIR (ветка $BRANCH)"
# Диагностика «запущен старый скрипт»: печатаем, какой файл реально выполняется
# и какая ветка/коммит лежит в $APPDIR. Если там копия из архива — сразу видно.
RUN_BRANCH="$(git -C "$APPDIR" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "не git")"
RUN_COMMIT="$(git -C "$APPDIR" rev-parse --short HEAD 2>/dev/null || echo "-")"
# файл, который реально выполняется (а не «scripts/install-server.sh» из аргументов)
log "Запущен скрипт: $(readlink -f "${BASH_SOURCE[0]}")  |  код: $RUN_BRANCH @ $RUN_COMMIT"
if [[ "$RUN_BRANCH" != "не git" && "$RUN_BRANCH" != "$BRANCH" ]]; then
  log "Внимание: в $APPDIR ветка $RUN_BRANCH, а ставим $BRANCH — переключу на нужную"
fi
SELF="$APPDIR/scripts/install-server.sh"
SELF_SUM_BEFORE="$(md5sum "$SELF" 2>/dev/null | awk '{print $1}')"

if [[ "$CODE_READY" == "1" ]]; then
  log "Код уже обновлён этим запуском — блок git пропускаю"
elif [[ -f "$APPDIR/.cslvpn-source" && "$REFETCH" != "1" && ! -d "$APPDIR/.git" ]]; then
  # Исходники залиты с ПК через Deploy-CslVpn.ps1 (маркер ставится при копировании).
  # Если каталог всё же является git-репозиторием, маркер — просто старая запись
  # от прошлой неудачной попытки: актуальнее git, поэтому идём в ветку git ниже.
  log "Код уже загружен с ПК (маркер .cslvpn-source) — git не используется"
  log "Обновить из git: --refetch"
elif [[ "$WITH_GIT" == "0" ]]; then
  log "Код обновлять не нужно (--no-git)"
elif [[ -d "$APPDIR/.git" ]]; then
  CUR_ORIGIN="$(git -C "$APPDIR" remote get-url origin 2>/dev/null || true)"
  if [[ "$REPO_EXPLICIT" == "1" || -z "$CUR_ORIGIN" ]]; then
    git -C "$APPDIR" remote set-url origin "$REPO" 2>/dev/null \
      || git -C "$APPDIR" remote add origin "$REPO"
    CUR_ORIGIN="$REPO"
  else
    log "origin уже настроен ($CUR_ORIGIN) — не меняю, использую его"
  fi
  log "Обновление кода из git: $CUR_ORIGIN (ветка $BRANCH)"
  if ! git -C "$APPDIR" fetch --quiet origin "$BRANCH"; then
    die "не удалось получить ветку $BRANCH из $CUR_ORIGIN.
       Если адрес https:// — GitHub не принимает пароль, нужен токен или SSH-ключ:
         git -C $APPDIR remote set-url origin git@github.com:squids911/CSL-VPN.git
         bash $APPDIR/scripts/install-server.sh --ssh-key /root/.ssh/cslvpn_deploy …
       Полный сброс к рабочему варианту: bash $APPDIR/scripts/bootstrap-ssh.sh --update --ssh-key /root/.ssh/cslvpn_deploy"
  fi
  git -C "$APPDIR" checkout -f -q -B "$BRANCH" FETCH_HEAD  # -f: перезаписать старые копии
  rm -f "$APPDIR/.cslvpn-source"                           # маркер больше не актуален
  log "Код: $(git -C "$APPDIR" rev-parse --abbrev-ref HEAD) @ $(git -C "$APPDIR" rev-parse --short HEAD)"
elif [[ -d "$APPDIR" && -n "$(ls -A "$APPDIR" 2>/dev/null)" ]]; then
  # Каталог уже занят (остался от прошлой попытки или распакован из архива).
  # «Усыновляем» его: git init + fetch + checkout -f — файлы из репозитория
  # обновятся, посторонние останутся, ничего не удаляем.
  log "Каталог $APPDIR не пуст — подключаю его к git (файлы не удаляю)"
  git -C "$APPDIR" init --quiet
  CUR_ORIGIN="$(git -C "$APPDIR" remote get-url origin 2>/dev/null || true)"
  if [[ "$REPO_EXPLICIT" == "1" || -z "$CUR_ORIGIN" ]]; then
    git -C "$APPDIR" remote remove origin >/dev/null 2>&1 || true
    git -C "$APPDIR" remote add origin "$REPO"
  fi
  if ! git -C "$APPDIR" fetch --quiet --depth 1 origin "$BRANCH"; then
    die "не удалось получить ветку $BRANCH из $REPO.
       Приватный репозиторий требует ключ: --ssh-key /root/.ssh/cslvpn_deploy
       либо токен: --repo \"https://x-access-token:<token>@github.com/squids911/CSL-VPN.git\""
  fi
  git -C "$APPDIR" checkout -f -q -B "$BRANCH" FETCH_HEAD
elif ! git clone --quiet --depth 1 --branch "$BRANCH" "$REPO" "$APPDIR"; then
  # Типичная причина — приватный репозиторий без токена на сервере.
  die "не удалось склонировать $REPO (ветка $BRANCH).
       Для приватного репозитория нужен токен:
         read -rsp 'GitHub token: ' GH_TOKEN; echo
         sudo GIT_ASKPASS=/bin/true git -c credential.helper= clone --depth 1 \
              -b $BRANCH \"https://x-access-token:\$GH_TOKEN@github.com/squids911/CSL-VPN.git\" $APPDIR
       Либо залейте исходники с ПК (docs/deploy-remote.md §5.1) и запустите скрипт снова."
fi

SELF_SUM_AFTER="$(md5sum "$SELF" 2>/dev/null | awk '{print $1}')"
if [[ "$CODE_READY" != "1" && -n "$SELF_SUM_AFTER" && "$SELF_SUM_BEFORE" != "$SELF_SUM_AFTER" ]]; then
  # Только что выполнившийся файл изменился — bash читает скрипт по мере работы,
  # поэтому дальше идём с копии в /tmp (иначе возможны «неожиданные» ошибки парсера).
  COPY="/tmp/cslvpn-install-$$.sh"
  cp -f "$SELF" "$COPY"
  log "Установщик обновлён — продолжаю с копии $COPY"
  exec bash "$COPY" --code-ready "${ORIG_ARGS[@]}"
fi

python3 -m venv "$APPDIR/.venv"
"$APPDIR/.venv/bin/pip" install --quiet --upgrade pip wheel
"$APPDIR/.venv/bin/pip" install --quiet -r "$APPDIR/server/requirements.txt"
# Код принадлежит root (служба работает под cslvpn: чтение достаточно, а писать в
# свой код процесс не должен). venv — отдельно: интерпретатор должен уметь
# запускаться пользователем cslvpn, поэтому /opt/cslvpn/.venv остаётся 755.
# Данные — только в /var/lib/cslvpn.
chown -R root:root "$APPDIR"
chmod -R go-w "$APPDIR" 2>/dev/null || true
chmod -R u+rwX,go+rX,go-w "$APPDIR/.venv" 2>/dev/null || true
mkdir -p /var/lib/cslvpn /etc/cslvpn /var/lib/cslvpn/downloads
chown -R cslvpn:cslvpn /var/lib/cslvpn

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
CSLVPN_ADMIN_PASSWORD="$ADMIN_PASSWORD"
CSLVPN_WG_MODE=real
CSLVPN_MASTER_PASSWORD_REQUIRED=1
# Production: cookie только через HTTPS. Для отдельного HTTP-стенда настройте явно.
CSLVPN_COOKIE_SECURE=1
# Укажите IP/CIDR непосредственного Nginx Proxy Manager до включения allowlist.
CSLVPN_TRUSTED_PROXY_NETS=
CSLVPN_DEMO=0
CSLVPN_WG_PORT=$WG_PORT_BASE
CSLVPN_TRUSTED_HOSTS=*
EOF
  chmod 600 /etc/cslvpn/server.env
  chown root:root /etc/cslvpn/server.env
  log "Пароль администратора панели: $ADMIN_PASSWORD  (сохранён в /etc/cslvpn/server.env)"
  log "Смените его после первого входа: /settings"
fi
# server.env читают и bash (set -a; . file), и systemd (EnvironmentFile=), и
# скрипты сброса пароля. Значение с пробелом/скобкой/| ломает bash без кавычек,
# поэтому приводим файл к безопасному виду перед первым source.
cslvpn_fix_env() {
  local f="${1:-/etc/cslvpn/server.env}" tmp
  [[ -f "$f" ]] || return 0
  tmp="$(mktemp)"
  ENV_FILE_IN="$f" python3 - "$f" >"$tmp" <<'PYENVFIX' || { rm -f "$tmp"; return 1; }
import os, re, sys, shlex

path = sys.argv[1]
out = []
changed = 0
bad = []
for raw in open(path, encoding="utf-8", errors="replace"):
    line = raw.rstrip("\r\n")
    if not line.strip() or line.lstrip().startswith("#") or "=" not in line:
        out.append(line)
        continue
    key, value = line.split("=", 1)
    key = key.strip()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
        out.append(line)
        continue
    # уже в кавычках — оставляем, снимая кавычки для проверки
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        raw_value = value[1:-1]
    else:
        raw_value = value
    if re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]*", raw_value):
        out.append(f"{key}={raw_value}")          # безопасно без кавычек (* — это ok)
    elif "'" not in raw_value and "\n" not in raw_value:
        # одинарные кавычки понимают и bash, и systemd (EnvironmentFile=)
        out.append(f"{key}='{raw_value}'")
        changed += 1
    else:
        # кавычку внутри значения ни bash, ни systemd не разберут одинаково:
        # оставляем как есть и предупреждаем — пароль лучше сменить
        out.append(line)
        bad.append(key)
sys.stdout.write("\n".join(out) + "\n")
if changed:
    print(f"[cslvpn] server.env: значения взяты в кавычки в {changed} строк(ах) — "
          f"файл теперь читают и bash, и systemd", file=sys.stderr)
if bad:
    print("[cslvpn] ВНИМАНИЕ: в этих переменных есть одинарная кавычка, они остались "
          "без изменений: " + ", ".join(bad) + " — смените пароль (без ' внутри)", file=sys.stderr)
PYENVFIX
  if [[ -s "$tmp" ]]; then
    cat "$tmp" > "$f"      # сохраняем владельца и права (600 root:root)
    rm -f "$tmp"
  else
    rm -f "$tmp"
    echo "[cslvpn] не удалось разобрать $f (см. выше) — оставляю как есть" >&2
  fi
}
cslvpn_fix_env /etc/cslvpn/server.env
if ! ( set -a; source /etc/cslvpn/server.env; set +a ) 2>/dev/null; then
  echo "[cslvpn] server.env не читается, проблемные строки:" >&2
  grep -nE '^[A-Za-z_][A-Za-z0-9_]*=.*[()&|;<>`$\ ].*$' /etc/cslvpn/server.env | grep -v "='" | head -5 >&2 || true
  echo "  исправьте вручную: CSLVPN_ADMIN_PASSWORD='ваш пароль' (в одинарных кавычках)" >&2
  exit 2
fi
set -a; source /etc/cslvpn/server.env; set +a

# Недостающие переменные (установки, созданные прежними версиями) — дописываем,
# не трогая то, что уже задано администратором.
cslvpn_ensure_env() {  # ключ, значение, комментарий
  local key="$1" value="$2" comment="${3:-}"
  grep -q "^${key}=" /etc/cslvpn/server.env && return 0
  { [[ -n "$comment" ]] && echo "# $comment"; echo "${key}=${value}"; } >> /etc/cslvpn/server.env
  log "server.env: добавлен $key"
}
# Подсеть LAN сервера (интерфейс маршрута по умолчанию) — для доступа из VPN
WAN_IF="$(ip -4 route show default | awk '/default/ {print $5; exit}')"
LAN_CIDR=""
if [[ -n "$WAN_IF" ]]; then
  LAN_ADDR="$(ip -4 -o addr show dev "$WAN_IF" | awk '{print $4; exit}')"
  [[ -n "$LAN_ADDR" ]] && LAN_CIDR="$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)' "$LAN_ADDR")"
fi
cslvpn_ensure_env CSLVPN_LAN_SUBNETS "${CSLVPN_LAN_SUBNETS:-$LAN_CIDR}" \
  "Подсети LAN сервера через запятую: доступ из VPN для сетей с allow_lan"
cslvpn_ensure_env CSLVPN_LAN_NAT "${CSLVPN_LAN_NAT:-1}" \
  "1 — masquerade VPN→LAN (работает без маршрута на шлюзе LAN); 0 — маршрутизация без NAT"
# ---------------------------------------------------------------- systemd
log "Установка systemd-юнитов"
install -m 644 "$APPDIR/deploy/server/cslvpn-server.service" /etc/systemd/system/
install -m 644 "$APPDIR/deploy/server/cslvpn-wg-sync.service" /etc/systemd/system/ 2>/dev/null || true
install -m 644 "$APPDIR/deploy/server/cslvpn-wg-sync.timer" /etc/systemd/system/ 2>/dev/null || true
systemctl daemon-reload

# Проверяем, что приложение вообще импортируется с боевыми переменными окружения:
# иначе служба будет молча перезапускаться, а причина останется в журнале.
log "Проверка приложения (import cslvpn.main от пользователя cslvpn)"
# Окружение передаём явно: sudo по умолчанию вычищает его ("-E" игнорируется и
# предупреждает), из-за чего приложение видело пустой CSLVPN_DATA, пыталось
# создать data/ рядом с кодом (root-only) и падало с PermissionError.
# Проверяем теми же переменными, с которыми его запустит systemd (EnvironmentFile).
if ! ( cd "$APPDIR/server" && \
       sudo -u cslvpn env -i \
            HOME=/var/lib/cslvpn PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 \
            PYTHONPATH="$APPDIR/server" \
            $(grep -vE '^\s*(#|$)' /etc/cslvpn/server.env) \
            "$APPDIR/.venv/bin/python" -c 'import cslvpn.main' ) \
       2>/tmp/cslvpn-import.log; then
  tail -20 /tmp/cslvpn-import.log
  die "приложение не стартует (см. traceback выше). Исправьте и запустите установку снова."
fi
rm -f /tmp/cslvpn-import.log
log "Импорт успешен, запускаю службу"

systemctl enable --now cslvpn-server.service
systemctl enable --now cslvpn-wg-sync.timer 2>/dev/null || true

# ---------------------------------------------------------------- WireGuard
log "Подготовка ядра для WireGuard"
install -d -m 700 /etc/wireguard
# Транзит между сетями и NAT не включаем: VPN нужен только для связанности
# устройств внутри подсетей (решение заказчика). Маршрутизацию внутри одной
# подсети обеспечивает сам интерфейс сети, ip_forward для этого не нужен.
# ip_forward=1: сервер маршрутизирует между интерфейсами VPN-сетей (csl<N>),
# LAN и внешним интерфейсом («выход в интернет через узел»). Что именно
# разрешено — решают цепочки CSLVPN-FWD/CSLVPN-POST, которые пересобирает
# cslvpn-wg-sync (deploy/server/cslvpn-wg-sync.service).
# rp_filter=2 (свободный): трафик exit-node приходит на внешний интерфейс, а
# уходит в туннель — маршрутизация асимметричная.
cat > /etc/sysctl.d/90-cslvpn.conf <<'SYSCTL'
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=0
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
SYSCTL
sysctl --system >/dev/null

# ---------------------------------------------------------------- TLS
# TLS обслуживает внешний Nginx Proxy Manager (свой сертификат), поэтому на узле
# нет ни nginx, ни certbot: приложение слушает 8080 и доступно напрямую по IP.
# На обновлении не перезаписываем заданные администратором TLS, proxy и Host
# политики. Для защищённого режима IP обратного прокси должен быть настроен в
# CSLVPN_TRUSTED_PROXY_NETS, а доступ к 8080 ограничен firewall.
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
  # WireGuard: по порту на сеть, начиная с базового (51820 + id сети)
  ufw allow "${WG_PORT_BASE}:$((WG_PORT_BASE + 200))/udp" >/dev/null || true
  ufw --force enable >/dev/null || true
fi

# ---------------------------------------------------------------- сети и правила
# Первый запуск синхронизации: интерфейсы WireGuard, NAT для «выхода в
# интернет через узел» и правила пересылки VPN↔VPN / VPN↔LAN. Дальше — по
# таймеру cslvpn-wg-sync.
log "Синхронизация сетей (WireGuard, правила пересылки)"
if ! ( cd "$APPDIR/server" && PYTHONPATH="$APPDIR/server" \
       "$APPDIR/.venv/bin/python" -m cslvpn.sync_wireguard ) 2>&1 | tail -25; then
  log "Синхронизация завершилась с ошибкой — journalctl -u cslvpn-wg-sync"
fi

# ---------------------------------------------------------------- проверка живости
for i in $(seq 1 20); do
  if curl -fsS --max-time 2 http://127.0.0.1:8080/api/v1/health >/dev/null 2>&1; then
    log "Панель отвечает: $(curl -fsS --max-time 2 http://127.0.0.1:8080/api/v1/health)"
    break
  fi
  sleep 1
  if [[ $i -eq 20 ]]; then
    log "Панель не ответила за 20 с — последние строки журнала:"
    journalctl -u cslvpn-server -n 30 --no-pager || true
    log "Диагностика: sudo bash $APPDIR/deploy/server/cslvpn-diagnose.sh"
  fi
done

log "Готово. Панель на узле: http://$(hostname -I | awk '{print $1}'):8080  (логин admin, пароль — в /etc/cslvpn/server.env)"
log "Внешний адрес https://$DOMAIN настраивается в Nginx Proxy Manager: proxy_pass http://<IP узла>:8080"
log "Проверка: curl -s http://127.0.0.1:8080/api/v1/health"
