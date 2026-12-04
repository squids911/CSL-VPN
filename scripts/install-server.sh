#!/usr/bin/env bash
# Установка серверной части CSL-VPN на Ubuntu 26.04 LTS.
#
#   sudo ./scripts/install-server.sh --domain v.csl.by --email admin@csl.by
#   # без SoftEther (быстрее; WireGuard и нативный L2TP/IPsec остаются)
#   sudo ./scripts/install-server.sh --no-softether
#   # NPM на отдельном сервере: порт панели открывается только для него
#   sudo CSLVPN_NPM_IP=10.0.0.5 ./scripts/install-server.sh
#
# Если скрипта на сервере ещё нет (ставите прямо по SSH):
#   # публичный репозиторий
#   sudo git clone --depth 1 -b arena/4ce070d3-csl-vpn https://github.com/squids911/CSL-VPN.git /opt/cslvpn
#   # приватный (это ваш репозиторий) — со своим токеном, токен в историю не попадает:
#   read -rsp 'GitHub token: ' GH_TOKEN; echo
#   sudo GIT_ASKPASS=/bin/true git -c credential.helper= clone --depth 1 \
#        -b arena/4ce070d3-csl-vpn "https://x-access-token:$GH_TOKEN@github.com/squids911/CSL-VPN.git" /opt/cslvpn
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

# Разбор аргументов: --domain, --email, --branch, --no-certbot, --no-softether
while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    --branch) BRANCH="$2"; shift 2 ;;
    --no-certbot) WITH_CERTBOT=0; shift ;;
    --no-softether) WITH_SOFTETHER=0; shift ;;
    --repo) REPO="$2"; REPO_EXPLICIT=1; shift 2 ;;
    --ssh-key) GIT_SSH_KEY="$2"; shift 2 ;;
    --refetch) REFETCH=1; shift ;;
    --code-ready) CODE_READY=1; shift ;;   # внутренний: код уже обновлён
    --no-git) WITH_GIT=0; shift ;;
    -h|--help)
      echo "usage: $0 [--domain v.csl.by] [--email admin@csl.by] [--branch <ветка>] [--repo <url>] [--ssh-key <ключ>] [--refetch] [--no-git] [--no-certbot] [--no-softether]
       (--code-ready — служебный: код уже обновлён, блок git пропускается)"
      exit 0 ;;
    *) echo "неизвестный аргумент: $1"
       echo "используйте --help: возможно, запущен СТАРЫЙ скрипт из прошлой копии" >&2
       exit 2 ;;
  esac
done
APPDIR="${CSLVPN_APPDIR:-/opt/cslvpn}"
# Адрес репозитория НЕ перетираем: если в /opt/cslvpn уже настроен origin
# (например git@github.com:… с deploy key), работаем с ним. Явный --repo
# имеет приоритет, https — только значение по умолчанию для чистого каталога.
REPO="${CSLVPN_REPO:-}"
REPO_EXPLICIT=0
[[ -n "$REPO" ]] && REPO_EXPLICIT=1
[[ -n "$REPO" ]] || REPO="https://github.com/squids911/CSL-VPN.git"
WG_PORT_BASE="${CSLVPN_WG_PORT:-51820}"
# Ветка репозитория: по умолчанию рабочая ветка проекта (в main код ещё не слит)
BRANCH="${CSLVPN_BRANCH:-arena/4ce070d3-csl-vpn}"
WITH_SOFTETHER="${CSLVPN_SOFTETHER:-1}"
WITH_CERTBOT="${CSLVPN_CERTBOT:-1}"
# 0 — никогда не трогать git (код уже на месте: залит с ПК или распакован вручную)
WITH_GIT="${CSLVPN_GIT:-1}"
GIT_SSH_KEY="${CSLVPN_GIT_SSH_KEY:-}"
# 1 — обновить код из git, даже если стоит маркер «залито с ПК» (.cslvpn-source)
REFETCH="${CSLVPN_REFETCH:-0}"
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
  strongswan strongswan-pki libstrongswan-extra-plugins xl2tpd ppp libcharon-extra-plugins \
  build-essential cmake pkg-config libssl-dev libsodium-dev libreadline-dev zlib1g-dev \
  chrony unattended-upgrades xz-utils patch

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
CSLVPN_SE_MODE=$([[ "$WITH_SOFTETHER" == "1" ]] && echo real || echo lab)
CSLVPN_L2TP_MODE=real
# Стек L2TP/IPsec: softether — встроенная функция SoftEther (любое число сетей),
# native — xl2tpd + strongSwan (один LNS на одну сеть). Порт UDP 500/4500 общий.
CSLVPN_L2TP_STACK=${CSLVPN_L2TP_STACK:-softether}
# Общий IPsec PSK узла. 9 символов — рекомендация SoftEther (старые Android).
CSLVPN_L2TP_PSK=$(openssl rand -base64 12 | tr -dc 'A-Za-z0-9' | cut -c1-9)
CSLVPN_MASTER_PASSWORD_REQUIRED=1
# auto: Secure-cookie только за HTTPS (NPM). Для прямого http://<IP>:8080 подходит
CSLVPN_COOKIE_SECURE=auto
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
cslvpn_ensure_env CSLVPN_L2TP_STACK "${CSLVPN_L2TP_STACK:-softether}" \
  "Стек L2TP/IPsec: softether | native (xl2tpd + strongSwan)"
if [[ -z "${CSLVPN_L2TP_PSK:-}" ]]; then
  CSLVPN_L2TP_PSK="$(openssl rand -base64 12 | tr -dc 'A-Za-z0-9' | cut -c1-9)"
fi
cslvpn_ensure_env CSLVPN_L2TP_PSK "$CSLVPN_L2TP_PSK" \
  "Общий IPsec PSK узла (SoftEther L2TP/IPsec). 9 символов — рекомендация SoftEther"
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
cslvpn_ensure_env CSLVPN_SE_CERT "${CSLVPN_SE_CERT:-/etc/cslvpn/se/fullchain.pem}" \
  "TLS-сертификат для SSTP/OpenVPN в SoftEther (экспорт из Nginx Proxy Manager)"
cslvpn_ensure_env CSLVPN_SE_KEY "${CSLVPN_SE_KEY:-/etc/cslvpn/se/privkey.pem}" \
  "Приватный ключ этого сертификата"
mkdir -p /etc/cslvpn/se && chmod 700 /etc/cslvpn/se
set -a; source /etc/cslvpn/server.env; set +a

# ---------------------------------------------------------------- systemd
log "Установка systemd-юнитов"
install -m 644 "$APPDIR/deploy/server/cslvpn-server.service" /etc/systemd/system/
install -m 644 "$APPDIR/deploy/server/cslvpn-wg-sync.service" /etc/systemd/system/ 2>/dev/null || true
install -m 644 "$APPDIR/deploy/server/cslvpn-wg-sync.timer" /etc/systemd/system/ 2>/dev/null || true
# Обновление TLS-сертификата с узла Nginx Proxy Manager (включается только
# при наличии /etc/cslvpn/cert-pull.env — см. docs/install-server.md, п. 3.2).
install -m 755 "$APPDIR/deploy/server/cslvpn-cert-pull.sh" /usr/local/sbin/cslvpn-cert-pull 2>/dev/null || true
install -m 644 "$APPDIR/deploy/server/cslvpn-cert-pull.service" /etc/systemd/system/ 2>/dev/null || true
install -m 644 "$APPDIR/deploy/server/cslvpn-cert-pull.timer" /etc/systemd/system/ 2>/dev/null || true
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
systemctl enable --now cslvpn-cert-pull.timer 2>/dev/null || true

# ---------------------------------------------------------------- WireGuard
log "Подготовка ядра для WireGuard"
install -d -m 700 /etc/wireguard
# Транзит между сетями и NAT не включаем: VPN нужен только для связанности
# устройств внутри подсетей (решение заказчика). Маршрутизацию внутри одной
# подсети обеспечивает сам интерфейс сети, ip_forward для этого не нужен.
# ip_forward=1: сервер маршрутизирует между интерфейсами VPN-сетей (csl<N>,
# tap_csl<N>) и LAN. Что именно разрешено — решают цепочки CSLVPN-FWD/CSLVPN-POST,
# которые пересобирает cslvpn-wg-sync (deploy/server/cslvpn-wg-sync.service).
# rp_filter=2 (свободный): адреса клиентов SoftEther лежат в верхней половине
# подсети сети, а маршрут в нижнюю половину идёт через другой интерфейс.
cat > /etc/sysctl.d/90-cslvpn.conf <<'SYSCTL'
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=0
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
SYSCTL
sysctl --system >/dev/null

# ---------------------------------------------------------------- L2TP/IPsec
log "Настройка L2TP/IPsec (стек: ${CSLVPN_L2TP_STACK:-softether})"
CSLVPN_L2TP_STACK="${CSLVPN_L2TP_STACK:-softether}" bash "$APPDIR/deploy/server/cslvpn-l2tp-setup.sh" \
  || log "L2TP-настройка завершилась с замечаниями — см. вывод"

# ---------------------------------------------------------------- SoftEther (опционально)
# Свежих готовых бинарников под Linux SoftEther не публикует, поэтому сборка из
# исходников — но с понятной диагностикой и правильными зависимостями (cmake).
if [[ "$WITH_SOFTETHER" == "1" ]]; then
  SE_PATCH="${CSLVPN_SE_PATCH:-1}"
  SE_PATCH_FILE="$APPDIR/deploy/softether/0001-ppp-do-not-starve-the-receive-tube.patch"
  SE_PATCH_SUM=""
  [[ -f "$SE_PATCH_FILE" ]] && SE_PATCH_SUM="$(sha256sum "$SE_PATCH_FILE" | awk '{print $1}')"
  # Уже установленная сборка без патча PPPGetNextPacket пересобирается: без него
  # L2TP-сессии зависают на IPCP (подтверждено трассировкой 03.12.2026).
  SE_INSTALLED_MARK="$(cat /usr/local/vpnserver/.cslvpn-ppp-fix 2>/dev/null || true)"
  if [[ -x /usr/local/vpnserver/vpnserver && "$SE_PATCH" == "1" && -n "$SE_PATCH_SUM" \
        && "$SE_INSTALLED_MARK" != "$SE_PATCH_SUM" ]]; then
    log "Установлен SoftEther без актуального патча PPP — пересобираю"
    SE_REBUILD=1
  fi
  if [[ ! -x /usr/local/vpnserver/vpnserver || "${SE_REBUILD:-0}" == "1" ]]; then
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

    # Исправление зависания IPCP в L2TP (PPPGetNextPacket): без него клиент
    # подтверждает запрос сервера, а сервер не читает ответ из очереди.
    if [[ "$SE_PATCH" == "1" ]]; then
      [[ -f "$SE_PATCH_FILE" ]] || die "нет файла патча $SE_PATCH_FILE"
      patch -p1 --dry-run -s -d "$tmp/src" < "$SE_PATCH_FILE" \
        || die "патч $SE_PATCH_FILE не подходит к исходникам SoftEther (другая версия?).
       Отключить проверку: CSLVPN_SE_PATCH=0 bash scripts/install-server.sh"
      patch -p1 -s -d "$tmp/src" < "$SE_PATCH_FILE" || die "не удалось применить патч PPP"
      log "Применён патч PPPGetNextPacket (L2TP: защита от зависания на IPCP)"
    else
      log "Патч PPP отключён (CSLVPN_SE_PATCH=0): L2TP может зависать на IPCP"
    fi

    # Проект на CMake: configure создаёт Makefile в подкаталоге build/,
    # поэтому и собираем, и устанавливаем через "make -C build".
    log "cmake: конфигурация (Makefile появится в build/)"
    if ! cmake -S "$tmp/src" -B "$tmp/src/build" \
            -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_INSTALL_PREFIX=/usr/local \
            >"$tmp/configure.log" 2>&1; then
      tail -25 "$tmp/configure.log"
      die "cmake-конфигурация SoftEther завершилась ошибкой (лог выше)"
    fi
    [[ -f "$tmp/src/build/Makefile" ]] || die "cmake не создал build/Makefile — см. $tmp/configure.log"

    log "Сборка (make -j$(nproc))"
    if ! make -C "$tmp/src/build" -j"$(nproc)" >"$tmp/make.log" 2>&1; then
      tail -40 "$tmp/make.log"
      die "сборка SoftEther завершилась ошибкой (лог выше)"
    fi

    log "Установка SoftEther (make install)"
    if ! make -C "$tmp/src/build" install >"$tmp/install.log" 2>&1; then
      tail -25 "$tmp/install.log"
      die "make install SoftEther завершился ошибкой"
    fi
    rm -rf "$tmp"

    # Куда установились бинарники: libexec (GNUInstallDirs) на Debian/Ubuntu
    SE_DIR=""
    for cand in /usr/local/libexec/softether/vpnserver /usr/local/lib/softether/vpnserver; do
      [[ -x "$cand/vpnserver" ]] && SE_DIR="$cand" && break
    done
    if [[ -z "$SE_DIR" ]]; then
      SE_DIR="$(dirname "$(find /usr/local -maxdepth 5 -type f -name vpnserver -perm -u+x 2>/dev/null | head -1)")"
    fi

    if [[ -x "$SE_DIR/vpnserver" ]]; then
      # Симлинк для совместимости: и приложение, и документация ждут /usr/local/vpnserver
      ln -sfn "$SE_DIR" /usr/local/vpnserver
      # Отметка о применённом патче — по ней установщик поймёт, что пересборка не нужна
      [[ "$SE_PATCH" == "1" && -n "$SE_PATCH_SUM" ]] && echo "$SE_PATCH_SUM" > "$SE_DIR/.cslvpn-ppp-fix"
      VPNCMD="$(command -v vpncmd || true)"
      [[ -z "$VPNCMD" ]] && VPNCMD="$SE_DIR/vpncmd"
      mkdir -p /etc/cslvpn
      # приложение вызывает vpncmd — фиксируем найденный путь в server.env
      if [[ -f /etc/cslvpn/server.env ]]; then
        if grep -q "^CSLVPN_VPNCMD=" /etc/cslvpn/server.env; then
          sed -i "s|^CSLVPN_VPNCMD=.*|CSLVPN_VPNCMD=$VPNCMD|" /etc/cslvpn/server.env
        else
          echo "CSLVPN_VPNCMD=$VPNCMD" >> /etc/cslvpn/server.env
        fi
      fi
      cat > /etc/cslvpn/softether.conf <<EOF
# Сгенерировано установщиком CSL-VPN
SE_DIR=$SE_DIR
VPNCMD=$VPNCMD
EOF
      log "SoftEther установлен: $SE_DIR (симлинк /usr/local/vpnserver, vpncmd: $VPNCMD)"

      # systemd-юнит: подставляем реальные пути (у проекта свой формат каталогов)
      sed -e "s|/usr/local/vpnserver|$SE_DIR|g" \
          "$APPDIR/deploy/server/softether-vpnserver.service" \
          > /etc/systemd/system/softether-vpnserver.service
      grep -q "^WorkingDirectory=" /etc/systemd/system/softether-vpnserver.service ||
        sed -i "/^\[Service\]/a WorkingDirectory=$SE_DIR" /etc/systemd/system/softether-vpnserver.service
      systemctl daemon-reload
      systemctl enable softether-vpnserver.service 2>/dev/null || true
      systemctl restart softether-vpnserver.service 2>/dev/null \
        || log "SoftEther не стартовал — смотрите: journalctl -u softether-vpnserver -n 50"
      sleep 2
      if systemctl is-active --quiet softether-vpnserver.service; then
        log "Служба SoftEther активна"
      else
        log "Служба SoftEther не активна. Проверьте вручную: $SE_DIR/vpnserver start"
      fi
      systemctl restart cslvpn-server.service 2>/dev/null || true
    else
      log "SoftEther собран, но бинарник не найден (искали в /usr/local/lib*/softether) —"
      log "проверьте вывод make install выше. WireGuard и нативный L2TP/IPsec работают и без него."
    fi
  else
    log "SoftEther уже установлен: пропускаю сборку"
  fi
fi

# ---------------------------------------------------------------- TLS
# TLS обслуживает внешний Nginx Proxy Manager (свой сертификат), поэтому на узле
# нет ни nginx, ни certbot: приложение слушает 8080 и доступно напрямую по IP.
# Проверка host-заголовка отключена, чтобы работать за reverse-proxy заказчика.
# Старые установки: CSLVPN_COOKIE_SECURE=1 ломал вход по http://<IP>:8080
if grep -qE '^CSLVPN_COOKIE_SECURE=(1|true|yes|on)$' /etc/cslvpn/server.env 2>/dev/null; then
  sed -i "s|^CSLVPN_COOKIE_SECURE=.*|CSLVPN_COOKIE_SECURE=auto|" /etc/cslvpn/server.env
  log "CSLVPN_COOKIE_SECURE переведён в auto (Secure только за HTTPS)"
fi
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
  # SSTP: TLS-порт SoftEther (443/tcp занят Nginx Proxy Manager)
  ufw allow "${CSLVPN_SSTP_PORT:-4443}/tcp" >/dev/null || true
  ufw allow "${WG_PORT_BASE}:$((WG_PORT_BASE + 200))/udp" >/dev/null || true
  ufw allow 1701/udp >/dev/null || true
  ufw allow 500/udp >/dev/null || true
  ufw allow 4500/udp >/dev/null || true
  ufw allow 1194/udp >/dev/null || true
  ufw allow 5555/udp >/dev/null || true
  ufw --force enable >/dev/null || true
fi

# ---------------------------------------------------------------- сети и правила
# Первый запуск reconciler: хабы, мосты TAP, DHCP, пользователи SoftEther,
# L2TP/IPsec, правила пересылки VPN↔VPN и VPN↔LAN. Дальше — каждые 2 минуты.
log "Синхронизация сетей (WireGuard, SoftEther, правила пересылки)"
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
