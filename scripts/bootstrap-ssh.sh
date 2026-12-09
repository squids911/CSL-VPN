#!/usr/bin/env bash
# CSL-VPN · установка прямо по SSH, когда на сервере ещё нет свежего кода.
#
#   # 1) первый раз: скачать скрипт и запустить (одна строка)
#   curl -fsSL -o /tmp/cslvpn-boot.sh \
#     https://raw.githubusercontent.com/squids911/CSL-VPN/main/scripts/bootstrap-ssh.sh
#   sudo bash /tmp/cslvpn-boot.sh --domain v.csl.by --no-certbot --ssh-key /root/.ssh/cslvpn_deploy
#
#   # 2) подтянуть только свежий код (без установки)
#   sudo bash scripts/bootstrap-ssh.sh --update
#
#   # 3) скрипт уже лежит в /opt/cslvpn (архив или старая копия) — обновить и поставить
#   sudo bash /opt/cslvpn/scripts/bootstrap-ssh.sh --refetch --ssh-key /root/.ssh/cslvpn_deploy
#
# Зачем нужен отдельный файл: установщик из старой копии не знает новых флагов
# (например --ssh-key). Этот скрипт сначала обновляет код из git, потом запускает
# уже свежий scripts/install-server.sh.
set -Eeuo pipefail

REPO="${CSLVPN_REPO:-git@github.com:squids911/CSL-VPN.git}"
BRANCH="${CSLVPN_BRANCH:-main}"
APPDIR="${CSLVPN_APPDIR:-/opt/cslvpn}"
SSH_KEY="${CSLVPN_GIT_SSH_KEY:-}"
REPO_SET="${CSLVPN_REPO:+1}"; REPO_SET="${REPO_SET:-0}"
DOMAIN="${CSLVPN_DOMAIN:-v.csl.by}"
EMAIL="${CSLVPN_EMAIL:-admin@csl.by}"
UPDATE_ONLY=0
INSTALL_ARGS=()

log()  { printf '\033[1;34m[cslvpn]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[ошибка]\033[0m %s\n' "$*" >&2; exit 1; }
# Подсказка при неудачном git fetch: чаще всего это https-remote без токена
fetch_help() {
  local origin key_hint
  origin="$(git -C "$APPDIR" remote get-url origin 2>/dev/null || echo "не задан")"
  if [[ -n "$SSH_KEY" ]]; then key_hint="ssh -i $SSH_KEY -T git@github.com"
  else key_hint="bash $0 --update --ssh-key /root/.ssh/cslvpn_deploy"; fi
  printf 'git fetch не удался (origin: %s).\n' "$origin"
  printf '  Проверка ключа: %s\n' "$key_hint"
  printf '  Если origin начинается с https:// — GitHub не принимает пароль, переключите на SSH:\n'
  printf '    git -C %s remote set-url origin git@github.com:squids911/CSL-VPN.git\n' "$APPDIR"
  printf '  Либо задайте другой адрес: --repo <url> (например с токеном)\n'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --update)    UPDATE_ONLY=1; shift ;;
    --refetch)   INSTALL_ARGS+=("--refetch"); shift ;;
    --ssh-key)   SSH_KEY="$2"; shift 2 ;;
    --repo)      REPO="$2"; REPO_SET=1; shift 2 ;;
    --branch)    BRANCH="$2"; shift 2 ;;
    --app-dir)   APPDIR="$2"; shift 2 ;;
    --domain)    DOMAIN="$2"; INSTALL_ARGS+=("--domain" "$2"); shift 2 ;;
    --email)     EMAIL="$2"; INSTALL_ARGS+=("--email" "$2"); shift 2 ;;
    --no-certbot|--no-git) INSTALL_ARGS+=("$1"); shift ;;
    --no-softether) shift ;;   # устаревший флаг: SoftEther удалён из продукта
    -h|--help)
      sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "неизвестный аргумент: $1 (см. --help)" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "запустите от root (sudo)"

if [[ -n "$SSH_KEY" ]]; then
  [[ -f "$SSH_KEY" ]] || die "нет ключа $SSH_KEY"
  export GIT_SSH_COMMAND="ssh -i $SSH_KEY -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
  log "git будет использовать ключ $SSH_KEY"
fi

# ---------------------------------------------------------------- код
mkdir -p "$APPDIR"
if [[ -d "$APPDIR/.git" ]]; then
  CUR_ORIGIN="$(git -C "$APPDIR" remote get-url origin 2>/dev/null || true)"
  if [[ -n "$CUR_ORIGIN" && "$REPO_SET" != "1" ]]; then
    REPO="$CUR_ORIGIN"
    log "origin уже настроен ($REPO) — использую его"
  else
    git -C "$APPDIR" remote set-url origin "$REPO" 2>/dev/null || git -C "$APPDIR" remote add origin "$REPO"
  fi
  log "Обновляю код: $APPDIR (ветка $BRANCH)"
  git -C "$APPDIR" fetch --quiet --depth 1 origin "$BRANCH" || die "$(fetch_help)"
  git -C "$APPDIR" checkout -f -q -B "$BRANCH" FETCH_HEAD
elif [[ -f "$APPDIR/scripts/install-server.sh" ]]; then
  # Старая копия без .git (распакованный архив) — подключаем к git, файлы не удаляем.
  log "В $APPDIR уже есть код без git — подключаю каталог к репозиторию"
  git -C "$APPDIR" init --quiet
  git -C "$APPDIR" remote remove origin >/dev/null 2>&1 || true
  git -C "$APPDIR" remote add origin "$REPO"
  git -C "$APPDIR" fetch --quiet --depth 1 origin "$BRANCH" || die "$(fetch_help)"
  git -C "$APPDIR" checkout -f -q -B "$BRANCH" FETCH_HEAD
else
  log "Клонирую $REPO → $APPDIR (ветка $BRANCH)"
  git clone --quiet --depth 1 --branch "$BRANCH" "$REPO" "$APPDIR" \
    || die "git clone не удался. Проверьте ключ/токен (--ssh-key, --repo)"
fi

log "Код: $(git -C "$APPDIR" rev-parse --abbrev-ref HEAD) @ $(git -C "$APPDIR" rev-parse --short HEAD)"
if grep -q -- '--ssh-key' "$APPDIR/scripts/install-server.sh"; then
  log "Установщик свежий (флаги --ssh-key/--repo/--no-git на месте)"
else
  log "Внимание: установщик в $APPDIR выглядит старым — всё равно запускаю его"
fi

if [[ "$UPDATE_ONLY" == "1" ]]; then
  log "Готово: код обновлён (--update), установку не запускаю"
  exit 0
fi

# ---------------------------------------------------------------- установка
log "Запуск установки (10–25 минут)"
cd "$APPDIR"
exec bash scripts/install-server.sh --domain "$DOMAIN" --email "$EMAIL" --no-certbot "${INSTALL_ARGS[@]}"
