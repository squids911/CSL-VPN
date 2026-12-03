#!/usr/bin/env bash
# Перегенерация host key узла (ssh_host_*) — безопасно, с бэкапом и проверкой.
#
# Когда нужно: ключ узла «не подходит» (known_hosts ругается, отпечаток не тот,
# узел пересоздавали и ключи остались от старой установки).
#
# Что делает:
#   1. требует root и проверяет, что это OpenSSH-сервер;
#   2. складывает старые /etc/ssh/ssh_host_* в архив (бэкап);
#   3. генерирует новые ключи (ed25519, rsa 3072, ecdsa) с правами 600;
#   4. проверяет конфиг sshd (`sshd -t`) ДО перезапуска;
#   5. перезапускает sshd и проверяет, что порт слушается и ключ отдаётся;
#   6. печатает отпечатки новых ключей (их надо сверить на клиенте).
#
# AUTHORIZED_KEYS НЕ ТРОГАЕТСЯ: доступ по ключам для входа остаётся прежним.
# Уже открытые SSH-сессии при перезапуске sshd не рвутся.
#
# Запуск (на узле, root):
#   bash reset-ssh-host-keys.sh --dry-run     # только показать, что будет сделано
#   bash reset-ssh-host-keys.sh               # перегенерировать
#   bash reset-ssh-host-keys.sh --only ed25519
#
# После этого на ПК:
#   ssh-keygen -R <адрес>            (или scripts/Reset-CslSshHostKey.ps1 -Server <адрес>)
set -Eeuo pipefail

ONLY=""
DRY=0
SSH_DIR="/etc/ssh"
BACKUP_DIR="/root/ssh-hostkeys-backup"
SSH_PORT="${SSH_PORT:-}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY=1; shift ;;
        --only) ONLY="$2"; shift 2 ;;
        --port) SSH_PORT="$2"; shift 2 ;;
        -h|--help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Неизвестный параметр: $1" >&2; exit 2 ;;
    esac
done

log()  { printf '[hostkey] %s\n' "$*"; }
warn() { printf '[hostkey] ВНИМАНИЕ: %s\n' "$*" >&2; }
die()  { printf '[hostkey] ОШИБКА: %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "нужен root"
# На машине без systemd (контейнер, srv-nginx-npm) юнита может не быть — тогда
# перезапуск через pkill -HUP, но предупредим, что sshd может управляться извне.
if ! command -v systemctl >/dev/null; then
    warn "systemctl недоступен — sshd будет перезапущен сигналом HUP (или через service)"
fi
[[ -d "$SSH_DIR" ]] || die "нет каталога $SSH_DIR — это не OpenSSH-сервер?"
command -v ssh-keygen >/dev/null || die "нет ssh-keygen (apt install openssh-server)"

# sshd может называться sshd или ssh.service (Debian/Ubuntu)
SSHD_BIN="$(command -v sshd || true)"
for c in /usr/sbin/sshd /usr/local/sbin/sshd; do
    [[ -z "$SSHD_BIN" && -x "$c" ]] && SSHD_BIN="$c"
done
[[ -n "$SSHD_BIN" ]] || die "не нашёл sshd"

if [[ -n "$SSH_PORT" ]]; then
    PORT_ARGS=(-p "$SSH_PORT")
else
    PORT_ARGS=()
fi

# --- 1. какие ключи есть и какие будем менять --------------------------------
case "$ONLY" in
    "")         TYPES=(ed25519 rsa ecdsa) ;;
    ed25519|rsa|ecdsa) TYPES=("$ONLY") ;;
    *)          die "--only: ed25519 | rsa | ecdsa" ;;
esac

log "текущие ключи в $SSH_DIR:"
shopt -s nullglob
existing=("$SSH_DIR"/ssh_host_*key)
shopt -u nullglob
if [[ ${#existing[@]} -eq 0 ]]; then
    log "  (нет — будут созданы новые)"
else
    for f in "${existing[@]}"; do
        printf '  %-45s %s\n' "$f" "$(ssh-keygen -lf "$f" 2>/dev/null || echo '?')"
    done
fi

log "будут заменены типы: ${TYPES[*]}"

if [[ $DRY -eq 1 ]]; then
    log "--dry-run: ничего не меняю"
    log "план: бэкап в $BACKUP_DIR/<дата>/, затем ssh-keygen -t <тип> -f $SSH_DIR/ssh_host_<тип>_key"
    exit 0
fi

# --- 2. бэкап ----------------------------------------------------------------
stamp="$(date +%Y%m%d-%H%M%S)"
backup="$BACKUP_DIR/$stamp"
install -d -m 700 "$BACKUP_DIR" "$backup"
shopt -s nullglob
for f in "$SSH_DIR"/ssh_host_*; do
    cp -a "$f" "$backup/"
done
shopt -u nullglob
log "старые ключи сохранены: $backup"

# --- 3. генерация ------------------------------------------------------------
for t in "${TYPES[@]}"; do
    key="$SSH_DIR/ssh_host_${t}_key"
    rm -f "$key" "$key.pub"
    case "$t" in
        ed25519) ssh-keygen -q -t ed25519 -N "" -f "$key" ;;
        rsa)     ssh-keygen -q -t rsa -b 3072 -N "" -f "$key" ;;
        ecdsa)   ssh-keygen -q -t ecdsa -b 256 -N "" -f "$key" ;;
    esac
    chmod 600 "$key"
    chmod 644 "$key.pub"
    log "создан $key"
done

# --- 4. проверка конфигурации до перезапуска ---------------------------------
if ! "$SSHD_BIN" -t 2>&1 | sed 's/^/  /'; then
    warn "конфиг sshd не проходит проверку — восстанавливаю прежние ключи"
    cp -a "$backup"/ssh_host_* "$SSH_DIR"/ 2>/dev/null || true
    die "sshd -t упал; изменения откатаны (бэкап: $backup)"
fi

# --- 5. перезапуск -----------------------------------------------------------
restart_sshd() {
    if systemctl list-unit-files 2>/dev/null | grep -qE '^ssh(d)?\.service'; then
        systemctl restart ssh 2>/dev/null || systemctl restart sshd
    elif command -v service >/dev/null; then
        service ssh restart 2>/dev/null || service sshd restart
    else
        pkill -HUP -x sshd
    fi
}
log "перезапускаю sshd"
restart_sshd || die "не удалось перезапустить sshd — проверьте: systemctl status ssh"

sleep 1

# --- 6. проверка, что ключ реально отдаётся ----------------------------------
log "проверяю, что sshd отвечает новым ключом:"
ok=0
for t in "${TYPES[@]}"; do
    pub="$SSH_DIR/ssh_host_${t}_key.pub"
    want="$(ssh-keygen -lf "$pub" | awk '{print $2}')"
    got="$(ssh-keyscan -T 5 "${PORT_ARGS[@]}" -t "$t" 127.0.0.1 2>/dev/null |
           ssh-keygen -lf - 2>/dev/null | awk '{print $2}' | head -1)"
    if [[ "$want" == "$got" ]]; then
        printf '  OK   %-8s %s\n' "$t" "$want"
        ok=$((ok + 1))
    else
        printf '  FAIL %-8s ожидался %s, получен %s\n' "$t" "$want" "${got:-—}"
    fi
done

echo
log "новые отпечатки (сверьте на клиенте):"
for t in "${TYPES[@]}"; do
    ssh-keygen -lf "$SSH_DIR/ssh_host_${t}_key.pub" | sed 's/^/  /'
done

cat <<EOF

Дальше на ПК (PowerShell):
  ssh-keygen -R <адрес узла>
  ssh -i \$env:USERPROFILE\\.ssh\\cslvpn root@<адрес узла> "echo ok"

или скриптом из репозитория:
  & .\\scripts\\Reset-CslSshHostKey.ps1 -Server <адрес узла> -Apply

Старые ключи лежат в $backup — вернуть можно копированием обратно и
перезапуском sshd. Вход по ключам (authorized_keys) не менялся.
EOF

[[ $ok -gt 0 ]] || die "sshd не отдаёт новые ключи — проверьте: journalctl -u ssh -n 50"
