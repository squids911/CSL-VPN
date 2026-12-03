#!/usr/bin/env bash
# Выгрузка собранных клиентов на сервер CSL-VPN.
#
# Зачем: установщики собирает GitHub Actions (см. docs/ci-cd.md), а раздаёт их
# сам сервер — страница https://<домен>/install и раздел «Сборки клиента» в панели
# берут файлы из каталога выгрузки (CSLVPN_DOWNLOADS, по умолчанию
# /var/lib/cslvpn/downloads).
#
# Что делает:
#   1. берёт последний УСПЕШНЫЙ запуск CI для указанной ветки (или готовый каталог);
#   2. скачивает артефакты cslvpn-windows-client и cslvpn-linux-packages;
#   3. проверяет, что внутри ожидаемые файлы (MSI, Setup.exe, .deb, .rpm);
#   4. кладёт их на сервер в каталог выгрузки (root:<группа сервиса>, 0644),
#      старые версии с тем же именем перезаписываются, лишние не удаляются;
#   5. печатает ссылки для проверки (curl по /download/<файл>).
#
# Два режима:
#
#   A) с ПК/CI — скачать из GitHub и положить на сервер:
#      GH_TOKEN=<токен> ./scripts/upload-client-artifacts.sh \
#          -H 37.17.55.196 -p 55777 -u root -k ~/.ssh/cslvpn --domain v.csl.by \
#          --branch arena/4ce070d3-csl-vpn
#
#   B) НА САМОМ сервере — файлы уже там, только разложить в каталог выгрузки
#      (для этого нужен флаг --local; сервер не подключается сам к себе):
#      curl -fsSL -o /tmp/upload.sh \
#        https://raw.githubusercontent.com/squids911/CSL-VPN/<ветка>/scripts/upload-client-artifacts.sh
#      bash /tmp/upload.sh --local --from-dir /root/artifacts --domain v.csl.by
#
# Пароль SSH не поддерживается намеренно: используйте ключ (ssh-copy-id).
# Токен GitHub нужен только для приватного репозитория; он не передаётся на сервер.
set -Eeuo pipefail

HOST=""; PORT=22; USER_NAME="root"; KEY=""; DOMAIN="v.csl.by"
BRANCH=""; REPO="squids911/CSL-VPN"; FROM_DIR=""; VERSION=""; DRY=0; LOCAL=0
DEST=""   # узнаём на сервере (может быть /var/lib/cslvpn/downloads или иной)

usage() {
    awk 'NR>1 && /^#/ {sub(/^# ?/, ""); print; next} NR>1 {exit}' "${BASH_SOURCE[0]}"
    exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -H|--host) HOST="$2"; shift 2 ;;
        -p|--port) PORT="$2"; shift 2 ;;
        -u|--user) USER_NAME="$2"; shift 2 ;;
        -k|--key) KEY="$2"; shift 2 ;;
        --domain) DOMAIN="$2"; shift 2 ;;
        --branch) BRANCH="$2"; shift 2 ;;
        --repo) REPO="$2"; shift 2 ;;
        --from-dir) FROM_DIR="$2"; shift 2 ;;
        --version) VERSION="$2"; shift 2 ;;
        --local) LOCAL=1; shift ;;
        --dry-run) DRY=1; shift ;;
        -h|--help) usage 0 ;;
        *) echo "Неизвестный параметр: $1" >&2; usage 1 ;;
    esac
done

if [[ $LOCAL -eq 0 ]]; then
    [[ -n "$HOST" ]] || { echo "нужен -H <сервер> (или --local, если запускаете на самом сервере)"; usage 1; }
    [[ "$HOST" =~ ^[A-Za-z0-9_.:-]+$ ]] || { echo "подозрительный адрес сервера: $HOST" >&2; exit 1; }
    [[ "$PORT" =~ ^[0-9]+$ ]] || { echo "порт должен быть числом" >&2; exit 1; }
    [[ "$USER_NAME" =~ ^[a-z_][a-z0-9_-]*$ ]] || { echo "подозрительный пользователь: $USER_NAME" >&2; exit 1; }
fi

TARGET="${USER_NAME}@${HOST}"

log() { printf '[upload] %s\n' "$*"; }
die() { printf '[upload] ОШИБКА: %s\n' "$*" >&2; exit 1; }

# Выполнить команду на узле: по SSH или локально (--local).
run_remote() {
    if [[ $LOCAL -eq 1 ]]; then
        bash -c "$1"
    else
        local opts=(-p "$PORT" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15)
        [[ -n "$KEY" ]] && opts+=(-i "$KEY")
        ssh "${opts[@]}" "$TARGET" "$1"
    fi
}

# --------------------------------------------------------------------------- #
# 1. Артефакты: скачать из последнего зелёного CI или взять готовый каталог
# --------------------------------------------------------------------------- #
WORK="$(mktemp -d -t cslvpn-artifacts-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

if [[ -n "$FROM_DIR" ]]; then
    [[ -d "$FROM_DIR" ]] || die "нет каталога $FROM_DIR"
    log "артефакты из каталога: $FROM_DIR"
    find "$FROM_DIR" -maxdepth 2 -type f \( -name '*.msi' -o -name '*.exe' -o \
        -name '*.deb' -o -name '*.rpm' \) -exec cp -v {} "$WORK/" \;
else
    command -v gh >/dev/null || die "нужен gh CLI (или используйте --from-dir)"
    [[ -n "$BRANCH" ]] || die "нужна ветка: --branch <ветка>"
    log "последний успешный запуск CI: $REPO @ $BRANCH"
    RUN_ID="$(gh api "repos/$REPO/actions/workflows/ci.yml/runs?branch=${BRANCH//\//%2F}&status=success&per_page=1" \
        --jq '.workflow_runs[0].id // empty')"
    [[ -n "$RUN_ID" ]] || die "не нашёл успешных запусков CI для ветки $BRANCH"
    SHA="$(gh api "repos/$REPO/actions/runs/$RUN_ID" --jq '.head_sha[0:7]')"
    log "запуск $RUN_ID (коммит $SHA)"

    for artifact in cslvpn-windows-client cslvpn-linux-packages; do
        url="$(gh api "repos/$REPO/actions/runs/$RUN_ID/artifacts" \
            --jq ".artifacts[] | select(.name==\"$artifact\") | .archive_download_url" || true)"
        if [[ -z "$url" ]]; then
            log "артефакта $artifact в запуске нет — пропускаю"
            continue
        fi
        log "скачиваю $artifact"
        gh api "$url" > "$WORK/$artifact.zip" || die "не удалось скачать $artifact"
        unzip -q -o "$WORK/$artifact.zip" -d "$WORK" || die "архив $artifact повреждён"
        rm -f "$WORK/$artifact.zip"
    done
fi

# --------------------------------------------------------------------------- #
# 2. Проверка состава
# --------------------------------------------------------------------------- #
mapfile -t FILES < <(find "$WORK" -maxdepth 1 -type f \( -name '*.msi' -o -name '*.exe' \
    -o -name '*.deb' -o -name '*.rpm' \) -printf '%f\n' | sort)
[[ ${#FILES[@]} -gt 0 ]] || die "в артефактах нет ни одного файла клиента (*.msi/*.exe/*.deb/*.rpm)"

have() { printf '%s\n' "${FILES[@]}" | grep -qiE "$1"; }
have '\.msi$'        || log "ВНИМАНИЕ: нет MSI (WiX не собрался?)"
have 'Setup-.*\.exe$' || log "ВНИМАНИЕ: нет Setup.exe (Inno Setup не собрался?)"
have '\.deb$'        || log "ВНИМАНИЕ: нет .deb"
have '\.rpm$'        || log "ВНИМАНИЕ: нет .rpm"

# защита от мусора/подмены: имена только из безопасного набора
for f in "${FILES[@]}"; do
    [[ "$f" =~ ^[A-Za-z0-9._+-]+$ ]] || die "недопустимое имя файла: $f"
    [[ "$f" != CSL-VPN.exe || $(stat -c%s "$WORK/$f") -gt 1000000 ]] || die "CSL-VPN.exe подозрительно мал"
done

log "к выгрузке (${#FILES[@]}):"
for f in "${FILES[@]}"; do
    printf '    %-45s %10s байт\n' "$f" "$(stat -c%s "$WORK/$f")"
done

if [[ $DRY -eq 1 ]]; then
    log "--dry-run: на сервер ничего не копирую"
    exit 0
fi

# --------------------------------------------------------------------------- #
# 3. Каталог выгрузки на сервере (из systemd-юнита: CSLVPN_DATA/downloads)
# --------------------------------------------------------------------------- #
if [[ $LOCAL -eq 1 ]]; then
    log "режим --local: работаю на этом же узле"
else
    log "проверяю сервер $TARGET:$PORT"
fi
run_remote 'set -e
  command -v systemctl >/dev/null || { echo "NO_SYSTEMD"; exit 0; }
  systemctl cat cslvpn-server.service >/dev/null 2>&1 || { echo "NO_UNIT"; exit 0; }
  data=$(systemctl show cslvpn-server.service -p Environment --value | tr " " "\n" |
         awk -F= "/^CSLVPN_DATA=/{print \$2}")
  [ -n "$data" ] || data=/var/lib/cslvpn
  grp=$(systemctl show cslvpn-server.service -p Group --value)
  [ -n "$grp" ] || grp=cslvpn
  echo "DATA=$data"
  echo "GROUP=$grp"
  echo "ACTIVE=$(systemctl is-active cslvpn-server.service)"' | tee "$WORK/server.env"

if grep -q '^NO_SYSTEMD' "$WORK/server.env"; then
    die "на узле нет systemd — скрипт рассчитан на установленный сервер CSL-VPN"
fi
if grep -q '^NO_UNIT' "$WORK/server.env"; then
    die "на сервере нет юнита cslvpn-server.service — сначала установите сервер (docs/install-server.md)"
fi
DEST="$(sed -n 's/^DATA=//p' "$WORK/server.env")/downloads"
GRP="$(sed -n 's/^GROUP=//p' "$WORK/server.env")"
ACTIVE="$(sed -n 's/^ACTIVE=//p' "$WORK/server.env")"
[[ -n "$DEST" && "$DEST" == /* ]] || die "не удалось определить каталог выгрузки: $DEST"
log "каталог выгрузки: $DEST (группа $GRP, сервис: $ACTIVE)"

# --------------------------------------------------------------------------- #
# 4. Копирование
# --------------------------------------------------------------------------- #
# Группа сервиса нужна, чтобы он мог читать файлы; если такой группы нет —
# не падаем: 0644 и root:root тоже читаются.
if run_remote "getent group '$GRP' >/dev/null"; then
    OWNER="root:$GRP"
else
    log "ВНИМАНИЕ: группы $GRP нет — файлы будут root:root (0644, читаются сервисом)"
    OWNER="root:root"
fi

# создать каталог с нужным владельцем; без root (или на странной ФС) — обычный mkdir
if ! run_remote "install -d -o ${OWNER%%:*} -g ${OWNER##*:} -m 0755 '$DEST'" 2>/dev/null; then
    log "не удалось создать $DEST с владельцем $OWNER — пробую просто mkdir (права поставлю после копирования)"
    run_remote "mkdir -p '$DEST'" || die "не удалось создать каталог выгрузки $DEST (нужен root?)"
fi
if [[ $LOCAL -eq 1 ]]; then
    for f in "${FILES[@]}"; do cp -f "$WORK/$f" "$DEST/$f"; done
else
    scp -q -P "$PORT" -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
        ${KEY:+-i "$KEY"} "${FILES[@]/#/$WORK/}" "$TARGET:$DEST/"
fi
if ! run_remote "chown '$OWNER' '$DEST'/* && chmod 0644 '$DEST'/*" 2>/dev/null; then
    log "ВНИМАНИЕ: не удалось поставить владельца/права ($OWNER 0644) — проверьте вручную:"
    log "         chown $OWNER $DEST/* && chmod 0644 $DEST/*"
fi

# --------------------------------------------------------------------------- #
# 5. Проверка: файл виден через HTTP-эндпоинт страницы установки
# --------------------------------------------------------------------------- #
log "проверяю раздачу"
ok=0; fail=0
for f in "${FILES[@]}"; do
    code="$(run_remote "curl -s -o /dev/null -w '%{http_code}' -m 10 'http://127.0.0.1:8080/download/$f'" || true)"
    code="${code:-000}"
    if [[ "$code" == "200" ]]; then
        printf '    OK   %s\n' "$f"; ok=$((ok + 1))
    elif [[ "$code" == "000" ]]; then
        printf '    SKIP %s — сервис не отвечает на 127.0.0.1:8080 (запущен? тот же порт?)\n' "$f"
        fail=$((fail + 1))
    else
        printf '    FAIL %s (HTTP %s) — каталог выгрузки не тот, что у сервиса, или нет прав на чтение\n' "$f" "$code"
        fail=$((fail + 1))
    fi
done

cat <<EOF

Выложено в $DEST (проверка раздачи: OK=$ok, проблем=$fail):
$(printf '  %s\n' "${FILES[@]}")

Проверьте в браузере:
  https://$DOMAIN/install        — публичная страница установки (кнопки скачивания)
  https://$DOMAIN/download       — раздел «Сборки клиента» в панели (под админом)
  https://$DOMAIN/download/<файл> — прямая ссылка

Если на странице нет нового файла — обновите её (Ctrl+F5): список читается при каждом запросе.
EOF

[[ $fail -eq 0 ]] || exit 1
