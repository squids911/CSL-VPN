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
#   B) НА САМОМ VPN-УЗЛЕ (srv-vpn) — скрипт скачает артефакты из GitHub API и
#      разложит их в каталог выгрузки. Без -H режим локальный (--local) сам:
#        bash /tmp/upload-client-artifacts.sh --branch arena/4ce070d3-csl-vpn \
#             --token-file ~/.cslvpn-gh-token --domain v.csl.by
#
#      токен: один раз создать файл ~/.cslvpn-gh-token (скрипт берёт его сам);
#      без токена тоже можно: --from-file <zip> / --from-dir <каталог>
#
#      посмотреть, что есть:  ... --list --run <id>
#      если GitHub-хранилище артефактов недоступно (302 на blob → обрыв),
#      скачайте zip в браузере и разложите с узла:
#        bash /tmp/upload-client-artifacts.sh --from-file /root/cslvpn-windows-client.zip
#        bash /tmp/upload-client-artifacts.sh --from-dir /root/artifacts
#
# Пароль SSH не поддерживается намеренно: используйте ключ (ssh-copy-id).
# Токен GitHub нужен только для приватного репозитория; он не передаётся на сервер.
set -Eeuo pipefail

HOST=""; PORT=22; USER_NAME="root"; KEY=""; DOMAIN="v.csl.by"
BRANCH=""; REPO="squids911/CSL-VPN"; FROM_DIR=""; VERSION=""; DRY=0; LOCAL=0
RUN_ID_ARG=""; TOKEN_FILE=""; AUTO_LOCAL=0; LIST=0; FROM_FILE=""; STATUS=0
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
        --run) RUN_ID_ARG="$2"; shift 2 ;;
        --list) LIST=1; shift ;;
        --status) STATUS=1; shift ;;
        --from-file) FROM_FILE="$2"; shift 2 ;;
        --token-file) TOKEN_FILE="$2"; shift 2 ;;
        --dry-run) DRY=1; shift ;;
        -h|--help) usage 0 ;;
        *) echo "Неизвестный параметр: $1" >&2; usage 1 ;;
    esac
done

# без -H работаем локально: чаще всего скрипт запускают уже НА сервере
if [[ $LOCAL -eq 0 && -z "$HOST" ]]; then
    LOCAL=1; AUTO_LOCAL=1
fi
if [[ $LOCAL -eq 0 ]]; then
    [[ "$HOST" =~ ^[A-Za-z0-9_.:-]+$ ]] || { echo "подозрительный адрес сервера: $HOST" >&2; exit 1; }
    [[ "$PORT" =~ ^[0-9]+$ ]] || { echo "порт должен быть числом" >&2; exit 1; }
    [[ "$USER_NAME" =~ ^[a-z_][a-z0-9_-]*$ ]] || { echo "подозрительный пользователь: $USER_NAME" >&2; exit 1; }
fi

TARGET="${USER_NAME}@${HOST}"

blob_hint() {
    log "ВАЖНО: файл артефакта качается с productionresultssa*.blob.core.windows.net,"
    log "       и этот адрес из вашей сети недоступен (302 → обрыв). Варианты:"
    log "       1) скачать $1 на машине с доступом к GitHub (браузер → Actions →"
    log "          запуск $RUN_ID → Artifacts), скопировать на узел и выполнить:"
    log "            $0 --from-dir <каталог>"
    log "       2) скачать zip на другой машине, перенести на узел и указать:"
    log "            $0 --from-file <архив.zip>"
    exit 3
}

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

# --- режим --status: что уже лежит на узле и отдаётся ли по HTTP -----------------
if [[ $STATUS -eq 1 ]]; then
    # без -H считаем, что запущено на самом узле (как и остальные режимы)
    [[ -z "$HOST" ]] && LOCAL=1
    if [[ $LOCAL -eq 1 ]]; then
        # локально берём окружение юнита, иначе — CSLVPN_DATA, иначе значение по умолчанию
        # || true: без systemd (контейнер) пайплайн завершится ошибкой — это не повод падать
        data="$(systemctl show cslvpn-server.service -p Environment --value 2>/dev/null |
                tr ' ' '\n' | awk -F= '/^CSLVPN_DATA=/{print $2}' || true)"
        [[ -n "$data" ]] || data="${CSLVPN_DATA:-/var/lib/cslvpn}"
    else
        data="$(run_remote 'systemctl show cslvpn-server.service -p Environment --value 2>/dev/null |
                tr " " "\n" | awk -F= "/^CSLVPN_DATA=/{print \$2}"' || true)"
        [[ -n "$data" ]] || data=/var/lib/cslvpn
    fi
    dest="${data%/}/downloads"
    log "каталог выгрузки: $dest"
    run_remote "ls -l '$dest' 2>/dev/null || echo '  (каталога нет — выгрузок ещё не было)'"
    log "проверка раздачи (curl 127.0.0.1:8080):"
    run_remote "for f in \$(ls '$dest' 2>/dev/null); do
          code=\$(curl -s -o /dev/null -w '%{http_code}' -m 5 \"http://127.0.0.1:8080/download/\$f\")
          printf '    %-45s HTTP %s\n' \"\$f\" \"\$code\"
        done"
    log "сервис: $(run_remote 'systemctl is-active cslvpn-server.service 2>/dev/null || echo unknown')"
    exit 0
fi

if [[ -n "$FROM_FILE" ]]; then
    command -v unzip >/dev/null || die "нужен unzip (apt install unzip)"
    # допускаем несколько архивов через запятую: --from-file a.zip,b.zip
    IFS=',' read -r -a zips <<< "$FROM_FILE"
    for z in "${zips[@]}"; do
        [[ -f "$z" ]] || die "нет файла $z"
        log "артефакт из архива: $z"
        unzip -q -o "$z" -d "$WORK" || die "архив $z повреждён"
    done
elif [[ -n "$FROM_DIR" ]]; then
    [[ -d "$FROM_DIR" ]] || die "нет каталога $FROM_DIR"
    log "артефакты из каталога: $FROM_DIR"
    find "$FROM_DIR" -maxdepth 2 -type f \( -name '*.msi' -o -name '*.exe' -o \
        -name '*.deb' -o -name '*.rpm' \) -exec cp -v {} "$WORK/" \;
else
    [[ -n "$BRANCH" ]] || die "нужна ветка: --branch <ветка> (или --from-dir <каталог>)"
    command -v curl >/dev/null || die "нужен curl"
    command -v unzip >/dev/null || die "нужен unzip (apt install unzip)"

    # Токен: GH_TOKEN / GITHUB_TOKEN, либо файл --token-file (на сервере удобнее:
    # не остаётся в истории команд). Репозиторий приватный — без токена никак.
    token="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
    # файл токена по умолчанию — ~/.cslvpn-gh-token (его создаёт администратор
    # один раз; в командную строку токен не попадает и в историю не пишется)
    if [[ -z "$token" && -z "$TOKEN_FILE" && -r "$HOME/.cslvpn-gh-token" ]]; then
        TOKEN_FILE="$HOME/.cslvpn-gh-token"
        log "использую файл токена: $TOKEN_FILE"
    fi
    if [[ -z "$token" && -n "$TOKEN_FILE" ]]; then
        TOKEN_FILE="${TOKEN_FILE/#\~/$HOME}"   # ~ из PowerShell-кавычек не раскрывается
        [[ -r "$TOKEN_FILE" ]] || die "нет доступа к $TOKEN_FILE"
        token="$(tr -d '\r\n' < "$TOKEN_FILE")"
    fi
    if [[ -z "$token" ]]; then
        cat >&2 <<'MSG'
[upload] нужен токен GitHub (репозиторий приватный). Создайте его один раз на этом узле:

    install -m 600 /dev/null ~/.cslvpn-gh-token
    read -rsp "GitHub token: " t && printf '%s' "$t" > ~/.cslvpn-gh-token; echo; unset t
    chmod 600 ~/.cslvpn-gh-token

Токен: GitHub → Settings → Developer settings → Personal access tokens → Fine-grained
       → Repository access: только squids911/CSL-VPN
       → Permissions: Actions = Read-only (и Metadata, она обязательна)

Дальше скрипт возьмёт файл сам; либо разово:
    GH_TOKEN=$(cat ~/.cslvpn-gh-token) bash /tmp/upload.sh --branch ...
или вообще без токена — скачайте zip в браузере и передайте --from-file/--from-dir.
MSG
        die "нет токена GitHub"
    fi
    AUTH=(-H "Authorization: Bearer $token"
          -H "Accept: application/vnd.github+json"
          -H "X-GitHub-Api-Version: 2022-11-28")
    api() { curl -fsS -m 60 "${AUTH[@]}" "$1"; }
    # небольшая замена jq: значение по пути ("a.b.0.c") из stdin
    json_get() {
        python3 -c '
import json, sys
path = [p for p in sys.argv[1].split(".") if p]
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(0)
for key in path:
    try:
        data = data[int(key)] if isinstance(data, list) else data[key]
    except Exception:
        sys.exit(0)
print("" if data is None else data)
' "$1"
    }

    if [[ $LIST -eq 1 ]]; then
        echo "Последние успешные запуски CI ($REPO @ $BRANCH):"
        api "https://api.github.com/repos/$REPO/actions/workflows/ci.yml/runs?branch=${BRANCH//\//%2F}&status=success&per_page=5" \
          | python3 -c "
import json, sys
for r in json.load(sys.stdin).get('workflow_runs', []):
    print('  run {}  коммит {}  {}'.format(r['id'], r['head_sha'][:7], r['created_at']))
"
        if [[ -n "$RUN_ID_ARG" ]]; then
            echo "Артефакты запуска $RUN_ID_ARG:"
            api "https://api.github.com/repos/$REPO/actions/runs/$RUN_ID_ARG/artifacts" \
              | python3 -c "
import json, sys
for a in json.load(sys.stdin).get('artifacts', []):
    print('  {:<24} id={}  {:.1f} МБ  expired={}'.format(
        a['name'], a['id'], a['size_in_bytes'] / 1048576, a['expired']))
"
        fi
        exit 0
    fi

    if [[ -n "$RUN_ID_ARG" ]]; then
        RUN_ID="$RUN_ID_ARG"
        log "запуск CI задан вручную: $RUN_ID"
    else
        log "последний успешный запуск CI: $REPO @ $BRANCH"
        RUN_ID="$(api "https://api.github.com/repos/$REPO/actions/workflows/ci.yml/runs?branch=${BRANCH//\//%2F}&status=success&per_page=1" \
            | json_get 'workflow_runs.0.id')"
        [[ -n "$RUN_ID" ]] || die "не нашёл успешных запусков CI для ветки $BRANCH (или токен без прав)"
    fi
    SHA="$(api "https://api.github.com/repos/$REPO/actions/runs/$RUN_ID" | json_get 'head_sha' | cut -c1-7)"
    log "запуск $RUN_ID (коммит ${SHA:-?})"

    artifacts_json="$(api "https://api.github.com/repos/$REPO/actions/runs/$RUN_ID/artifacts")"
    for artifact in cslvpn-windows-client cslvpn-linux-packages; do
        aid="$(printf '%s' "$artifacts_json" | python3 -c '
import json, sys
name = sys.argv[1]
for a in json.load(sys.stdin).get("artifacts", []):
    if a.get("name") == name and not a.get("expired"):
        print(a["id"]); break
' "$artifact")"
        if [[ -z "$aid" ]]; then
            log "артефакта $artifact в запуске нет — пропускаю"
            continue
        fi
        log "скачиваю $artifact"
        # archive_download_url отдаёт 302 на блоб-хранилище — curl проходит по редиректу
        if ! api "https://api.github.com/repos/$REPO/actions/artifacts/$aid/zip" > "$WORK/$artifact.zip"; then
            blob_hint "$artifact"
            die "артефакт $artifact не скачался"
        fi
        if ! unzip -q -o "$WORK/$artifact.zip" -d "$WORK" 2>/dev/null; then
            blob_hint "$artifact"
            die "артефакт $artifact: скачался не zip (302 на blob.core.windows.net недоступен)"
        fi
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

# --- постоянные ссылки /download/latest/<тип>: должны вести на свежую сборку ----
log "проверяю постоянные ссылки /download/latest/*"
latest_ok=0; latest_fail=0
for kind in windows-setup windows-msi windows-portable linux-deb linux-rpm; do
    # смотрим только те типы, что реально лежат в каталоге (остальные 404 — нормально)
    run_remote "ls '$DEST' >/dev/null 2>&1" || break
    target="$(run_remote "curl -s -o /dev/null -w '%{redirect_url}' -m 10 \
        'http://127.0.0.1:8080/download/latest/$kind'" || true)"
    if [[ -n "$target" ]]; then
        printf '    latest/%-17s → %s\n' "$kind" "${target##*/}"
        latest_ok=$((latest_ok + 1))
    fi
done
[[ $latest_ok -gt 0 ]] || log "ВНИМАНИЕ: ни одна ссылка /download/latest/* не разрешилась (сервер обновлён до 0.2.0?)"

cat <<EOF

Выложено в $DEST (проверка раздачи: OK=$ok, проблем=$fail):
$(printf '  %s\n' "${FILES[@]}")

Постоянные ссылки (не меняются при обновлении версии):
  https://$DOMAIN/download/latest/windows-setup     — установщик Setup.exe
  https://$DOMAIN/download/latest/windows-msi       — пакет MSI
  https://$DOMAIN/download/latest/windows-portable  — портативный CSL-VPN.exe
  https://$DOMAIN/download/latest/linux-deb         — пакет .deb
  https://$DOMAIN/download/latest/linux-rpm         — пакет .rpm

Проверьте в браузере:
  https://$DOMAIN/install        — публичная страница установки (кнопки уже ведут на /download/latest/…)
  https://$DOMAIN/download       — раздел «Сборки клиента» в панели (под админом)
  https://$DOMAIN/download/<файл> — прямая ссылка

Если на странице нет нового файла — обновите её (Ctrl+F5): список читается при каждом запросе.
EOF

[[ $fail -eq 0 ]] || exit 1
