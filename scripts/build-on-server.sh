#!/usr/bin/env bash
# Сборка Windows-установщика CSL-VPN на сервере под Wine.
#
# Зачем: GitHub Actions в репозитории не запускает задания, а установщик нужен
# каждый релиз. Этот скрипт собирает его там же, где лежит продукт, тем же
# скриптом, что и CI (scripts/build-client-windows.ps1), и сразу выкладывает
# в «Сборки клиента» (scripts/publish-client-build.sh).
#
# Что должно быть один раз настроено (docs/build-server.md):
#   /opt/cslvpn-build/wine     — WINEPREFIX с Python 3.12, PyInstaller, PySide6, Inno Setup
#   /opt/cslvpn-build/CSL-VPN  — клон репозитория (только чтение, код обновляем fetch'ем)
#
# Запуск:
#   bash scripts/build-on-server.sh                      # текущая ветка клона
#   bash scripts/build-on-server.sh feature/windows-service
#   SKIP_PUBLISH=1 bash scripts/build-on-server.sh       # только собрать
#
# Требования к узлу: xvfb, wine64, git, python3, curl, 2+ ГБ RAM (см. защиту OOM
# в юните cslvpn-build — сборку запускать через systemd-run с MemoryMax).
set -euo pipefail

REPO_DIR="${REPO_DIR:-/opt/cslvpn-build/CSL-VPN}"
BRANCH="${1:-$(git -C "$REPO_DIR" rev-parse --abbrev-ref HEAD)}"
export WINEPREFIX="${WINEPREFIX:-/opt/cslvpn-build/wine}"
export WINEDEBUG="-all"
export WINEDLLOVERRIDES="mscoree,mshtml="
PY_WIN="${PY_WIN:-C:\\Python312\\python.exe}"
PWSH_WIN="${PWSH_WIN:-C:\\pwsh\\pwsh.exe}"
LOG="${LOG:-/var/log/cslvpn-build.log}"
IMAGE="${IMAGE:-https://v.csl.by}"

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$LOG"; }

[ "$(id -u)" = "0" ] || { echo "нужен root" >&2; exit 77; }
[ -d "$WINEPREFIX" ] || { echo "нет WINEPREFIX $WINEPREFIX (docs/build-server.md)" >&2; exit 78; }
[ -f "$WINEPREFIX/drive_c/pwsh/pwsh.exe" ] || { echo "нет Windows PowerShell 7 в префиксе (docs/build-server.md)" >&2; exit 78; }

log "=== сборка: ветка $BRANCH, префикс $WINEPREFIX ==="
# Клон на сервере может быть без доступа к приватному origin: тогда собираем
# то, что уже лежит в нём (код обновляется отдельно, см. docs/build-server.md).
if git -C "$REPO_DIR" fetch --quiet --depth 1 origin "$BRANCH" 2>/dev/null; then
  git -C "$REPO_DIR" checkout --quiet -B "$BRANCH" FETCH_HEAD
else
  log "origin недоступен — собираю текущий checkout ($(git -C "$REPO_DIR" rev-parse --short HEAD))"
fi
VERSION="$(python3 "$REPO_DIR/scripts/bump-version.py" --print)"
COMMIT="$(git -C "$REPO_DIR" rev-parse --short HEAD)"
log "версия $VERSION, коммит $COMMIT"

WORK="/opt/cslvpn-build/work/$VERSION-$COMMIT"
rm -rf "$WORK"; mkdir -p "$WORK"
cp -a "$REPO_DIR/." "$WORK/"
# Артефакты прошлых сборок не должны попасть в новый Setup.
rm -rf "$WORK/client/dist" "$WORK/client/build" "$WORK/packaging/windows/dist" \
       "$WORK/packaging/windows/CSL-VPN-Service" "$WORK/packaging/windows/CSL-VPN.exe" \
       "$WORK/packaging/windows/CSL-VPN-SetupHelper.exe"

cd "$WORK"
log "сборка (PyInstaller + Inno Setup под Wine)"
set +e
timeout 3000 xvfb-run -a wine64 "$PWSH_WIN" \
    -NoLogo -NoProfile -File "Z:\\$WORK\\scripts\\build-client-windows.ps1" \
    -Version "$VERSION" -ServerUrl "$IMAGE" -RequireDeps -Python "$PY_WIN" \
    > "$WORK/build.log" 2>&1
RC=$?
set -e
if [ $RC -ne 0 ]; then
  log "ОШИБКА: сборщик вернул $RC; хвост лога:"
  tail -30 "$WORK/build.log" | tee -a "$LOG"
  exit 3
fi
log "сборщик завершён, tail:"; tail -8 "$WORK/build.log" | tee -a "$LOG"

SETUP="$(ls -1 "$WORK"/packaging/windows/dist/CSL-VPN-Setup-*.exe 2>/dev/null | head -1 || true)"
[ -n "$SETUP" ] || {
  # запасной путь: Inno Setup под Wine, если pwsh-сборщик не дошёл до ISCC
  log "Setup.exe не собран, пробую ISCC напрямую"
  ISCC="$WINEPREFIX/drive_c/Inno/ISCC.exe"
  [ -f "$ISCC" ] || { log "ОШИБКА: нет $ISCC"; exit 4; }
  ( cd "$WORK/packaging/windows" && timeout 1200 xvfb-run -a wine64 "$ISCC" \
      "/DMyAppVersion=$VERSION" "/DServerUrl=$IMAGE" setup.iss >> "$WORK/build.log" 2>&1 )
  SETUP="$(ls -1 "$WORK"/packaging/windows/dist/CSL-VPN-Setup-*.exe | head -1)"
}

NAME="$(basename "$SETUP")"
HASH="$(sha256sum "$SETUP" | cut -d' ' -f1)"
SIZE="$(stat -c%s "$SETUP")"
log "готово: $NAME, $SIZE Б, SHA-256 $HASH"

printf '%s  %s\n' "$HASH" "$NAME" > "/opt/cslvpn-build/last-build.txt"
cat "/opt/cslvpn-build/last-build.txt"

if [ "${SKIP_PUBLISH:-0}" = "1" ]; then
  log "SKIP_PUBLISH=1 — выкладка пропущена, файл: $SETUP"
  exit 0
fi

log "выкладка в «Сборки клиента»"
bash "$REPO_DIR/scripts/publish-client-build.sh" "$SETUP" 2>&1 | tee -a "$LOG"
