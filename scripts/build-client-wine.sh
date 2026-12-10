#!/usr/bin/env bash
# Сборка Windows-установщика CSL-VPN на Linux под Wine.
#
# Повторяет ровно те же шаги, что scripts/build-client-windows.ps1 (он остаётся
# основным для Windows и CI): проверка компонента WireGuard по SHA-256,
# три сборки PyInstaller (GUI --onefile, служба --onedir, helper --onefile)
# и Setup.exe через Inno Setup. Нужен, когда Windows-машины нет: GitHub
# Actions недоступен, а установщик нужен (docs/build-server.md).
#
# Окружение (готовится один раз, см. docs/build-server.md):
#   WINEPREFIX=/opt/cslvpn-build/wine   — Python 3.12 + PyInstaller + PySide6, Inno Setup
#   xvfb-run, wine64, python3, curl, sha256sum
#
# Запуск:
#   bash scripts/build-client-wine.sh              # версия из кода клиента
#   VERSION=0.3.4 bash scripts/build-client-wine.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PKG="$ROOT/packaging/windows"
DIST="$PKG/dist"
export WINEPREFIX="${WINEPREFIX:-/opt/cslvpn-build/wine}"
export WINEDEBUG="${WINEDEBUG:--all}"
export WINEDLLOVERRIDES="${WINEDLLOVERRIDES:-mscoree,mshtml=}"
PY_WIN="${PY_WIN:-C:\\Python312\\python.exe}"
ISCC_WIN="${ISCC_WIN:-C:\\Inno\\ISCC.exe}"

VERSION="${VERSION:-$(python3 "$ROOT/scripts/bump-version.py" --print)}"
SERVER_URL="${SERVER_URL:-https://v.csl.by}"
echo "[cslvpn-wine] версия $VERSION, префикс $WINEPREFIX"

[ -d "$WINEPREFIX" ] || { echo "нет WINEPREFIX $WINEPREFIX" >&2; exit 78; }
command -v wine64 >/dev/null || { echo "нет wine64" >&2; exit 78; }

# Один X-сервер на всю сборку: PyInstaller и ISCC рисуют окна, но headless-режим
# в Wine не поддерживается, поэтому xvfb-run на каждый вызов.
wine_run() { xvfb-run -a wine64 "$@"; }

# --- 1. Внешние компоненты: проверка по SHA-256 ---------------------------
mkdir -p "$DIST" "$PKG/redist"
DEPS="$PKG/deps.json"
[ -f "$DEPS" ] || { echo "нет описания зависимостей $DEPS" >&2; exit 2; }

mapfile -t dep_rows < <(python3 - "$DEPS" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
names = list(d.get('dependencies', {}))
if names != ['WireGuard']:
    sys.exit(f"неверный состав зависимостей: {names}")
for name in names:
    info = d['dependencies'][name]
    print(name, info['file'], info['sha256'], info['url'])
PY
) || { echo "описание зависимостей не подходит" >&2; exit 2; }

for row in "${dep_rows[@]}"; do
  read -r name file sha url <<<"$row"
  target="$PKG/redist/$file"
  if [ ! -f "$target" ]; then
    echo "[cslvpn-wine] загрузка $name ($file)"
    tmp="$target.download-$$"
    curl -fsSL "$url" -o "$tmp" || { rm -f "$tmp"; echo "не удалось скачать $name" >&2; exit 3; }
    got="$(sha256sum "$tmp" | cut -d' ' -f1)"
    [ "$got" = "$sha" ] || { rm -f "$tmp"; echo "SHA-256 не совпал у $name" >&2; exit 4; }
    mv "$tmp" "$target"
  fi
  got="$(sha256sum "$target" | cut -d' ' -f1)"
  [ "$got" = "$sha" ] || { echo "SHA-256 проверка компонента не пройдена: $name" >&2; exit 4; }
  echo "[cslvpn-wine] компонент $name: OK"
done

# --- 2. GUI: портативный CSL-VPN.exe (--onefile) --------------------------
echo "[cslvpn-wine] сборка портативного CSL-VPN.exe (--onefile)"
rm -rf "$ROOT/client/build" "$ROOT/client/dist"
( cd "$ROOT/client" && wine_run "$PY_WIN" -m PyInstaller --noconfirm --clean \
    --onefile --windowed --name CSL-VPN \
    --icon "Z:\\$PKG\\assets\\cslvpn.ico" \
    --add-data "cslvpn_client;cslvpn_client" --noupx \
    "Z:\\$PKG\\launcher.py" )
cp "$ROOT/client/dist/CSL-VPN.exe" "$PKG/CSL-VPN.exe"

# --- 3. Служба: ТОЛЬКО --onedir ------------------------------------------
# --onefile запускает дочерний процесс, и Диспетчер служб отбрасывает службу
# (события 7039/7023). Режим onedir — обязательное условие, не оптимизация.
echo "[cslvpn-wine] сборка службы (--onedir)"
( cd "$ROOT/client" && wine_run "$PY_WIN" -m PyInstaller --noconfirm --clean \
    --onedir --windowed --name CSL-VPN-Service \
    --paths "Z:\\$ROOT\\client" --noupx \
    "Z:\\$PKG\\service_launcher.py" )
SVC_OUT="$ROOT/client/dist/CSL-VPN-Service"
[ -f "$SVC_OUT/CSL-VPN-Service.exe" ] || { echo "служба не собрана" >&2; exit 5; }
rm -rf "$PKG/CSL-VPN-Service"
cp -a "$SVC_OUT" "$PKG/CSL-VPN-Service"
COUNT="$(find "$PKG/CSL-VPN-Service" -type f | wc -l)"
[ "$COUNT" -ge 5 ] || { echo "служба выглядит как onefile (файлов: $COUNT)" >&2; exit 5; }
echo "[cslvpn-wine] служба: $COUNT файлов"

# --- 4. Helper для проверок до изменения файлов ---------------------------
echo "[cslvpn-wine] сборка helper"
( cd "$ROOT/client" && wine_run "$PY_WIN" -m PyInstaller --noconfirm --clean \
    --onefile --windowed --name CSL-VPN-SetupHelper \
    --paths "Z:\\$ROOT\\client" --noupx \
    "Z:\\$PKG\\service_launcher.py" )
cp "$ROOT/client/dist/CSL-VPN-SetupHelper.exe" "$PKG/CSL-VPN-SetupHelper.exe"

# --- 5. Setup.exe (Inno Setup) -------------------------------------------
SETUP="$DIST/CSL-VPN-Setup-$VERSION.exe"
rm -f "$SETUP"
echo "[cslvpn-wine] Inno Setup: $ISCC_WIN"
( cd "$PKG" && wine_run "$ISCC_WIN" "/DMyAppVersion=$VERSION" "/DServerUrl=$SERVER_URL" \
    "Z:\\$PKG\\setup.iss" )
[ -f "$SETUP" ] || { echo "Setup.exe не собран: $SETUP" >&2; ls -la "$DIST" >&2; exit 6; }

echo "[cslvpn-wine] готово:"
ls -la "$DIST"
sha256sum "$SETUP"
printf '%s  %s\n' "$(sha256sum "$SETUP" | cut -d' ' -f1)" "$(basename "$SETUP")" \
    > /opt/cslvpn-build/last-build.txt 2>/dev/null || true

# --- 6. Выкладка в «Сборки клиента» ---------------------------------------
# SKIP_PUBLISH=1 — только сборка (проверка). Иначе файл попадает в каталог
# выгрузки сервера и в постоянную ссылку /download/latest/windows-setup.
if [ "${SKIP_PUBLISH:-0}" = "1" ]; then
  echo "[cslvpn-wine] SKIP_PUBLISH=1 — выкладка пропущена, файл: $SETUP"
  exit 0
fi
echo "[cslvpn-wine] выкладка в «Сборки клиента»"
bash "$ROOT/scripts/publish-client-build.sh" "$SETUP"

# Оставляем единственную актуальную версию установщика в каталоге выгрузки.
for old in /var/lib/cslvpn/downloads/CSL-VPN-Setup-*.exe; do
  [ -f "$old" ] || continue
  if [ "$(basename "$old")" != "$(basename "$SETUP")" ]; then
    rm -f "$old"
    echo "[cslvpn-wine] удалён прежний установщик $(basename "$old")"
  fi
done
