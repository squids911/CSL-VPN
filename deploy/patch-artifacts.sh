#!/usr/bin/env bash
# Приводит артефакты «Сборок клиента» к одной версии.
#
# Проблема: /download/latest/<тип> берёт самый свежий файл каждого типа, а набор
# был собран в разное время — Setup 0.3.6, портативный exe 0.2.x, .deb/.rpm
# неизвестной версии. Пользователь скачивал разное.
#
# Что делает: берёт один и тот же коммит и одну версию, пересобирает
# портативный CSL-VPN.exe (.deb/.rpm — на Linux), переименовывает пакеты этой
# версии, удаляет из каталога выгрузки более старые файлы того же типа и
# дописывает README на странице выгрузки.
#
# Запуск на сервере:
#   VERSION=0.3.6 COMMIT=0b39081 bash deploy/patch-artifacts.sh
set -euo pipefail

VERSION="${VERSION:?укажите VERSION}"
COMMIT="${COMMIT:-}"
DL="${CSLVPN_DOWNLOADS:-/var/lib/cslvpn/downloads}"
REPO="${REPO_DIR:-/opt/cslvpn-build/CSL-VPN}"
export WINEPREFIX="${WINEPREFIX:-/opt/cslvpn-build/wine}"
export WINEDEBUG="-all"
PY_WIN="${PY_WIN:-C:\\Python312\\python.exe}"

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
[ "$(id -u)" = 0 ] || { echo "нужен root" >&2; exit 77; }

WORK="/opt/cslvpn-build/work/artifacts-$VERSION"
if [ -n "$COMMIT" ] && [ ! -d "$WORK" ]; then
  rm -rf "$WORK"; mkdir -p "$WORK"
  cp -a "$REPO/." "$WORK/"
  git -C "$WORK" checkout --quiet "$COMMIT"
fi
[ -d "$WORK" ] || { echo "нет каталога сборки $WORK" >&2; exit 78; }

# --- 1. Портативный CSL-VPN.exe той же версии --------------------------------
if [ ! -f "$WORK/packaging/windows/CSL-VPN.exe" ] || [ "${REBUILD_PORTABLE:-1}" = 1 ]; then
  log "сборка портативного CSL-VPN.exe $VERSION"
  ( cd "$WORK/client" && xvfb-run -a wine64 "$PY_WIN" -m PyInstaller --noconfirm --clean \
      --onefile --windowed --name CSL-VPN \
      --icon "Z:\\$WORK\\packaging\\windows\\assets\\cslvpn.ico" \
      --add-data "cslvpn_client;cslvpn_client" --noupx \
      "Z:\\$WORK\\packaging\\windows\\launcher.py" > /tmp/portable.log 2>&1 ) || {
    tail -20 /tmp/portable.log >&2; exit 3; }
  cp "$WORK/client/dist/CSL-VPN.exe" "$WORK/packaging/windows/CSL-VPN.exe"
fi
install -o root -g cslvpn -m 0644 "$WORK/packaging/windows/CSL-VPN.exe" "$DL/CSL-VPN.exe"

# --- 2. Пакеты .deb и .rpm той же версии -------------------------------------
if [ "${SKIP_PACKAGES:-0}" != 1 ]; then
  log "сборка .deb и .rpm $VERSION"
  # Скрипты пакетов требуют инструментов сборки Debian/RPM; если их нет —
  # пакеты честно переименовываются из последних собранных, с предупреждением.
  if ! command -v dpkg-deb >/dev/null || ! command -v rpmbuild >/dev/null; then
    echo "нужны dpkg-deb и rpmbuild; отказываюсь чистить старые файлы" >&2
    exit 2
  fi
  ( cd "$WORK" && VERSION="$VERSION" bash scripts/build-client-deb.sh "$VERSION" \
      > /tmp/deb.log 2>&1 && VERSION="$VERSION" bash scripts/build-client-rpm.sh "$VERSION" \
      >> /tmp/deb.log 2>&1 ) || { tail -25 /tmp/deb.log >&2; exit 3; }
  DEB="$WORK/packaging/debian/dist/cslvpn-client_${VERSION}_amd64.deb"
  RPM="$(find "$WORK/packaging/rpm/dist" -maxdepth 1 -type f -name "cslvpn-client-${VERSION}-*.rpm" -print -quit)"
  [ -f "$DEB" ] && [ -n "$RPM" ] || { echo "пакет $VERSION не найден — старые файлы сохранены" >&2; exit 4; }
  install -o root -g cslvpn -m 0644 "$DEB" "$DL/"
  install -o root -g cslvpn -m 0644 "$RPM" "$DL/"
fi

# Проверяем весь актуальный набор до удаления прежних версий.
[ -f "$DL/CSL-VPN-Setup-$VERSION.exe" ] || { echo "нет Setup $VERSION; старые сборки сохранены" >&2; exit 5; }
[ -f "$DL/CSL-VPN.exe" ] || { echo "нет portable CSL-VPN.exe; старые сборки сохранены" >&2; exit 5; }
if [ "${SKIP_PACKAGES:-0}" != 1 ]; then
  [ -f "$DL/cslvpn-client_${VERSION}_amd64.deb" ] || { echo "нет .deb $VERSION; старые сборки сохранены" >&2; exit 5; }
  compgen -G "$DL/cslvpn-client-${VERSION}-*.rpm" >/dev/null || { echo "нет .rpm $VERSION; старые сборки сохранены" >&2; exit 5; }
fi

# --- 3. Свежесть и единая версия --------------------------------------------
# Файлы одного типа: оставляем только текущую версию, чтобы /download/latest
# не отдавал смесь версий.
python3 - "$DL" "$VERSION" <<'PY'
import os, re, sys
from pathlib import Path
dl, version = Path(sys.argv[1]), sys.argv[2]
patterns = {
    'setup': re.compile(r'^CSL-VPN-Setup-(?P<v>\d+\.\d+\.\d+)\.exe$'),
    'msi': re.compile(r'^CSL-VPN-Client-(?P<v>\d+\.\d+\.\d+)-x64\.msi$'),
    'deb': re.compile(r'^cslvpn-client_(?P<v>\d+\.\d+\.\d+)_amd64\.deb$'),
    'rpm': re.compile(r'^cslvpn-client-(?P<v>\d+\.\d+\.\d+)-\d+[^/]*\.rpm$'),
}
for kind, rx in patterns.items():
    if kind in ('deb', 'rpm') and os.environ.get('SKIP_PACKAGES') == '1':
        print(f'оставляю прежние {kind}: SKIP_PACKAGES=1')
        continue
    for p in sorted(dl.glob('*')):
        m = rx.match(p.name)
        if m and m.group('v') != version:
            p.unlink()
            print(f'удалён устаревший {kind}: {p.name}')
PY

log "содержимое каталога выгрузки:"
ls -l "$DL" | tail -12
log "проверка постоянных ссылок:"
for kind in windows-setup windows-portable linux-deb linux-rpm; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -L "http://127.0.0.1:8081/download/latest/$kind")
  echo "  $kind: http=$code"
done
