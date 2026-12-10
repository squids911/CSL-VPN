#!/usr/bin/env bash
# Разовое хранилище под сборки и git: артефакты не должны занимать /.
#
# Сборки (портативный exe, .mf-каталоги PyInstaller, префикс Wine) весят
# гигабайты. Скрипт создаёт каталог и переносит туда /opt/cslvpn-build целиком,
# оставляя символическую ссылку — пути в скриптах не меняются.
#
#   bash scripts/setup-storage.sh /mnt/storage
set -euo pipefail

TARGET_ROOT="${1:-/mnt/storage}"
BUILD_DIR=/opt/cslvpn-build
SERVICES="gitea-runner gitea"

[ "$(id -u)" = 0 ] || { echo "нужен root" >&2; exit 77; }
[ -d "$BUILD_DIR" ] || { echo "нет $BUILD_DIR" >&2; exit 78; }

mkdir -p "$TARGET_ROOT"
# Файловая система назначения должна быть отдельной и достаточно большой.
SRC_FS=$(df --output=source "$BUILD_DIR" | tail -1)
DST_FS=$(df --output=source "$TARGET_ROOT" | tail -1)
echo "источник: $BUILD_DIR ($SRC_FS) -> $TARGET_ROOT ($DST_FS)"
if [ "$SRC_FS" = "$DST_FS" ]; then
  echo "это та же файловая система — переносить нечего"; exit 0
fi

TARGET="$TARGET_ROOT/cslvpn-build"
mkdir -p "$TARGET"

for svc in $SERVICES; do systemctl stop "$svc" 2>/dev/null || true; done

# -a сохраняет права и символические ссылки; уже существующие файлы дополняются.
rsync -a --info=progress2 "$BUILD_DIR"/ "$TARGET"/
mv "$BUILD_DIR" "${BUILD_DIR}.old"
ln -s "$TARGET" "$BUILD_DIR"
echo "готово: $BUILD_DIR -> $(readlink -f "$BUILD_DIR")"

for svc in $SERVICES; do systemctl start "$svc" 2>/dev/null || true; done
sleep 5
systemctl is-active gitea gitea-runner | paste -sd' '
echo "старое (можно удалить после проверки): ${BUILD_DIR}.old"
