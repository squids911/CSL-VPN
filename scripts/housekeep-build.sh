#!/usr/bin/env bash
# Чистка временных сборок: держим на диске только нужное.
#
# Каждая сборка Wine оставляет в /opt/cslvpn-build/work каталог на ~1 ГБ
# (PyInstaller build/, dist/, копия репозитория). Скрипт оставляет последние
# KEEP каталогов по времени и удаляет остальные; готовые установщики к этому
# моменту уже лежат в /var/lib/cslvpn/downloads.
#
#   bash scripts/housekeep-build.sh            # KEEP=2 по умолчанию
#   KEEP=5 bash scripts/housekeep-build.sh
set -euo pipefail

WORK="${WORK:-/opt/cslvpn-build/work}"
KEEP="${KEEP:-2}"
LOG="${LOG:-/var/log/cslvpn-build.log}"

[ -d "$WORK" ] || { echo "нет $WORK"; exit 0; }

mapfile -t dirs < <(find "$WORK" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\n' \
                    | sort -rn | awk '{print $2}')
count=${#dirs[@]}
echo "каталогов сборки: $count, оставляю $KEEP"
removed=0
for ((i = KEEP; i < count; i++)); do
  path="${dirs[$i]}"
  case "$path" in
    "$WORK"/*) rm -rf "$path"; removed=$((removed + 1)) ;;
  esac
done
echo "освобождено: $(du -sh --total "$WORK" 2>/dev/null | tail -1)"
printf '%s чистка: оставлено %s, удалено %s, занято %s\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$KEEP" "$removed" \
  "$(du -sh "$WORK" 2>/dev/null | cut -f1)" >> "$LOG"
