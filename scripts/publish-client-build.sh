#!/usr/bin/env bash
# Выкладка готового Setup.exe в «Сборки клиента» сервера CSL-VPN.
#
# Раздел панели `/download` и страница `https://v.csl.by/install` читают файлы из
# каталога выгрузки (`CSLVPN_DOWNLOADS`, по умолчанию /var/lib/cslvpn/downloads).
# Скрипт кладёт туда установщик, считает SHA-256, выставляет права и проверяет,
# что файл реально отдаётся по постоянной ссылке /download/latest/windows-setup.
#
# Запуск (на сервере):
#   bash scripts/publish-client-build.sh /root/CSL-VPN-Setup-0.3.4.exe
# Запуск с вашего ПК (копирует по SSH и выкладывает там):
#   bash scripts/publish-client-build.sh ~/Downloads/CSL-VPN-Setup-0.3.4.exe \
#        --host 37.17.55.196 --port 55777 --key ~/.ssh/cslvpn
set -euo pipefail

FILE=""; HOST=""; PORT="55777"; KEY=""; DIR="${CSLVPN_DOWNLOADS:-/var/lib/cslvpn/downloads}"
while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --key)  KEY="$2";  shift 2 ;;
    --dir)  DIR="$2";  shift 2 ;;
    -*) echo "неизвестный параметр: $1" >&2; exit 64 ;;
    *)  FILE="$1"; shift ;;
  esac
done

[ -n "$FILE" ] && [ -f "$FILE" ] || { echo "укажите существующий файл Setup.exe" >&2; exit 64; }
NAME="$(basename "$FILE")"
case "$NAME" in
  CSL-VPN-Setup-*.exe) ;;
  *) echo "ожидается имя CSL-VPN-Setup-<версия>.exe, получено: $NAME" >&2; exit 65 ;;
esac
VERSION="$(printf '%s' "$NAME" | sed -E 's/^CSL-VPN-Setup-(.+)\.exe$/\1/')"
HASH="$(sha256sum "$FILE" | cut -d' ' -f1)"
SIZE="$(stat -c%s "$FILE")"

if [ -n "$HOST" ]; then
  # Ваш ПК: копируем и выполняем этот же скрипт уже на сервере.
  ssh_opts=(-p "$PORT" -o StrictHostKeyChecking=accept-new)
  [ -n "$KEY" ] && ssh_opts+=(-i "$KEY")
  scp "${ssh_opts[@]/-p/-P}" "$FILE" "root@$HOST:/tmp/$NAME"
  script_path="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
  scp "${ssh_opts[@]/-p/-P}" "$script_path" "root@$HOST:/tmp/publish-client-build.sh"
  ssh "${ssh_opts[@]}" "root@$HOST" "bash /tmp/publish-client-build.sh /tmp/$NAME --dir '$DIR'"
  exit $?
fi

[ "$(id -u)" = "0" ] || { echo "на сервере нужен root (или sudo)" >&2; exit 77; }
install -d -m 0755 "$DIR"
if [ "$(readlink -f "$FILE")" = "$(readlink -f "$DIR/$NAME" 2>/dev/null || echo -)" ]; then
  # файл уже лежит в каталоге выгрузки — достаточно прав
  chown root:cslvpn "$DIR/$NAME"; chmod 0644 "$DIR/$NAME"
else
  install -o root -g cslvpn -m 0644 "$FILE" "$DIR/$NAME"
fi
printf '%s  %s\n' "$HASH" "$NAME" > "$DIR/SHA256-$NAME.txt"
chown root:cslvpn "$DIR/SHA256-$NAME.txt"; chmod 0644 "$DIR/SHA256-$NAME.txt"

LATEST="$(curl -s -o /dev/null -w '%{http_code}' -L "http://127.0.0.1:8080/download/latest/windows-setup")"
DIRECT="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:8080/download/$NAME")"
rm -f /tmp/.publish-check && curl -s -L -o /tmp/.publish-check "http://127.0.0.1:8080/download/$NAME"
SERVED="$(sha256sum /tmp/.publish-check | cut -d' ' -f1)"; rm -f /tmp/.publish-check

echo "версия:        $VERSION"
echo "файл:          $NAME ($((SIZE/1024/1024)) МБ)"
echo "SHA-256:       $HASH"
echo "страница:      http=$DIRECT"
echo "постоянная:    http=$LATEST"
echo "отданный файл: $SERVED"
if [ "$SERVED" != "$HASH" ]; then echo "ОШИБКА: сервер отдаёт другой файл" >&2; exit 4; fi
if [ "$LATEST" != "200" ] || [ "$DIRECT" != "200" ]; then echo "ОШИБКА: файл не отдаётся" >&2; exit 5; fi
echo "готово: https://v.csl.by/download/latest/windows-setup"
