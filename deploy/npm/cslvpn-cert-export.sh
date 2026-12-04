#!/bin/sh
# CSL-VPN · отдача TLS-сертификата, который Nginx Proxy Manager использует для домена.
# Устанавливается на узел NPM (обычно /usr/local/sbin/cslvpn-cert-export) и
# вызывается по SSH с принудительной командой — ключ VPN-узла не может ничего
# другого. Пути берутся из конфига proxy_host, поэтому при перевыпуске
# сертификата в NPM (новый каталог npm-N) менять скрипт не нужно.
#
# Необязательные настройки — /etc/default/cslvpn-cert-export:
#   CSLVPN_CERT_PULL_DOMAIN=v.csl.by
#   CSLVPN_NPM_DATA=/root/data
#   CSLVPN_NPM_LETSENCRYPT=/root/letsencrypt
set -eu

[ -r /etc/default/cslvpn-cert-export ] && . /etc/default/cslvpn-cert-export
DOMAIN="${CSLVPN_CERT_PULL_DOMAIN:-v.csl.by}"
DATA="${CSLVPN_NPM_DATA:-/root/data}"
LE="${CSLVPN_NPM_LETSENCRYPT:-/root/letsencrypt}"

conf="$(grep -l "server_name[[:space:]]\+${DOMAIN};" "$DATA"/nginx/proxy_host/*.conf 2>/dev/null | head -n 1 || true)"
[ -n "$conf" ] || { echo "cslvpn-cert-export: proxy_host для $DOMAIN не найден" >&2; exit 1; }
cert="$(awk '$1=="ssl_certificate"{gsub(/;/,"",$2); print $2; exit}' "$conf")"
key="$(awk '$1=="ssl_certificate_key"{gsub(/;/,"",$2); print $2; exit}' "$conf")"
[ -n "$cert" ] && [ -n "$key" ] || { echo "cslvpn-cert-export: в $conf нет ssl_certificate" >&2; exit 1; }

# В конфиге пути внутри контейнера (/etc/letsencrypt, /data) — на узле это $LE и $DATA.
host_path() {
  case "$1" in
    /etc/letsencrypt/*) printf '%s\n' "$LE/${1#/etc/letsencrypt/}" ;;
    /data/*)            printf '%s\n' "$DATA/${1#/data/}" ;;
    *)                  printf '%s\n' "$1" ;;
  esac
}
cert="$(host_path "$cert")"
key="$(host_path "$key")"
[ -r "$cert" ] && [ -r "$key" ] || { echo "cslvpn-cert-export: файлы $cert / $key недоступны" >&2; exit 1; }

printf '%s\n' '-----BEGIN CSLVPN-CERT-----'
base64 "$cert"
printf '%s\n' '-----END CSLVPN-CERT-----'
printf '%s\n' '-----BEGIN CSLVPN-KEY-----'
base64 "$key"
printf '%s\n' '-----END CSLVPN-KEY-----'
