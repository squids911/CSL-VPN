#!/bin/bash
# CSL-VPN · загрузка TLS-сертификата (fullchain + ключ) с узла Nginx Proxy Manager.
#
# Сертификат нужен SoftEther для SSTP и OpenVPN. Nginx Proxy Manager продлевает
# его сам (Let's Encrypt, раз в ~60 дней), поэтому копию на VPN-узле надо обновлять:
# скрипт забирает файлы, которые NPM использует для домена, проверяет их и
# заменяет /etc/cslvpn/se/{fullchain,privkey}.pem. Reconciler (cslvpn-wg-sync)
# замечает новый дайджест и сам загружает сертификат в SoftEther.
#
# Источник отдаёт файлы по SSH с принудительной командой
# (deploy/npm/cslvpn-cert-export.sh), поэтому ключ pull-доступа ничего другого
# на узле NPM сделать не может.
#
# Настройка — /etc/cslvpn/cert-pull.env:
#   CSLVPN_CERT_PULL_SRC=root@10.254.100.251      # SSH-адрес узла NPM
#   CSLVPN_CERT_PULL_DOMAIN=v.csl.by              # домен, чей сертификат забираем
#   CSLVPN_CERT_PULL_KEY=/etc/cslvpn/cert-pull.key
#   CSLVPN_CERT_PULL_KNOWN_HOSTS=/etc/cslvpn/cert-pull.known_hosts
#   CSLVPN_CERT_PULL_DEST=/etc/cslvpn/se
set -euo pipefail
umask 077
LOG="cslvpn-cert-pull:"
CONF="${CSLVPN_CERT_PULL_CONF:-/etc/cslvpn/cert-pull.env}"

if [ ! -r "$CONF" ]; then
  echo "$LOG не настроен ($CONF отсутствует) — пропуск"
  exit 0
fi
# shellcheck disable=SC1090
. "$CONF"
SRC="${CSLVPN_CERT_PULL_SRC:?не задан CSLVPN_CERT_PULL_SRC}"
DOMAIN="${CSLVPN_CERT_PULL_DOMAIN:?не задан CSLVPN_CERT_PULL_DOMAIN}"
KEY="${CSLVPN_CERT_PULL_KEY:-/etc/cslvpn/cert-pull.key}"
KNOWN="${CSLVPN_CERT_PULL_KNOWN_HOSTS:-/etc/cslvpn/cert-pull.known_hosts}"
DEST="${CSLVPN_CERT_PULL_DEST:-/etc/cslvpn/se}"
CERT="$DEST/fullchain.pem"
KEYF="$DEST/privkey.pem"

fail() { echo "$LOG $*" >&2; exit 1; }

tmp="$(mktemp -d "${TMPDIR:-/root}/.cslvpn-cert.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

ssh -i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KNOWN" \
    -o ConnectTimeout=10 -o LogLevel=ERROR "$SRC" > "$tmp/raw" \
  || fail "не удалось получить сертификат с $SRC"

awk '/^-----BEGIN CSLVPN-CERT-----$/{f=1;next} /^-----END CSLVPN-CERT-----$/{f=0} f' \
    "$tmp/raw" | base64 -d > "$tmp/fullchain.pem"
awk '/^-----BEGIN CSLVPN-KEY-----$/{f=1;next} /^-----END CSLVPN-KEY-----$/{f=0} f' \
    "$tmp/raw" | base64 -d > "$tmp/privkey.pem"
[ -s "$tmp/fullchain.pem" ] && [ -s "$tmp/privkey.pem" ] \
  || fail "источник не отдал сертификат или ключ"

openssl x509 -in "$tmp/fullchain.pem" -noout >/dev/null 2>&1 \
  || fail "fullchain не читается как X.509"
kpub="$(openssl pkey -in "$tmp/privkey.pem" -pubout 2>/dev/null)" \
  || fail "приватный ключ не читается"
cpub="$(openssl x509 -in "$tmp/fullchain.pem" -noout -pubkey)"
[ -n "$kpub" ] && [ "$cpub" = "$kpub" ] || fail "ключ не соответствует сертификату"
openssl x509 -in "$tmp/fullchain.pem" -noout -checkend 86400 >/dev/null \
  || fail "сертификат истёк или истекает менее чем через сутки"

# Имя: сам домен, wildcard на него или wildcard на родительский домен.
domain_re="${DOMAIN//./\\.}"
parent="${DOMAIN#*.}"
parent_re="${parent//./\\.}"
san_re="DNS:((\*\.)?${domain_re}|\*\.${parent_re})"
openssl x509 -in "$tmp/fullchain.pem" -noout -ext subjectAltName 2>/dev/null \
  | grep -qE "$san_re" || fail "в сертификате нет имени $DOMAIN"

if [ -e "$CERT" ] && [ -e "$KEYF" ] \
   && cmp -s "$tmp/fullchain.pem" "$CERT" && cmp -s "$tmp/privkey.pem" "$KEYF"; then
  exit 0   # сертификат не менялся
fi

install -d -m 700 "$DEST"
install -m 0600 "$tmp/privkey.pem" "$KEYF.new"
install -m 0644 "$tmp/fullchain.pem" "$CERT.new"
# Ключ и сертификат меняются двумя переименованиями. Если reconciler прочитает
# пару между ними, он отложит загрузку до следующего запуска (2 минуты).
mv -f "$KEYF.new" "$KEYF"
mv -f "$CERT.new" "$CERT"
echo "$LOG обновлён сертификат для $DOMAIN: $(openssl x509 -in "$CERT" -noout -subject -enddate | tr '\n' ' ')"
