#!/usr/bin/env bash
set -euo pipefail
TS=$(date +%Y%m%d-%H%M%S)
BK=/root/cslvpn-backup-$TS
mkdir -p "$BK"
cp -a /var/lib/cslvpn-v2 "$BK/cslvpn-v2" 2>/dev/null || true
cp -a /opt/cslvpn-server/cslvpn_server "$BK/cslvpn_server" 2>/dev/null || true
cp -a /etc/wireguard "$BK/wireguard" 2>/dev/null || true
cp -a /etc/swanctl /etc/ipsec.conf /etc/ipsec.secrets /etc/xl2tpd /etc/ppp /etc/openvpn /usr/local/etc/xray "$BK/" 2>/dev/null || true
cp -a /var/lib/cslvpn/builds "$BK/builds" 2>/dev/null || true
echo "Backup: $BK"
ls -dt /root/cslvpn-backup-* 2>/dev/null | tail -n +11 | xargs -r rm -rf
