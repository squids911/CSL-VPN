#!/usr/bin/env bash
set -uo pipefail
DB=/var/lib/cslvpn-v2/cslvpn.db
OUT=/root/cslvpn-report-$(date +%Y%m%d-%H%M%S).txt
exec > >(tee -a "$OUT") 2>&1

echo "=== HOST ==="; hostname; date -u
echo "=== healthz ==="; curl -fsS http://127.0.0.1:8090/healthz || true; echo
echo "=== version ==="; curl -fsS http://127.0.0.1:8090/api/v1/version | jq . 2>/dev/null || true
echo "=== networks ==="; sqlite3 "$DB" "SELECT id,slug,cidr,gateway,is_admin FROM networks ORDER BY id;" 2>/dev/null || true
echo "=== listeners ==="; sqlite3 "$DB" "SELECT network_id,protocol,port,enabled FROM listeners ORDER BY network_id,protocol;" 2>/dev/null || true
echo "=== members ==="; sqlite3 "$DB" "SELECT network_id,device_id,vpn_ip,protocol,status FROM members ORDER BY network_id,id;" 2>/dev/null || true
echo "=== services ==="
for s in cslvpn.service strongswan-starter strongswan xl2tpd openvpn-server@server xray cslvpn-self-update.timer; do
  printf "%-30s %s\n" "$s" "$(systemctl is-active $s 2>/dev/null || echo inactive)"
done
echo "=== awg ==="; command -v awg >/dev/null && awg --version || echo "awg: MISSING"
echo "=== swanctl ==="; command -v swanctl >/dev/null && swanctl --list-conns 2>&1 | head -40 || echo "swanctl: MISSING"
echo "=== ipsec ==="; command -v ipsec >/dev/null && ipsec status 2>&1 | head -40 || echo "ipsec: MISSING"
echo "=== openvpn ==="; systemctl status openvpn-server@server --no-pager -l 2>&1 | tail -15 || true
echo "=== xray ==="; command -v xray >/dev/null && xray version || echo "xray: MISSING"
echo "=== timers ==="; systemctl list-timers --all 2>/dev/null | grep -i cslvpn || true
echo "=== wg/awg show ==="; wg show 2>/dev/null | head -30 || true; awg show 2>/dev/null | head -30 || true
echo "=== nft ==="; nft list table inet cslvpn 2>/dev/null || echo "NO_CSLVPN_TABLE"
echo "=== ports ==="; ss -lntup 2>/dev/null | grep -E '(:500 |:4500 |:1701 |:1194 |:8443 |:5182)' || true
echo "=== REPORT ==="; echo "$OUT"
