#!/usr/bin/env bash
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
REPO="${CSLVPN_REPO:-/opt/cslvpn-build/CSL-VPN}"
BUMP=""; SKIP_BACKUP=false
while [ $# -gt 0 ]; do
  case "$1" in
    --bump) BUMP="$2"; shift 2 ;;
    --skip-backup) SKIP_BACKUP=true; shift ;;
    *) echo "unknown: $1"; exit 1 ;;
  esac
done
cd "$REPO"
echo "Repo: $REPO  Bump: ${BUMP:-none}"
! $SKIP_BACKUP && bash scripts/server-backup.sh
bash scripts/server-fix-protocols.sh
bash scripts/gen-client-configs.sh
[ -n "$BUMP" ] && bash scripts/bump-server-version.sh "$BUMP"
systemctl restart cslvpn.service || true
sleep 2
cd /opt/cslvpn-server
.venv/bin/python -m cslvpn_server.manage sync-wireguard 2>/dev/null || true
.venv/bin/python -m cslvpn_server.manage sync-routing 2>/dev/null || true
bash "$REPO/scripts/server-audit.sh"
echo "=== DEPLOY DONE ==="
