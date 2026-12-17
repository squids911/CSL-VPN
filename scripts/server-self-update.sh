#!/usr/bin/env bash
set -euo pipefail
CUR=$(cd /opt/cslvpn-server && .venv/bin/python -c "import cslvpn_server; print(cslvpn_server.__version__)" 2>/dev/null || echo "0.0.0")
LATEST=$(curl -fsS --max-time 10 https://v.csl.by/api/v1/version 2>/dev/null | jq -r .server 2>/dev/null || echo "")
[ -z "$LATEST" ] && exit 0
[ "$CUR" = "$LATEST" ] && exit 0
TMP=$(mktemp -d)
URL="https://v.csl.by/downloads/cslvpn-server-$LATEST.tar.gz"
if ! curl -fsS --max-time 60 -o "$TMP/server.tar.gz" "$URL"; then
  logger -t cslvpn-self-update "download failed: $URL"
  exit 0
fi
tar -xzf "$TMP/server.tar.gz" -C /opt/cslvpn-server --strip-components=1
cd /opt/cslvpn-server && .venv/bin/pip install -q -r requirements.txt 2>/dev/null || true
systemctl restart cslvpn.service
logger -t cslvpn-self-update "updated $CUR -> $LATEST"
