#!/usr/bin/env bash
set -euo pipefail
CLIENT_VER=${1:?usage: update-versions.sh <client> <server> [--tag]}
SERVER_VER=${2:?usage: update-versions.sh <client> <server> [--tag]}
TAG=false
[ "${3:-}" = "--tag" ] && TAG=true

REPO=$(cd "$(dirname "$0")/.." && pwd)
PKG=/opt/cslvpn-server/cslvpn_server
BUILDS=/var/lib/cslvpn/builds

echo "client: $CLIENT_VER"
echo "server: $SERVER_VER"

printf 'VERSION = "%s"\n' "$CLIENT_VER" > "$REPO/src/cslvpn/version.py"

if [ -d "$PKG" ]; then
  printf '__version__ = "%s"\n' "$SERVER_VER" > "$PKG/__init__.py"
  systemctl restart cslvpn.service || true
fi

mkdir -p "$BUILDS"
python3 - "$BUILDS/manifest.json" "$SERVER_VER" "$CLIENT_VER" <<'PY'
import datetime, json, sys
from pathlib import Path
p = Path(sys.argv[1]); srv, cli = sys.argv[2], sys.argv[3]
d = json.loads(p.read_text("utf-8")) if p.exists() else {}
d["version"] = srv
d["released_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
d.setdefault("files", {}); d.setdefault("server", {})
d["client_version"] = cli
p.write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
print("manifest updated")
PY

cat > "$BUILDS/appcast.xml" <<APP
<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymac.org/xml-namespaces/sparkle">
  <channel><title>CSL-VPN</title>
  <item><title>Version $CLIENT_VER</title><sparkle:version>$CLIENT_VER</sparkle:version>
  <enclosure url="https://v.csl.by/downloads/CSL-VPN-Setup-$CLIENT_VER.exe" length="0" type="application/octet-stream"/></item>
  </channel>
</rss>
APP

if [ -d "$REPO/installer" ]; then
  sed -i "s/^#define MyAppVersion .*/#define MyAppVersion \"$CLIENT_VER\"/" "$REPO/installer/setup.iss" 2>/dev/null || true
fi

if $TAG; then
  cd "$REPO"
  git add -A
  git commit -m "release: client $CLIENT_VER, server $SERVER_VER" || true
  git tag "v$CLIENT_VER" || true
  git push || true
  git push --tags || true
  echo "tagged v$CLIENT_VER"
fi
echo "done"
