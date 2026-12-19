#!/usr/bin/env bash
set -euo pipefail
VER="${1:?usage: bump-server-version.sh X.Y.Z}"
PKG=/opt/cslvpn-server/cslvpn_server
BUILDS=/var/lib/cslvpn/builds
printf '__version__ = "%s"\n' "$VER" > "$PKG/__init__.py"
mkdir -p "$BUILDS"
python3 - "$BUILDS/manifest.json" "$VER" <<'PY'
import datetime, json, sys
from pathlib import Path
p = Path(sys.argv[1]); ver = sys.argv[2]
d = json.loads(p.read_text("utf-8")) if p.exists() else {}
d["version"] = ver
d["released_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
d.setdefault("files", {}); d.setdefault("server", {})
p.write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
print(f"manifest -> {ver}")
PY
sed -i "s|sparkle:version>[^<]*<|sparkle:version>${VER}<|" "$BUILDS/appcast.xml" 2>/dev/null || true
echo "server version: $VER"
