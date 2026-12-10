#!/usr/bin/env bash
# Сборка .deb для Ubuntu 24.04 / 26.04 (amd64 и arm64).
#   ./scripts/build-client-deb.sh [версия]
# Использует dpkg-deb, зависимостей сборки нет (чистый Python).
set -Eeuo pipefail

# Пусто — версия берётся из кода клиента (единый источник правды).
VERSION="${1:-$(python3 "$(dirname "$0")/bump-version.py" --print)}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/packaging/debian/build"
PKG="cslvpn-client"
OUT="$ROOT/packaging/debian/dist"

rm -rf "$BUILD"
mkdir -p "$BUILD/DEBIAN" \
         "$BUILD/usr/lib/cslvpn-client/cslvpn_client/ui" \
         "$BUILD/usr/bin" \
         "$BUILD/usr/share/applications" \
         "$BUILD/usr/share/icons/hicolor/scalable/apps" \
         "$BUILD/usr/share/doc/$PKG" \
         "$BUILD/lib/systemd/system" \
         "$BUILD/etc/cslvpn-client" \
         "$BUILD/usr/share/polkit-1/actions" \
         "$OUT"

install -m 644 "$ROOT"/client/cslvpn_client/*.py \
    "$BUILD/usr/lib/cslvpn-client/cslvpn_client/"
install -m 644 "$ROOT"/client/cslvpn_client/ui/*.py \
    "$BUILD/usr/lib/cslvpn-client/cslvpn_client/ui/"
cat > "$BUILD/usr/lib/cslvpn-client/cslvpn_client/__init__.py" <<EOF
__version__ = "$VERSION"
EOF

cat > "$BUILD/usr/bin/cslvpn" <<'EOF'
#!/usr/bin/env python3
import sys
sys.path.insert(0, "/usr/lib/cslvpn-client")
from cslvpn_client.cli import main
raise SystemExit(main())
EOF
chmod 755 "$BUILD/usr/bin/cslvpn"

cat > "$BUILD/usr/bin/cslvpn-gui" <<'EOF'
#!/usr/bin/env python3
import sys
sys.path.insert(0, "/usr/lib/cslvpn-client")
from cslvpn_client.gui import run
run(setup_only="--setup" in sys.argv)
EOF
chmod 755 "$BUILD/usr/bin/cslvpn-gui"

cat > "$BUILD/usr/share/applications/cslvpn.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=CSL-VPN
Comment=Подключение к защищённой сети CSL-VPN
Exec=cslvpn-gui
Icon=cslvpn
Terminal=false
Categories=Network;VPN;
Keywords=vpn;wireguard;
EOF

install -m 644 "$ROOT/server/static/logo.svg" \
    "$BUILD/usr/share/icons/hicolor/scalable/apps/cslvpn.svg"

cat > "$BUILD/lib/systemd/system/cslvpn-client.service" <<'EOF'
[Unit]
Description=CSL-VPN Client (туннель + heartbeat)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/cslvpn connect --foreground
Restart=on-failure
RestartSec=10
# туннель требует CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW

[Install]
WantedBy=multi-user.target
EOF

cat > "$BUILD/usr/share/polkit-1/actions/by.csl.cslvpn.policy" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/software/polkit/policyconfig-1.dtd">
<policyconfig>
  <action id="by.csl.cslvpn.connect">
    <description>Управление подключением CSL-VPN</description>
    <message>Требуются права на изменение сетевых интерфейсов</message>
    <defaults><allow_any>auth_admin</allow_any><allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active></defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/bin/cslvpn</annotate>
  </action>
</policyconfig>
EOF

cat > "$BUILD/DEBIAN/control" <<EOF
Package: $PKG
Version: $VERSION
Section: net
Priority: optional
Architecture: amd64
Depends: python3 (>= 3.10), python3-pyside6.qtcore, python3-pyside6.qtgui, python3-pyside6.qtwidgets, wireguard-tools, iproute2, adduser
Recommends: network-manager
Maintainer: CSL <vpn@csl.by>
Homepage: https://v.csl.by
Description: Клиент CSL-VPN (WireGuard)
 Графический и консольный клиент VPN CSL-VPN (только WireGuard).
 Подключается по WireGuard и умеет выводить трафик в интернет через узел;
 регистрацию устройства по коду приглашения.
EOF

cat > "$BUILD/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
mkdir -p /etc/cslvpn-client
chmod 755 /etc/cslvpn-client
if command -v systemctl >/dev/null; then
  systemctl daemon-reload || true
fi
echo "CSL-VPN установлен. Настройка: sudo cslvpn setup  (или запустите «CSL-VPN» из меню)"
exit 0
EOF
chmod 755 "$BUILD/DEBIAN/postinst"

cat > "$BUILD/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
systemctl stop cslvpn-client.service 2>/dev/null || true
exit 0
EOF
chmod 755 "$BUILD/DEBIAN/prerm"

cp "$ROOT/LICENSE" "$BUILD/usr/share/doc/$PKG/copyright" 2>/dev/null || true

dpkg-deb --root-owner-group --build "$BUILD" \
    "$OUT/${PKG}_${VERSION}_amd64.deb"
echo "Готово: $OUT/${PKG}_${VERSION}_amd64.deb"
