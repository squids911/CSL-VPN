#!/usr/bin/env bash
# Сборка RPM для Rocky Linux 9/10 (и совместимых).
#   ./scripts/build-client-rpm.sh
# Требуется: rpm-build, rpmdevtools (sudo dnf install rpm-build rpmdevtools)
set -Eeuo pipefail

# Пусто — версия берётся из кода клиента (единый источник правды).
VERSION="${1:-$(python3 "$(dirname "$0")/bump-version.py" --print)}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOPDIR="$ROOT/packaging/rpm/rpmbuild"
OUT="$ROOT/packaging/rpm/dist"

command -v rpmbuild >/dev/null || { echo "Установите rpm-build: sudo dnf install rpm-build"; exit 1; }

rm -rf "$TOPDIR"
mkdir -p "$TOPDIR"/{SOURCES,SPECS,BUILD,RPMS,SRPMS} "$OUT"

# исходный архив: client/ + server/static + spec
tar -czf "$TOPDIR/SOURCES/cslvpn-client-$VERSION.tar.gz" \
    --transform "s,^,cslvpn-client-$VERSION/," \
    -C "$ROOT" client/cslvpn_client packaging/rpm/cslvpn-client.spec server/static/logo.svg

cp "$ROOT/packaging/rpm/cslvpn-client.spec" "$TOPDIR/SPECS/"
sed -i "s/^Version:.*/Version:        $VERSION/" "$TOPDIR/SPECS/cslvpn-client.spec"

rpmbuild --define "_topdir $TOPDIR" -bb "$TOPDIR/SPECS/cslvpn-client.spec"
find "$TOPDIR/RPMS" -name '*.rpm' -exec cp {} "$OUT/" \;
echo "Готово:"; ls -1 "$OUT"
