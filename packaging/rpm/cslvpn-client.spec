%global debug_package %{nil}
%global _build_id_links none


Name:           cslvpn-client
Version:        0.3.0
Release:        1%{?dist}
Summary:        Клиент CSL-VPN (WireGuard + SoftEther)
License:        Proprietary
URL:            https://v.csl.by
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       python3 >= 3.9
# GUI собран на PySide6 (Qt 6). В базовых репозиториях Rocky 9/10 пакета
# python3-pyside6 нет — клиент при запуске GUI подскажет команду:
#   pip install PySide6-Essentials
Requires:       wireguard-tools
Requires:       iproute
Requires:       polkit
# %{_unitdir} определён только при подключённых systemd-rpm-macros (systemd-rpm-macros
# в Rocky 9 есть в базовом systemd, но в минимальных сборках переменной нет).
# Подстраховываемся, чтобы spec собирался в любом окружении.
%{!?_unitdir:%global _unitdir %{_prefix}/lib/systemd/system}

%description
Графический и консольный клиент мультипротокольного VPN CSL-VPN для
Rocky Linux 9/10. Поддерживает WireGuard и SoftEther (SSTP/L2TP),
автоматическую регистрацию устройства по коду приглашения и переключение
протоколов без переустановки.

%prep
%setup -q

%build
# Чистый Python — сборка не требуется.

%install
install -d %{buildroot}%{_libdir}/cslvpn-client/cslvpn_client/ui
install -m 644 client/cslvpn_client/*.py %{buildroot}%{_libdir}/cslvpn-client/cslvpn_client/
install -m 644 client/cslvpn_client/ui/*.py %{buildroot}%{_libdir}/cslvpn-client/cslvpn_client/ui/
install -d %{buildroot}%{_bindir}
cat > %{buildroot}%{_bindir}/cslvpn <<'PYEOF'
#!/usr/bin/python3
import sys
sys.path.insert(0, "/usr/lib64/cslvpn-client")
sys.path.insert(0, "/usr/lib/cslvpn-client")
from cslvpn_client.cli import main
raise SystemExit(main())
PYEOF
cat > %{buildroot}%{_bindir}/cslvpn-gui <<'PYEOF'
#!/usr/bin/python3
import sys
sys.path.insert(0, "/usr/lib64/cslvpn-client")
sys.path.insert(0, "/usr/lib/cslvpn-client")
from cslvpn_client.gui import run
run(setup_only="--setup" in sys.argv)
PYEOF
chmod 755 %{buildroot}%{_bindir}/cslvpn %{buildroot}%{_bindir}/cslvpn-gui

install -d %{buildroot}%{_datadir}/applications
cat > %{buildroot}%{_datadir}/applications/cslvpn.desktop <<'EOF'
[Desktop Entry]
Type=Application
Name=CSL-VPN
Comment=Подключение к защищённой сети CSL-VPN
Exec=cslvpn-gui
Icon=cslvpn
Terminal=false
Categories=Network;VPN;
EOF

install -d %{buildroot}%{_datadir}/icons/hicolor/scalable/apps
install -m 644 server/static/logo.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/cslvpn.svg

install -d %{buildroot}%{_unitdir}
cat > %{buildroot}%{_unitdir}/cslvpn-client.service <<'EOF'
[Unit]
Description=CSL-VPN Client (туннель + heartbeat)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/cslvpn connect --foreground
Restart=on-failure
RestartSec=10
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW

[Install]
WantedBy=multi-user.target
EOF

install -d %{buildroot}%{_sysconfdir}/cslvpn-client
install -d %{buildroot}%{_docdir}/%{name}

%files
%{_bindir}/cslvpn
%{_bindir}/cslvpn-gui
%{_libdir}/cslvpn-client
%{_datadir}/applications/cslvpn.desktop
%{_datadir}/icons/hicolor/scalable/apps/cslvpn.svg
%{_unitdir}/cslvpn-client.service
%dir %{_sysconfdir}/cslvpn-client
%doc %{_docdir}/%{name}

%post
systemctl daemon-reload &>/dev/null || :
echo "CSL-VPN установлен. Настройка: sudo cslvpn setup"

%preun
systemctl stop cslvpn-client.service &>/dev/null || :

%changelog
* Fri Dec 04 2026 CSL <vpn@csl.by> - 0.3.0-1
- Обновление по кнопке из настроек (постоянные ссылки /download/latest)
- Пять уровней журнала (TRACE..ERROR), отправка журнала на сервер

* Fri Dec 04 2026 CSL <vpn@csl.by> - 0.2.1-1
- Дочерние процессы на Windows запускаются без окна консоли (CREATE_NO_WINDOW)

* Fri Dec 04 2026 CSL <vpn@csl.by> - 0.2.0-1
- Интерфейс на Qt 6 (PySide6) в стиле Radmin VPN: несколько сетей одновременно,
  участники с задержкой, тест скорости, debug mode с журналом, трей

* Thu Dec 03 2026 CSL <vpn@csl.by> - 0.1.0-1
- Первый выпуск клиента CSL-VPN
