#!/usr/bin/env bash
# Установка и настройка нативного L2TP/IPsec на узле CSL-VPN (xl2tpd + strongSwan).
# Идемпотентно. Вызывается из scripts/install-server.sh и вручную:
#   sudo ./deploy/server/cslvpn-l2tp-setup.sh
#
# Что делает:
#   * ставит xl2tpd и strongSwan (если ещё нет);
#   * включает charon, PPP-модули, sysctl для L2TP;
#   * подключает каталоги, куда приложение пишет файлы сетей:
#       /etc/ipsec.d/cslvpn/*.conf|*.secrets, /etc/xl2tpd/cslvpn.d/*.conf,
#       /etc/ppp/chap-secrets.d/*;
#   * открывает UDP 500/4500/1701 в ufw;
#   * НЕ включает NAT и не проксирует ARP: сеть нужна только для связанности
#     устройств внутри подсети по IP (решение заказчика от 03.12.2026).
# Файлы конкретных сетей генерирует приложение (NativeL2TPAdapter) в режиме real.
set -Eeuo pipefail

# Кодировка вывода: скрипт ругается по-русски, а PowerShell на той стороне ждёт
# UTF-8. Без этого в консоли Windows видно «╨Я╤А╨╛╨▓╨╡╤А╨║╨░» вместо кириллицы.
if locale -a 2>/dev/null | grep -qi '^C.utf-\?8$'; then
  export LC_ALL=C.UTF-8 LANG=C.UTF-8
fi

log() { printf '\033[1;34m[l2tp]\033[0m %s\n' "$*"; }

[[ $EUID -eq 0 ]] || { echo "нужен root (sudo)"; exit 1; }

export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq xl2tpd strongswan strongswan-pki libcharon-extra-plugins \
    ppp libstrongswan-standard-plugins 2>/dev/null || true

# ---------------------------------------------------------------- strongSwan
install -d -m 700 /etc/ipsec.d/cslvpn
MAIN=/etc/ipsec.conf
if ! grep -q "cslvpn managed" "$MAIN" 2>/dev/null; then
  cp -a "$MAIN" "${MAIN}.cslvpn.bak" 2>/dev/null || true
  {
    echo ""
    echo "# --- cslvpn managed include (не удалять: CSL-VPN) ---"
    echo "include /etc/ipsec.d/cslvpn/*.conf"
  } >> "$MAIN"
  log "Добавлен include в $MAIN"
fi

# secrets: подключаем все сгенерированные файлы
SECRETS=/etc/ipsec.secrets
if ! grep -q "cslvpn managed" "$SECRETS" 2>/dev/null; then
  cp -a "$SECRETS" "${SECRETS}.cslvpn.bak" 2>/dev/null || true
  {
    echo "# --- cslvpn managed include (не удалять: CSL-VPN) ---"
    echo 'include /etc/ipsec.d/cslvpn/*.secrets'
  } >> "$SECRETS"
  log "Добавлен include в $SECRETS"
fi

# ---------------------------------------------------------------- xl2tpd
# CSL-VPN пишет конфиг каждой сети в /etc/xl2tpd/cslvpn.d/<slug>.conf.
# xl2tpd не умеет include — поэтому основной файл собирается из этих фрагментов.
install -d -m 755 /etc/xl2tpd /etc/xl2tpd/cslvpn.d
if ! grep -q "cslvpn managed" /etc/xl2tpd/xl2tpd.conf 2>/dev/null; then
  cp -a /etc/xl2tpd/xl2tpd.conf "/etc/xl2tpd/xl2tpd.conf.cslvpn.bak" 2>/dev/null || true
  cat > /etc/xl2tpd/xl2tpd.conf <<'EOF'
; # cslvpn managed — файл пересобирается CSL-VPN, правки вручную будут потеряны
[global]
port = 1701
access control = no
EOF
  log "xl2tpd.conf приведён к управляемому виду (фрагменты сетей — /etc/xl2tpd/cslvpn.d)"
fi

# PPP: chap-secrets собирается из файлов сетей
install -d -m 700 /etc/ppp/chap-secrets.d
if ! grep -q "cslvpn managed" /etc/ppp/chap-secrets 2>/dev/null; then
  cp -a /etc/ppp/chap-secrets "/etc/ppp/chap-secrets.cslvpn.bak" 2>/dev/null || true
  {
    echo "# --- cslvpn managed include (не удалять: CSL-VPN) ---"
    echo 'include /etc/ppp/chap-secrets.d/*'
  } >> /etc/ppp/chap-secrets
fi

# ---------------------------------------------------------------- ядро/сеть
cat > /etc/sysctl.d/91-cslvpn-l2tp.conf <<'EOF'
# Транзит не нужен: сервер только принимает туннели своей подсети.
# rp_filter=2 — свободная маршрутизация ответов клиентам из пула L2TP.
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.rp_filter=2
net.ipv4.conf.all.rp_filter=2
EOF
sysctl --system >/dev/null

# Если NAT для 10.255.0.0/16 остался от предыдущих версий — убираем.
IFACE="$(ip route show default | awk '/default/ {print $5; exit}')"
if [[ -n "$IFACE" ]]; then
  while iptables -t nat -C POSTROUTING -s 10.255.0.0/16 -o "$IFACE" -j MASQUERADE 2>/dev/null; do
    iptables -t nat -D POSTROUTING -s 10.255.0.0/16 -o "$IFACE" -j MASQUERADE || break
    log "Удалён NAT 10.255.0.0/16 → $IFACE (транзит в интернет отключён)"
  done
  command -v netfilter-persistent >/dev/null && netfilter-persistent save >/dev/null || true
fi

# ---------------------------------------------------------------- службы
systemctl enable --now strongswan-starter 2>/dev/null || systemctl enable --now strongswan 2>/dev/null || true
systemctl restart strongswan-starter 2>/dev/null || systemctl restart strongswan 2>/dev/null || true
systemctl enable --now xl2tpd 2>/dev/null || true
systemctl restart xl2tpd 2>/dev/null || true

# ---------------------------------------------------------------- firewall
if command -v ufw >/dev/null; then
  ufw allow 500/udp >/dev/null 2>&1 || true
  ufw allow 4500/udp >/dev/null 2>&1 || true
  ufw allow 1701/udp >/dev/null 2>&1 || true
fi

log "L2TP/IPsec готов: strongSwan + xl2tpd, порты UDP 500/4500/1701, без NAT"
log "IPsec: ipsec statusall · xl2tpd: journalctl -u xl2tpd -n 30"
