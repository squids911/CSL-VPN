#!/usr/bin/env bash
# Установка и настройка нативного L2TP/IPsec на узле CSL-VPN (xl2tpd + strongSwan).
# Идемпотентно. Вызывается из scripts/install-server.sh и вручную:
#   sudo ./deploy/server/cslvpn-l2tp-setup.sh
#
# Что делает:
#   * ставит xl2tpd и strongSwan (если ещё нет);
#   * включает charon, PPP-модули, sysctl для L2TP;
#   * создаёт каталоги и подключает сгенерированные CSL-VPN файлы (include);
#   * открывает UDP 500/4500/1701 в ufw;
#   * разрешает форвардинг L2TP-подсети.
# Файлы конкретных сетей генерирует приложение (NativeL2TPAdapter) в режиме real.
set -Eeuo pipefail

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
# CSL-VPN генерирует отдельные /etc/xl2tpd/xl2tpd-<net>.conf; основной конфиг
# должен подключать их как отдельные LNS через отдельные конфиги (см. документацию),
# для простоты используем один глобальный xl2tpd с портом 1701 и include-директорией.
install -d -m 755 /etc/xl2tpd
if ! grep -q "cslvpn managed" /etc/xl2tpd/xl2tpd.conf 2>/dev/null; then
  cp -a /etc/xl2tpd/xl2tpd.conf "/etc/xl2tpd/xl2tpd.conf.cslvpn.bak" 2>/dev/null || true
  log "xl2tpd.conf будет перезаписан CSL-VPN при создании сетей (режим real)"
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
net.ipv4.ip_forward=1
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.rp_filter=2
net.ipv4.conf.all.rp_filter=2
EOF
sysctl --system >/dev/null

# NAT для L2TP-клиентов (адреса из пула 10.255.0.0/16)
IFACE="$(ip route show default | awk '/default/ {print $5; exit}')"
if [[ -n "$IFACE" ]] && ! iptables -t nat -C POSTROUTING -s 10.255.0.0/16 -o "$IFACE" -j MASQUERADE 2>/dev/null; then
  iptables -t nat -A POSTROUTING -s 10.255.0.0/16 -o "$IFACE" -j MASQUERADE
  log "Добавлен NAT 10.255.0.0/16 → $IFACE"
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

log "L2TP/IPsec готов: strongSwan + xl2tpd, порты UDP 500/4500/1701"
log "IPsec: ipsec statusall · xl2tpd: journalctl -u xl2tpd -n 30"
