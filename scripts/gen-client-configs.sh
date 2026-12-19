#!/usr/bin/env bash
set -uo pipefail
BUILDS=/var/lib/cslvpn/builds
mkdir -p "$BUILDS"
# OpenVPN client1
if [ ! -f /etc/openvpn/easy-rsa/pki/issued/client1.crt ]; then
  cd /etc/openvpn/easy-rsa
  ./easyrsa --batch gen-req client1 nopass >/dev/null 2>&1 || true
  ./easyrsa --batch sign-req client1 client1 >/dev/null 2>&1 || true
fi
{
  echo "client"; echo "dev tun"; echo "proto udp"; echo "remote v.csl.by 1194"
  echo "resolv-retry infinite"; echo "nobind"; echo "persist-key"; echo "persist-tun"
  echo "remote-cert-tls server"; echo "cipher AES-256-GCM"; echo "verb 3"
  echo "<ca>"; cat /etc/openvpn/easy-rsa/pki/ca.crt 2>/dev/null; echo "</ca>"
  echo "<cert>"; cat /etc/openvpn/easy-rsa/pki/issued/client1.crt 2>/dev/null; echo "</cert>"
  echo "<key>"; cat /etc/openvpn/easy-rsa/pki/private/client1.key 2>/dev/null; echo "</key>"
  echo "<tls-auth>"; cat /etc/openvpn/ta.key 2>/dev/null; echo "</tls-auth>"
  echo "key-direction 1"
} > "$BUILDS/client1.ovpn"
chmod 600 "$BUILDS/client1.ovpn"
# Xray VLESS
XRAY=/usr/local/bin/xray
if [ -x "$XRAY" ]; then
  UUID=$("$XRAY" uuid 2>/dev/null)
  KEYS=$("$XRAY" x25519 2>/dev/null || true)
  PRIV=$(echo "$KEYS" | grep -i private | head -1 | awk '{print $NF}')
  PUB=$(echo "$KEYS" | grep -iE 'public|password' | head -1 | awk '{print $NF}')
  SHORT=$(head -c 4 /dev/urandom | xxd -p)
  cat > /usr/local/etc/xray/config.json <<XRAY_CFG
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "port": 8443, "protocol": "vless",
    "settings": {"clients": [{"id": "$UUID", "flow": "xtls-rprx-vision"}], "decryption": "none"},
    "streamSettings": {
      "network": "tcp", "security": "reality",
      "realitySettings": {"dest": "www.microsoft.com:443", "serverNames": ["www.microsoft.com"],
        "privateKey": "$PRIV", "shortIds": ["$SHORT"]}
    }
  }],
  "outbounds": [{"protocol": "freedom"}]
}
XRAY_CFG
  systemctl restart xray 2>/dev/null || true
  echo "vless://$UUID@v.csl.by:8443?type=tcp&security=reality&pbk=$PUB&fp=chrome&sni=www.microsoft.com&sid=$SHORT&flow=xtls-rprx-vision&encryption=none#CSL-VPN-Xray" > "$BUILDS/vless-url.txt"
fi
# AmneziaWG
SPUB=$(cat /var/lib/cslvpn-v2/wireguard-keys/server_public.key 2>/dev/null | tr -d '\r\n')
cat > "$BUILDS/amneziawg-template.conf" <<AWG
[Interface]
PrivateKey = <ВАШ_PRIVATE_KEY>
Address = 10.255.1.5/32
Jc = 4
Jmin = 40
Jmax = 70
S1 = 0
S2 = 0
H1 = 1
H2 = 2
H3 = 3
H4 = 4

[Peer]
PublicKey = $SPUB
Endpoint = v.csl.by:51823
AllowedIPs = 10.255.1.0/24
PersistentKeepalive = 25
AWG
chmod 600 "$BUILDS/amneziawg-template.conf"
# IKEv2 / L2TP
printf 'Server: v.csl.by\nEAP user: demo\nEAP password: demo1234\nCA: /etc/swanctl/x509ca/cslvpn-ca.pem\n' > "$BUILDS/ikev2-info.txt"
printf 'Server: v.csl.by\nPSK: cslvpn-l2tp-psk\nUser: demo\nPassword: demo1234\n' > "$BUILDS/l2tp-info.txt"
echo "generated: $(ls "$BUILDS" | tr '\n' ' ')"
