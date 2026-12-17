#!/usr/bin/env bash
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive

PKG=/opt/cslvpn-server/cslvpn_server
DB=/var/lib/cslvpn-v2/cslvpn.db
BUILDS=/var/lib/cslvpn/builds

echo "=== [0] backup ==="
TS=$(date +%Y%m%d-%H%M%S)
BK=/root/cslvpn-backup-$TS
mkdir -p "$BK"
cp -a "$PKG" "$BK/cslvpn_server" 2>/dev/null || true
cp -a /var/lib/cslvpn-v2 "$BK/cslvpn-v2" 2>/dev/null || true
cp -a /etc/wireguard "$BK/wireguard" 2>/dev/null || true
cp -a /etc/swanctl /etc/ipsec.conf /etc/ipsec.secrets /etc/xl2tpd /etc/ppp /etc/openvpn /usr/local/etc/xray "$BK/" 2>/dev/null || true
echo "backup: $BK"

echo "=== [1] base packages ==="
apt-get update -y >/dev/null 2>&1 || true
apt-get install -y curl wget jq sqlite3 unzip ca-certificates software-properties-common >/dev/null 2>&1 || true

echo "=== [2] patch wireguard.py: AmneziaWG protocol ==="
cat > "$PKG/wireguard.py" <<'PY'
import ipaddress, os, subprocess
from pathlib import Path
from . import config, models
from .logging_setup import setup_logging

log = setup_logging("wireguard")

PREFIX = {"wireguard": "wg", "amneziawg": "awg"}

def _run(args, input_text=None, check=True):
    return subprocess.run(args, input=input_text, capture_output=True, text=True, check=check)

def ensure_server_keys(db=None):
    config.KEY_DIR.mkdir(parents=True, exist_ok=True)
    priv = config.KEY_DIR / "server_private.key"
    pub = config.KEY_DIR / "server_public.key"
    if db is not None:
        row = db.query(models.ServerKey).filter(models.ServerKey.name == "default").first()
        if not row:
            row = db.query(models.ServerKey).first()
        if row:
            priv.write_text(row.private_key.strip() + "\n")
            pub.write_text(row.public_key.strip() + "\n")
            try: os.chmod(priv, 0o600)
            except Exception: pass
            return priv.read_text().strip(), pub.read_text().strip()
    if not priv.exists():
        r = _run(["wg", "genkey"], check=True)
        priv.write_text(r.stdout.strip() + "\n")
        try: os.chmod(priv, 0o600)
        except Exception: pass
    if not pub.exists():
        r = _run(["wg", "pubkey"], input_text=priv.read_text(), check=True)
        pub.write_text(r.stdout.strip() + "\n")
    return priv.read_text().strip(), pub.read_text().strip()

def server_public_key() -> str:
    return ensure_server_keys()[1]

def iface_for(network_id: int, protocol: str) -> str:
    return f"{PREFIX.get(protocol, protocol[:4])}{network_id}"[:15]

def interface_exists(iface: str) -> bool:
    r = _run(["ip", "link", "show", "dev", iface], check=False)
    return r.returncode == 0

def primary_port(db, network, protocol="wireguard") -> int:
    l = (db.query(models.Listener)
         .filter(models.Listener.network_id == network.id,
                 models.Listener.protocol == protocol,
                 models.Listener.enabled == True)
         .order_by(models.Listener.id).first())
    return l.port if l else (config.PORT_BASE + network.id)

def _render_wg(db, network, members, port):
    priv, _ = ensure_server_keys(db)
    net = ipaddress.ip_network(network.cidr, strict=False)
    gateway = network.gateway or str(next(net.hosts()))
    lines = ["[Interface]", f"PrivateKey = {priv}", f"ListenPort = {port}",
             f"Address = {gateway}/{net.prefixlen}", "SaveConfig = false"]
    for m in members:
        if not m.wg_public_key or m.status != "active":
            continue
        lines += ["", "[Peer]", f"PublicKey = {m.wg_public_key}", f"AllowedIPs = {m.vpn_ip}/32"]
    return "\n".join(lines) + "\n"

def _render_awg(db, network, members, port):
    cfg = _render_wg(db, network, members, port)
    obf = ["Jc = 4", "Jmin = 40", "Jmax = 70", "S1 = 0", "S2 = 0",
           "H1 = 1", "H2 = 2", "H3 = 3", "H4 = 4"]
    out = []
    for ln in cfg.splitlines():
        out.append(ln)
        if ln.startswith("[Interface]"):
            out.extend(obf)
    return "\n".join(out) + "\n"

def _sync_one(db, network, members, protocol, iface, render, tool):
    config.WG_DIR.mkdir(parents=True, exist_ok=True)
    conf_path = config.WG_DIR / f"{iface}.conf"
    port = primary_port(db, network, protocol)
    conf_path.write_text(render(db, network, members, port), encoding="utf-8")
    try: os.chmod(conf_path, 0o600)
    except Exception: pass
    if interface_exists(iface):
        stripped = _run([tool + "-quick", "strip", str(conf_path)], check=True).stdout
        tmp = str(config.WG_DIR / f".{iface}.strip")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(stripped)
        try: os.chmod(tmp, 0o600)
        except Exception: pass
        try:
            _run([tool, "syncconf", iface, tmp], check=True)
        finally:
            try: os.unlink(tmp)
            except OSError: pass
    else:
        _run([tool + "-quick", "up", str(conf_path)], check=True)
    log.info("wg synced", extra={"fields": {"iface": iface, "protocol": protocol, "members": len(members)}})

def sync_network(db, network):
    for protocol, render in [("wireguard", _render_wg), ("amneziawg", _render_awg)]:
        q = db.query(models.Member).filter(models.Member.network_id == network.id)
        if protocol == "wireguard":
            q = q.filter((models.Member.protocol == "wireguard") | (models.Member.protocol == None))
        else:
            q = q.filter(models.Member.protocol == protocol)
        members = q.all()
        if not members:
            continue
        iface = iface_for(network.id, protocol)
        tool = "awg" if protocol == "amneziawg" else "wg"
        try:
            _sync_one(db, network, members, protocol, iface, render, tool)
        except Exception as e:
            log.error("wg sync failed", extra={"fields": {"iface": iface, "protocol": protocol, "error": str(e)}})

def down_network(network):
    for protocol in ("wireguard", "amneziawg"):
        iface = iface_for(network.id, protocol)
        conf = config.WG_DIR / f"{iface}.conf"
        tool = "awg" if protocol == "amneziawg" else "wg"
        if interface_exists(iface) and conf.exists():
            _run([tool + "-quick", "down", str(conf)], check=False)
PY

echo "=== [3] AmneziaWG ==="
(
  timeout 90 add-apt-repository -y ppa:amnezia/ppa >/dev/null 2>&1 || true
  apt-get update -y >/dev/null 2>&1 || true
  apt-get install -y amneziawg-tools amneziawg-dkms >/dev/null 2>&1 || true
  if ! command -v awg >/dev/null 2>&1; then
    apt-get install -y build-essential git libmnl-dev libelf-dev >/dev/null 2>&1 || true
    rm -rf /opt/amneziawg-tools
    timeout 120 git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-tools.git /opt/amneziawg-tools >/dev/null 2>&1 || true
    [ -d /opt/amneziawg-tools/src ] && (cd /opt/amneziawg-tools/src && make -j"$(nproc)" >/dev/null 2>&1 && make install >/dev/null 2>&1) || true
  fi
  modprobe amneziawg 2>/dev/null || true
) || true

echo "=== [4] IKEv2 (strongSwan) ==="
(
  apt-get install -y strongswan strongswan-pki libcharon-extra-plugins >/dev/null 2>&1 || true
  mkdir -p /etc/swanctl/{x509,x509ca,private,conf.d}
  if [ ! -f /etc/swanctl/private/v.csl.by.key ]; then
    cd /etc/swanctl
    pki --gen --type rsa --size 2048 > private/v.csl.by.key 2>/dev/null || true
    pki --self --ca --lifetime 3650 --in private/v.csl.by.key --dn "CN=CSL-VPN CA" --outform pem > x509ca/cslvpn-ca.pem 2>/dev/null || true
    pki --pub --in private/v.csl.by.key 2>/dev/null | pki --issue --lifetime 3650 --cacert x509ca/cslvpn-ca.pem --cakey private/v.csl.by.key --dn "CN=v.csl.by" --san v.csl.by --flag serverAuth --outform pem > x509/v.csl.by.pem 2>/dev/null || true
  fi
  cat > /etc/swanctl/conf.d/cslvpn-ikev2.conf <<IKE
connections {
  cslvpn {
    local_addrs = 0.0.0.0
    remote_addrs = %any
    proposals = aes256-sha256-modp2048
    local { auth = pubkey; certs = v.csl.by.pem; id = v.csl.by }
    remote { auth = eap-mschapv2; eap_id = %any }
    children { cslvpn { local_ts = 10.255.1.0/24; remote_ts = dynamic; esp_proposals = aes256-sha256 } }
  }
}
secrets { eap { demo { id = demo; secret = "demo1234" } } }
IKE
  systemctl restart strongswan-starter 2>/dev/null || systemctl restart strongswan 2>/dev/null || true
) || true

echo "=== [5] L2TP/IPsec ==="
(
  apt-get install -y xl2tpd ppp >/dev/null 2>&1 || true
  cat > /etc/ipsec.conf <<'L2TP'
config setup
conn L2TP-PSK
  keyexchange=ikev1
  authby=secret
  type=transport
  left=%any
  leftprotoport=17/1701
  right=%any
  rightprotoport=17/%any
  auto=add
L2TP
  echo ': PSK "cslvpn-l2tp-psk"' > /etc/ipsec.secrets
  cat > /etc/xl2tpd/xl2tpd.conf <<'XL'
[global]
listen-addr = 0.0.0.0
[lns default]
ip range = 10.255.1.100-10.255.1.200
local ip = 10.255.1.1
require chap = yes
refuse pap = yes
require authentication = yes
pppoptfile = /etc/ppp/options.xl2tpd
XL
  cat > /etc/ppp/options.xl2tpd <<'PPP'
require-mschap-v2
ms-dns 8.8.8.8
ms-dns 8.4.4.4
mtu 1280
mru 1280
nodefaultroute
proxyarp
PPP
  grep -q '^demo ' /etc/ppp/chap-secrets 2>/dev/null || echo 'demo * demo1234 *' >> /etc/ppp/chap-secrets
  systemctl restart strongswan-starter 2>/dev/null || true
  systemctl restart xl2tpd 2>/dev/null || true
) || true

echo "=== [6] OpenVPN ==="
(
  apt-get install -y openvpn easy-rsa >/dev/null 2>&1 || true
  EASYRSA_DIR=/etc/openvpn/easy-rsa
  if [ ! -d "$EASYRSA_DIR/pki" ]; then
    make-cadir "$EASYRSA_DIR" >/dev/null 2>&1 || true
    cd "$EASYRSA_DIR" || true
    ./easyrsa --batch init-pki >/dev/null 2>&1 || true
    ./easyrsa --batch build-ca nopass >/dev/null 2>&1 || true
    ./easyrsa --batch gen-req server nopass >/dev/null 2>&1 || true
    ./easyrsa --batch sign-req server server >/dev/null 2>&1 || true
    ./easyrsa --batch gen-dh >/dev/null 2>&1 || true
    openvpn --genkey secret /etc/openvpn/ta.key 2>/dev/null || true
    mkdir -p /etc/openvpn/server
    cp pki/ca.crt pki/issued/server.crt pki/private/server.key pki/dh.pem /etc/openvpn/server/ 2>/dev/null || true
  fi
  cat > /etc/openvpn/server/server.conf <<'OVPN'
port 1194
proto udp
dev tun
ca ca.crt
cert server.crt
key server.key
dh dh.pem
tls-auth ta.key 0
server 10.255.1.0 255.255.255.0
ifconfig-pool-persist ipp.txt
push "route 10.255.1.0 255.255.255.0"
keepalive 10 120
cipher AES-256-GCM
persist-key
persist-tun
status openvpn-status.log
OVPN
  systemctl enable --now openvpn-server@server 2>/dev/null || true
) || true

echo "=== [7] Xray/VLESS/REALITY ==="
(
  XRAY_BIN=/usr/local/bin/xray
  if [ ! -x "$XRAY_BIN" ]; then
    XRAY_VER=$(curl -fsSL --max-time 20 https://api.github.com/repos/XTLS/Xray-core/releases/latest 2>/dev/null | jq -r .tag_name 2>/dev/null || echo "")
    [ -z "$XRAY_VER" ] && XRAY_VER="v1.8.24"
    curl -fsSL --max-time 60 -o /tmp/xray.zip "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VER}/Xray-linux-64.zip" 2>/dev/null || true
    if [ -s /tmp/xray.zip ]; then
      unzip -o /tmp/xray.zip -d /usr/local/bin xray >/dev/null 2>&1 && chmod +x "$XRAY_BIN" || true
    fi
  fi
  mkdir -p /usr/local/etc/xray
  if [ -x "$XRAY_BIN" ] && [ ! -f /usr/local/etc/xray/config.json ]; then
    UUID=$("$XRAY_BIN" uuid 2>/dev/null || cat /proc/sys/kernel/random/uuid)
    KEYS=$("$XRAY_BIN" x25519 2>/dev/null || true)
    PRIV=$(echo "$KEYS" | awk '/Private key:/{print $3}')
    SHORT=$(head -c 4 /dev/urandom | xxd -p)
    cat > /usr/local/etc/xray/config.json <<XRAY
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
XRAY
    cat > /etc/systemd/system/xray.service <<'XRS'
[Unit]
Description=Xray
After=network.target
[Service]
ExecStart=/usr/local/bin/xray -config /usr/local/etc/xray/config.json
Restart=on-failure
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
XRS
    systemctl daemon-reload
    systemctl enable --now xray 2>/dev/null || true
  fi
) || true

echo "=== [8] ufw ==="
for p in 51823/udp 500/udp 4500/udp 1701/udp 1194/udp 8443/tcp; do
  ufw allow $p >/dev/null 2>&1 || true
done

echo "=== [9] self-update infra ==="
mkdir -p "$BUILDS" /etc/cslvpn
cat > "$BUILDS/appcast.xml" <<'APP'
<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymac.org/xml-namespaces/sparkle">
  <channel><title>CSL-VPN</title>
  <item><title>Version 1.3.1</title><sparkle:version>1.3.1</sparkle:version>
  <enclosure url="https://v.csl.by/downloads/CSL-VPN-Setup-1.3.1.exe" length="0" type="application/octet-stream"/></item>
  </channel>
</rss>
APP
if [ -f /opt/cslvpn-server/scripts/server-self-update.sh ]; then
  cp /opt/cslvpn-server/scripts/server-self-update.sh /usr/local/bin/cslvpn-self-update
  chmod +x /usr/local/bin/cslvpn-self-update
fi
cat > /etc/systemd/system/cslvpn-self-update.service <<'SUS'
[Unit]
Description=CSL-VPN self-update
[Service]
Type=oneshot
ExecStart=/usr/local/bin/cslvpn-self-update
SUS
cat > /etc/systemd/system/cslvpn-self-update.timer <<'SUT'
[Unit]
Description=CSL-VPN self-update timer
[Timer]
OnBootSec=5min
OnUnitActiveSec=10min
[Install]
WantedBy=timers.target
SUT
systemctl daemon-reload
systemctl enable --now cslvpn-self-update.timer 2>/dev/null || true

echo "=== [10] sync ==="
systemctl restart cslvpn.service || true
sleep 2
cd /opt/cslvpn-server
.venv/bin/python -m cslvpn_server.manage sync-wireguard >/dev/null 2>&1 || true
.venv/bin/python -m cslvpn_server.manage sync-routing >/dev/null 2>&1 || true

echo "=== DONE ==="
