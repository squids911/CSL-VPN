#!/usr/bin/env bash
# CSL-VPN: диагностика узла. Запускать на сервере: sudo bash /opt/cslvpn/deploy/server/cslvpn-diagnose.sh
# Печатает всё, что нужно для поиска причины, и НЕ содержит секретов
# (пароли из server.env маскируются).
set -uo pipefail

# Кодировка вывода: кириллица в консоли Windows PowerShell (см. docs/§0.2b).
if locale -a 2>/dev/null | grep -qi '^C.utf-\?8$'; then
  export LC_ALL=C.UTF-8 LANG=C.UTF-8
fi

line() { printf '\n===== %s =====\n' "$*"; }

line "ОС и версии"
uname -sr
. /etc/os-release && echo "$PRETTY_NAME"
python3 --version

line "Состояние служб"
for unit in cslvpn-server cslvpn-wg-sync.timer softether-vpnserver xl2tpd strongswan-starter; do
  printf '%-24s %s\n' "$unit" "$(systemctl is-active "$unit" 2>/dev/null || echo '—')"
done

line "Журнал cslvpn-server (последние 60 строк)"
journalctl -u cslvpn-server -n 60 --no-pager 2>/dev/null || echo "(журнал недоступен)"

line "Прямой запуск приложения (ищем traceback)"
ENV_FILE=/etc/cslvpn/server.env
if [[ -f "$ENV_FILE" ]]; then
  mapfile -t ENV_LINES < <(grep -vE '^\s*(#|$)' "$ENV_FILE" | sed -E 's/^(CSLVPN_(SECRET|ADMIN_PASSWORD))=.*/\1=***/')
  echo "server.env: ${#ENV_LINES[@]} переменных (секреты скрыты)"
  grep -oE '^CSLVPN_[A-Z_]+' "$ENV_FILE" | sort | tr '\n' ' '; echo
else
  echo "НЕТ $ENV_FILE — служба стартует без конфигурации"
fi

cd /opt/cslvpn/server 2>/dev/null || echo "нет /opt/cslvpn/server"
echo "WorkingDirectory в юните: $(systemctl show -p WorkingDirectory --value cslvpn-server 2>/dev/null)"
echo "PYTHONPATH: $(systemctl show -p Environment --value cslvpn-server 2>/dev/null)"
(cd /opt/cslvpn/server && PYTHONPATH=/opt/cslvpn/server \
  sudo -u cslvpn env -i HOME=/var/lib/cslvpn PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 PYTHONPATH=/opt/cslvpn/server $(grep -vE '^\s*(#|$)' "$ENV_FILE" 2>/dev/null | xargs -d '\n') \
  /opt/cslvpn/.venv/bin/python -c "import cslvpn.main; print('import cslvpn.main: OK')" 2>&1 | tail -25)

line "Файлы и права"
ls -ld /opt/cslvpn /opt/cslvpn/server /var/lib/cslvpn 2>/dev/null
ls -l /var/lib/cslvpn 2>/dev/null | head -5
ls -l /opt/cslvpn/.venv/bin/uvicorn 2>/dev/null || echo "нет uvicorn в venv"

line "Порты"
ss -lntup 2>/dev/null | grep -E ':(8080|443|4443|500|4500|1701|51820|1194|5555)\b' || echo "(ничего не слушает)"

line "SoftEther"
SE_BIN="$(command -v vpnserver || true)"
[[ -z "$SE_BIN" ]] && SE_BIN="$(readlink -f /usr/local/vpnserver/vpnserver 2>/dev/null)"
echo "vpnserver: ${SE_BIN:-не найден}"
echo "vpncmd:    $(command -v vpncmd || true)"
grep -E '^CSLVPN_VPNCMD=' "$ENV_FILE" 2>/dev/null || true

line "WireGuard"
command -v wg >/dev/null && wg show 2>/dev/null || echo "wg: нет интерфейсов/команды"

line "L2TP/IPsec"
ipsec statusall 2>/dev/null | head -8 || echo "ipsec недоступен"

line "NAT и форвардинг (ожидается 0 — транзита нет)"
sysctl -n net.ipv4.ip_forward 2>/dev/null
iptables -t nat -S POSTROUTING 2>/dev/null | head -5

line "Диск"
df -h / /opt 2>/dev/null | tail -3
