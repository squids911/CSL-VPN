#!/usr/bin/env bash
# Сброс пароля администратора панели CSL-VPN (для случая «пароль забыт»).
#   sudo bash /opt/cslvpn/scripts/reset-admin-password.sh [логин] [новый-пароль]
# Без аргументов: логин admin, пароль генерируется и печатается.
set -Eeuo pipefail

USERNAME="${1:-admin}"
PASSWORD="${2:-}"
[[ $EUID -eq 0 ]] || { echo "нужен root (sudo)"; exit 1; }

if [[ -z "$PASSWORD" ]]; then
  PASSWORD="$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-18)"
fi
MIN_LEN="${CSLVPN_PASSWORD_MIN:-8}"
if [[ ${#PASSWORD} -lt $MIN_LEN ]]; then
  echo "пароль должен быть не короче $MIN_LEN символов" >&2; exit 2
fi

ENV_FILE=/etc/cslvpn/server.env
[[ -f "$ENV_FILE" ]] || { echo "нет $ENV_FILE"; exit 1; }

# пароль передаём в Python через переменную окружения, не через аргументы процесса
set -a; . "$ENV_FILE"; set +a
NEW_HASH="$(CSLVPN_NEW_PASSWORD="$PASSWORD" /opt/cslvpn/.venv/bin/python - <<'PY'
import os
from cslvpn.crypto import hash_password  # noqa: E402  (PYTHONPATH задан ниже)
print(hash_password(os.environ["CSLVPN_NEW_PASSWORD"]))
PY
)" || exit 1

CSLVPN_NEW_USER="$USERNAME" CSLVPN_NEW_HASH="$NEW_HASH" PYTHONPATH=/opt/cslvpn/server \
/opt/cslvpn/.venv/bin/python - <<'PY'
import os
from sqlalchemy import select
from cslvpn.db import SessionLocal
from cslvpn.models import AdminUser, AuditEvent

with SessionLocal() as db:
    user = db.scalar(select(AdminUser).where(AdminUser.username == os.environ["CSLVPN_NEW_USER"]))
    if not user:
        raise SystemExit(f"администратор «{os.environ['CSLVPN_NEW_USER']}» не найден")
    user.password_hash = os.environ["CSLVPN_NEW_HASH"]
    user.is_active = True
    db.add(AuditEvent(actor="cli", action="admin.password.reset", target=user.username,
                      details="сброс с сервера", source="cli"))
    db.commit()
    print(f"пароль изменён: {user.username}")
PY

# чтобы не запутаться: обновим и пароль в server.env (его читает установщик при первом старте)
if grep -q '^CSLVPN_ADMIN_PASSWORD=' "$ENV_FILE" && [[ "$USERNAME" == "$(grep -oP '(?<=^CSLVPN_ADMIN_USER=).*' "$ENV_FILE" || echo admin)" ]]; then
  sed -i "s|^CSLVPN_ADMIN_PASSWORD=.*|CSLVPN_ADMIN_PASSWORD=$PASSWORD|" "$ENV_FILE"
fi

echo "логин:  $USERNAME"
echo "пароль: $PASSWORD"
