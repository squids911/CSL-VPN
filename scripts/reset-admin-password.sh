#!/usr/bin/env bash
# Сброс пароля администратора панели CSL-VPN (для случая «пароль забыт»).
#   sudo bash /opt/cslvpn/scripts/reset-admin-password.sh [логин] [новый-пароль]
# Без аргументов: логин admin, пароль генерируется и печатается.
set -Eeuo pipefail

# Кодировка вывода: скрипт ругается по-русски, а PowerShell на той стороне ждёт
# UTF-8. Без этого в консоли Windows видно «╨Я╤А╨╛╨▓╨╡╤А╨║╨░» вместо кириллицы.
if locale -a 2>/dev/null | grep -qi '^C.utf-\?8$'; then
  export LC_ALL=C.UTF-8 LANG=C.UTF-8
fi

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

# чтобы не запутаться: обновим и пароль в server.env (его читает установщик при первом старте).
# Файл перезаписываем python-ом: в пароле допустимы | & \ $ " и любые другие символы.
if grep -q '^CSLVPN_ADMIN_PASSWORD=' "$ENV_FILE" && [[ "$USERNAME" == "$(grep -oP '(?<=^CSLVPN_ADMIN_USER=).*' "$ENV_FILE" || echo admin)" ]]; then
  CSLVPN_NEW_PASSWORD="$PASSWORD" ENV_FILE="$ENV_FILE" python3 - <<'PY'
import os

env_file = os.environ["ENV_FILE"]
password = os.environ["CSLVPN_NEW_PASSWORD"]
# кавычки понимают и bash, и systemd (значение со скобкой/пробелом иначе ломает bash)
safe = password if password.replace("_", "").replace("-", "").replace(".", "").isalnum() else "'" + password + "'"
line = "CSLVPN_ADMIN_PASSWORD=" + safe + "\n"
with open(env_file, encoding="utf-8") as fh:
    lines = fh.readlines()
found = False
for i, old in enumerate(lines):
    if old.startswith("CSLVPN_ADMIN_PASSWORD="):
        lines[i] = line
        found = True
if not found:
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    lines.append(line)
with open(env_file, "w", encoding="utf-8") as fh:
    fh.writelines(lines)
os.chmod(env_file, 0o600)
PY
fi

echo "логин:  $USERNAME"
echo "пароль: $PASSWORD"
