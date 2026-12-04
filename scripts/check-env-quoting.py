#!/usr/bin/env python3
"""Тест: server.env должен читаться и bash-ом, и systemd после записи пароля.

Регрессия на реальный случай: пароль со спецсимволами (`*`, `(`, `+`) записывался
без кавычек, bash падал
с `syntax error near unexpected token '('`, и установка обрывалась.

Проверяются все точки записи:
  * scripts/install-server.sh         — генерация файла + нормализация cslvpn_fix_env()
  * scripts/reset-admin-password.sh   — python-перезапись строки пароля
  * scripts/Bootstrap-CslVpn.ps1      — python-фрагмент внутри PS-скрипта

Запуск: python3 scripts/check-env-quoting.py
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PASSWORDS = [
    "Simple123",
    "Ex4mple*(+",
    "P|pe&Am3p4",
    'a$b`c"d',
    "pass word",
    "semi;colon",
]


def write_with_installer(py_snippet: str, path: Path, password: str) -> None:
    """Выполнить python-фрагмент записи пароля (как в скриптах)."""
    code = py_snippet.replace("__ENV_PATH__", repr(str(path))).replace("__PASSWORD_ENV__", "NEWPASS")
    env = {"NEWPASS": password, "PATH": "/usr/bin:/bin"}
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())


def read_via_bash(path: Path) -> str:
    """Прочитать значение так, как это делает bash-скрипт (set -a; . file)."""
    out = subprocess.run(
        ["bash", "-c", f'set -a; . {path}; set +a; printf "%s" "$CSLVPN_ADMIN_PASSWORD"'],
        capture_output=True,
        text=True,
    )
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip().splitlines()[0] if out.stderr else "bash: ошибка")
    return out.stdout


def read_via_systemd(path: Path) -> str:
    """Прочитать значение так, как это делает systemd EnvironmentFile=."""
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("CSLVPN_ADMIN_PASSWORD="):
            return line.split("=", 1)[1]
    raise RuntimeError("нет CSLVPN_ADMIN_PASSWORD")


def extract_block(text: str, start: str, end: str) -> str:
    i = text.index(start)
    j = text.index(end, i)
    return text[i:j]


def snippets() -> dict[str, str]:
    """Собрать python-фрагменты записи пароля из реальных скриптов."""
    result: dict[str, str] = {}

    bootstrap = (ROOT / "scripts/Bootstrap-CslVpn.ps1").read_text(encoding="utf-8-sig")
    block = extract_block(
        bootstrap,
        'import os, pathlib\np = pathlib.Path("/etc/cslvpn/server.env")',
        "p.write_text(",
    )
    # закрываем последнюю строку, которую обрезали
    block += 'p.write_text("\\n".join(out) + "\\n")\n'
    block = block.replace('p = pathlib.Path("/etc/cslvpn/server.env")',
                          "p = pathlib.Path(__ENV_PATH__)")
    block = block.replace('os.environ["NEWPASS"]', 'os.environ["NEWPASS"]')
    result["Bootstrap-CslVpn.ps1"] = block

    reset = (ROOT / "scripts/reset-admin-password.sh").read_text(encoding="utf-8")
    block = extract_block(reset, "import os\n\nenv_file", "os.chmod(env_file, 0o600)")
    block = block.replace('env_file = os.environ["ENV_FILE"]', 'env_file = __ENV_PATH__')
    block = block.replace('password = os.environ["CSLVPN_NEW_PASSWORD"]',
                          'password = os.environ["NEWPASS"]')
    result["reset-admin-password.sh"] = block

    return result


def check_installer_normalizer() -> list[str]:
    """cslvpn_fix_env() из install-server.sh чинит уже испорченный файл."""
    problems: list[str] = []
    script = (ROOT / "scripts/install-server.sh").read_text(encoding="utf-8")
    func = extract_block(script, "cslvpn_fix_env() {", "\ncslvpn_fix_env /etc/cslvpn/server.env")
    with tempfile.TemporaryDirectory() as tmp:
        env = Path(tmp) / "server.env"
        for password in PASSWORDS:
            env.write_text(f"CSLVPN_DATA=/var/lib/cslvpn\nCSLVPN_ADMIN_PASSWORD={password}\n",
                           encoding="utf-8")
            out = subprocess.run(["bash", "-c", f"{func}\ncslvpn_fix_env {env}"],
                                 capture_output=True, text=True)
            if out.returncode != 0:
                problems.append(f"install-server.sh: нормализация упала на {password!r}: "
                                f"{out.stderr.strip()[:120]}")
                continue
            try:
                if read_via_bash(env) != password:
                    problems.append(f"install-server.sh: bash прочитал не то для {password!r}")
            except RuntimeError as exc:
                problems.append(f"install-server.sh: bash не читает файл для {password!r}: {exc}")
    return problems


def main() -> int:
    problems = check_installer_normalizer()

    for name, code in snippets().items():
        for password in PASSWORDS:
            with tempfile.TemporaryDirectory() as tmp:
                env = Path(tmp) / "server.env"
                env.write_text("CSLVPN_DATA=/var/lib/cslvpn\nCSLVPN_ADMIN_PASSWORD=Old1\n",
                               encoding="utf-8")
                try:
                    write_with_installer(code, env, password)
                except RuntimeError as exc:
                    problems.append(f"{name}: запись не удалась для {password!r}: {exc}")
                    continue
                try:
                    got_bash = read_via_bash(env)
                except RuntimeError as exc:
                    problems.append(f"{name}: bash НЕ ЧИТАЕТ server.env после пароля "
                                    f"{password!r} ({exc})")
                    continue
                if got_bash != password:
                    problems.append(f"{name}: bash прочитал {got_bash!r} вместо {password!r}")
                got_systemd = read_via_systemd(env)
                if got_systemd.strip("'") != password and got_systemd != password:
                    problems.append(f"{name}: systemd-стиль прочитал {got_systemd!r} "
                                    f"вместо {password!r}")

    if problems:
        for p in problems:
            print(f"ОШИБКА: {p}")
        return 1
    print(f"server.env: пароли со спецсимволами пишутся и читаются корректно "
          f"({len(PASSWORDS)} шт., 3 точки записи)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
