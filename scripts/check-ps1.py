#!/usr/bin/env python3
"""Проверка синтаксиса PowerShell-скриптов без pwsh (замена `powershell -File ... -WhatIf`).

Ловит именно те ошибки, которые проявляются только на Windows:
  * **нет UTF-8 BOM** — PowerShell 5.1 читает файл как ANSI, кириллица превращается
    в мусор («в†’», «РЎС…»), а байты UTF-8 0x91–0x94 в cp1251 дают ‘ ’ “ ” —
    парсер рвёт строку и падает с «Непредвиденная лексема»;
  * «умные» кавычки, стоящие на месте разделителя строки;
  * незакрытые строки/подстановки `$(` и непарные скобки вне строк и here-string'ов.

Запуск: python3 scripts/check-ps1.py [файл ...]
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

SMART_QUOTES = {
    "\u2018", "\u2019", "\u201c", "\u201d", "\u00ab", "\u00bb"}

# "$name:..." — PowerShell 5.1 видит здесь ссылку на диск/область и падает с
# InvalidVariableReferenceWithDrive. Законные области ($env:USERPROFILE,
# $script:foo) — не считаются ошибкой. Не трогаем "$x://" (URL) и "${...}".
DQ_VAR_BAD = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*):(?![\\/])")
_SCOPE_OK = {"env", "script", "global", "local", "private", "using", "variable"}


def check(path: Path) -> list[str]:
    problems: list[str] = []
    raw = path.read_bytes()
    if not raw.startswith(b"\xef\xbb\xbf"):
        problems.append(
            "нет UTF-8 BOM — PowerShell 5.1 прочитает кириллицу как ANSI и упадёт на парсинге; "
            "сохраните файл как «UTF-8 with BOM»"
        )
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        return problems + [f"файл не в UTF-8: {exc}"]

    lines = text.splitlines()
    state = "code"           # code | sq | dq | comment | block | here_sq | here_dq
    here_tag = ""
    parens = 0
    for lineno, line in enumerate(lines, 1):
        i = 0
        while i < len(line):
            ch = line[i]
            if state == "here_sq":
                if line.strip() == here_tag:
                    state = "code"
                break
            if state == "here_dq":
                if line.strip() == here_tag:
                    state = "code"
                break
            if state in {"comment", "block"}:
                if state == "block" and "#>" in line:
                    state = "code"
                    i = line.index("#>") + 2
                    continue
                break
            if state == "sq":
                if ch == "'":
                    if i + 1 < len(line) and line[i + 1] == "'":   # '' — экранирование
                        i += 2
                        continue
                    state = "code"
                i += 1
                continue
            if state == "dq":
                if ch == "`":            # backtick-escape
                    i += 2
                    continue
                if ch == "$":
                    # "$target:$Port" PowerShell читает как ссылку на диск/область
                    # ($target:) и падает с InvalidVariableReferenceWithDrive.
                    # Разрешено: ${...}, $env:NAME, $script:NAME и т.п.
                    var = DQ_VAR_BAD.match(line, i)
                    if var and var.group(1) not in _SCOPE_OK:
                        problems.append(
                            f"строка {lineno}: ${var.group(1)}: — нужна форма "
                            f"${{{var.group(1)}}}: (иначе PowerShell видит ссылку на диск)"
                        )
                    i += 1
                    continue
                if ch == '"':
                    if i + 1 < len(line) and line[i + 1] == '"':
                        i += 2
                        continue
                    state = "code"
                i += 1
                continue

            # ---- состояние code ----
            if ch == "<" and i + 1 < len(line) and line[i + 1] == "#":
                state = "block"
                i += 2
                continue
            if ch == "#":
                state = "comment"
                break
            if ch == "@" and i + 1 < len(line) and line[i + 1] in "'\"":
                # начало here-string: @' / @" (только в начале строки/после пробелов)
                if line[:i].strip() == "":
                    here_tag = line[i + 1] + "@"
                    state = "here_sq" if line[i + 1] == "'" else "here_dq"
                    break
            if ch == "$":
                var = DQ_VAR_BAD.match(line, i)
                if var and var.group(1) not in _SCOPE_OK:
                    problems.append(
                        f"строка {lineno}: ${var.group(1)}: — используйте "
                        f"${{{var.group(1)}}}: (PowerShell примет это за ссылку на диск)"
                    )
                i += 1
                continue
            if ch == "'":
                state = "sq"
            elif ch == '"':
                state = "dq"
            elif ch in SMART_QUOTES:
                problems.append(
                    f"строка {lineno}: «умная» кавычка {ch!r} вне строки — замените на ' или \""
                )
            elif ch == "(":
                parens += 1
            elif ch == ")":
                parens -= 1
                if parens < 0:
                    problems.append(f"строка {lineno}: лишняя закрывающая скобка")
                    parens = 0
            i += 1
        if state == "comment":
            state = "code"

    if state == "block":
        problems.append("не закрыт блок-комментарий <# ... #>")
    if state in {"sq", "dq"}:
        problems.append(f"не закрыта строка ({state}) — вероятно, обрыв из-за кодировки или кавычки")
    if state in {"here_sq", "here_dq"}:
        problems.append(f"не закрыт here-string {here_tag}")
    if parens:
        problems.append(f"не закрыто {parens} круглых скобок")

    problems += check_callable_helpers(text)
    problems += check_native_calls(text)
    problems += check_ssh_option_arrays(text)
    problems += check_foreach_pipe(text)
    problems += check_try_expressions(text)
    return problems


# Внешние команды, которые пишут в stderr. При $ErrorActionPreference = "Stop"
# PowerShell 5.1 превращает такие сообщения в фатальную NativeCommandError.
# Разрешено только внутри Invoke-Native / Get-NativeStdout.
# Ищем именно вызов: & ssh-keyscan …, (ssh-keyscan …), | ssh-keygen … —
# упоминание имени в тексте сообщения (Write-Step "... ssh-keyscan ...") не считаем.
_NATIVE_BAD = re.compile(r"(?:^|[;|(]|&)\s*&?\s*(ssh-keyscan|ssh-keygen|ssh-copy-id)\b")
_NATIVE_ALLOW_HINT = "вызывайте через Invoke-Native или Get-NativeStdout"


def check_ssh_option_arrays(text: str) -> list[str]:
    """«-o» без аргумента в массивах аргументов ssh/scp даёт «no argument after keyword».

    Ловим типичный баг: из массива удалили значение опции, оставив сам флаг.
    """
    problems: list[str] = []
    for no, line in enumerate(text.splitlines(), 1):
        if '-ne "-o"' in line or "-ne '-o'" in line:
            problems.append(
                f"строка {no}: фильтр по \"-o\" оставит флаг без аргумента — "
                f"удаляйте пару целиком (Remove-OptionPairs)"
            )
    return problems


def check_native_calls(text: str) -> list[str]:
    problems: list[str] = []
    in_block = False
    for no, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        # блок-комментарий <# ... #> и строчные комментарии не проверяем
        if in_block:
            if "#>" in line:
                in_block = False
            continue
        if stripped.startswith("<#"):
            if "#>" not in line:
                in_block = True
            continue
        if stripped.startswith("#"):
            continue
        # внутри функций-обёрток запрет не действует
        if "& $exe @rest" in line or "$exe @rest" in line:
            continue
        # выкидываем содержимое строковых литералов ("..."/'...'), чтобы имя
        # команды в тексте сообщения не считалось вызовом
        code = re.sub(r"'[^']*'|\"[^\"]*\"", '""', line)
        m = _NATIVE_BAD.search(code)
        if m:
            problems.append(
                f"строка {no}: прямой вызов {m.group(1)} — {_NATIVE_ALLOW_HINT} "
                f"(иначе stderr уронит скрипт на PowerShell 5.1)"
            )
    return problems


# foreach-выражение как первый элемент конвейера — parse error EmptyPipeElement:
#   @(foreach ($x in $y) { ... } | Where-Object { $_ })
# PowerShell 5.1 падает ещё до запуска, поэтому ловим до Windows. Конвейером
# называется то, что идёт после ") {" и до конца строки.
_FOREACH_PIPE = re.compile(r"foreach\s*\([^)]*\)\s*\{(?P<rest>[^}]*)}\s*\|")


def check_foreach_pipe(text: str) -> list[str]:
    problems: list[str] = []
    for no, line in enumerate(text.splitlines(), 1):
        stripped = line.split("#")[0] if line.lstrip().startswith("#") else line
        if _FOREACH_PIPE.search(stripped):
            problems.append(
                f"строка {no}: foreach-выражение нельзя ставить в начало конвейера "
                f"(EmptyPipeElement) — сначала сложите результат в переменную"
            )
    return problems


# Здесь перечислены только имена, объявленные в этом скрипте.
# Хелперы, которые скрипты объявляют сами (Write-Step/Write-Warn/Fail…).
# Вызов необъявленного хелпера — ошибка времени выполнения: «Имя не распознано
# как имя командлета». check-ps1 ловит её до запуска на Windows.
_HELPER_CALL = re.compile(r"^\s*(Write-Step|Write-Warn|Write-Err|Fail)\b", re.M)
_HELPER_DEF = re.compile(r"^\s*function\s+(Write-Step|Write-Warn|Write-Err|Fail)\b", re.M)


# PowerShell 5.1 не поддерживает `try`/`catch` как выражение: `try` — оператор,
# поэтому `Add "x" (try { ... } catch { ... })` и `$v = try { ... } catch { ... }`
# падают ДО выполнения с «Имя "try" не распознано как имя командлета».
# В PowerShell 7 такое работает, поэтому ошибка видна только на Windows.
_TRY_ASSIGN = re.compile(r"^\s*(?:\$[\w.]+\s*=|\[\w+\]\s*\$[\w.]+\s*=|return\s+)\s*\(?\s*try\s*\{")
_TRY_INLINE = re.compile(r"\(\s*try\s*\{")
_STMT_START = re.compile(r"^\s*(?:try\s*\{|catch\s*\{|finally\s*\{|\}\s*catch\b|\}\s*finally\b|\}\s*$)")


def check_try_expressions(text: str) -> list[str]:
    problems: list[str] = []
    in_block = False
    for no, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if in_block:
            if "#>" in line:
                in_block = False
            continue
        if stripped.startswith("<#"):
            if "#>" not in line:
                in_block = True
            continue
        if stripped.startswith("#"):
            continue
        # содержимое строковых литералов не считаем кодом
        code = re.sub(r"'[^']*'|\"[^\"]*\"", '""', line)
        if _TRY_ASSIGN.search(code):
            problems.append(
                f"строка {no}: try/catch как выражение (PowerShell 5.1 так не умеет) — "
                f"сначала присвойте в переменную внутри try, затем используйте её")
        elif _TRY_INLINE.search(code) and not _STMT_START.search(code):
            problems.append(
                f"строка {no}: try/catch внутри выражения (PowerShell 5.1 так не умеет) — "
                f"сохраните результат в переменную через отдельный try/catch")
    return problems


def check_callable_helpers(text: str) -> list[str]:
    used = {m.group(1) for m in _HELPER_CALL.finditer(text)}
    defined = {m.group(1) for m in _HELPER_DEF.finditer(text)}
    # Write-Warn/Write-Err в PowerShell 7 — не командлеты; в 5.1 их тоже нет
    missing = sorted(used - defined)
    return [f"вызывается, но не объявлена функция: {name}()" for name in missing]


def main(argv: list[str]) -> int:
    targets = [Path(a) for a in argv[1:]] or sorted(Path("scripts").glob("*.ps1"))
    failed = False
    for path in targets:
        problems = check(path)
        print(f"{path}: {'OK' if not problems else 'ОШИБКИ'}")
        for p in problems:
            print(f"  - {p}")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
