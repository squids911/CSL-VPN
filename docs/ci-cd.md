# Сборка в GitHub Actions

Клиенты собираются **не на вашем ПК**, а в GitHub Actions — по кнопке или автоматически.

## Что где собирается

| Workflow | Когда | Что на выходе |
|---|---|---|
| **CI** (`.github/workflows/ci.yml`) | каждый `push` и pull request | тесты + артефакты сборки Windows и Linux |
| **Release** (`.github/workflows/release.yml`) | тег `v*` или ручной запуск | файлы, прикреплённые к GitHub Release |

Артефакты CI (вкладка **Actions → нужный запуск → Artifacts**):

* `cslvpn-windows-client` — `CSL-VPN-Setup-<версия>.exe` (Inno Setup),
  `CSL-VPN-Client-<версия>-x64.msi` (WiX), `CSL-VPN.exe` (портативный);
* `cslvpn-linux-packages` — `cslvpn-client_<версия>_amd64.deb`, `cslvpn-client-<версия>-*.rpm`.

## Как получить установщик Windows

**Вариант 1 — без тега (быстро):**
1. GitHub → **Actions** → **CI** → **Run workflow** (ветка `arena/4ce070d3-csl-vpn`).
2. Дождаться зелёного «Сборка Windows-клиента» (~10 минут).
3. Внизу страницы запуска — **Artifacts → cslvpn-windows-client**.

**Вариант 2 — релиз (постоянная ссылка):**
```bash
git tag v0.1.0
git push origin v0.1.0
```
Через ~15 минут: GitHub → **Releases** → `CSL-VPN 0.1.0` с файлами.
Ссылка вида `https://github.com/squids911/CSL-VPN/releases/latest` остаётся постоянной.

Версию можно задать и без тега: **Actions → Release → Run workflow** → ввести `0.1.0`.

## Что проверяется в CI до сборки

| Шаг | Что ловит |
|---|---|
| серверные тесты (110) | логика API, панели, IPAM |
| клиентские тесты (34) | работа против **живого** сервера, который CI поднимает сам |
| `check-ps1.py` | `.ps1` без BOM/CRLF, «умные кавычки», непарные скобки |
| `check-env-quoting.py` | пароли со спецсимволами в `server.env` (bash + systemd) |
| `bash -n` по всем `.sh` | синтаксис bash-скриптов |
| `check-wxs.py` | ссылки MSI на файлы, `ComponentRef`, KeyPath |
| `smoke_gui.py` | все окна GUI строятся (Tkinter-заглушки, без дисплея) |

Те же проверки локально:

```bash
make check-ps check-env check-wxs check-gui
```

## Зависимости Windows-сборки

`scripts/build-client-windows.ps1` читает `packaging/windows/deps.json`:

* **WireGuard for Windows** (MSI) — нужен только для протокола WireGuard;
* **SoftEther VPN Client** (zip) — для SSTP / OpenVPN / SE-UDP / L2TP-хаба;
* нативный **L2TP/IPsec** — зависимостей нет, штатный стек Windows.

Файлы скачиваются в `packaging/windows/redist/` и кэшируются между запусками
(в git не попадают). Сборка не падает, если что-то не скачалось: клиент всё равно
соберётся, а в GUI останется кнопка «Установить» для WireGuard.

## Если сборка упала

| Симптом | Причина и лечение |
|---|---|
| `ISCC.exe` не найден | choco ставит Inno Setup в `Common Files` — скрипт ищет и там; проверьте шаг «Установить Inno Setup» |
| `wix: command not found` | шаг `dotnet tool install --global wix` не выполнился; MSI тогда не собирается, но Setup.exe будет |
| `CSL-VPN.exe подозрительно маленький` | PyInstaller упал — смотрите его вывод выше в логе |
| `нет каталога dist` | упал `build-client-windows.ps1`, лог в том же шаге |
| клиентские тесты: 11 ошибок | не поднялся сервер — шаг «Поднять стенд» печатает лог uvicorn |
| MSI ссылается на несуществующий файл | `python3 scripts/check-wxs.py` локально покажет, что именно |

## Ограничения

* Сборка Windows идёт на `windows-latest` (Windows Server 2022, x64) — MSI под
  Windows 10/11/Server 2016+ ставится, но сам установщик **не подписан**:
  SmartScreen покажет «Неизвестный издатель». Для подписи нужен сертификат
  (EV/OV) и `signtool` — добавляется отдельным шагом, когда будет сертификат.
* `.deb` собирается как `amd64`; для arm64 нужен отдельный запуск
  (`dpkg-deb --build` с `Architecture: arm64`) — задел на будущее.
* Android-клиент — не приложение, а параметры (QR + L2TP/IPsec PSK), поэтому
  отдельной сборки нет.
