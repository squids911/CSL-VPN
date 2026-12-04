# Сборка в GitHub Actions

Клиенты собираются **не на вашем ПК**, а в GitHub Actions — по кнопке или автоматически.

## Что где собирается

| Workflow | Когда | Что на выходе |
|---|---|---|
| **CI** (`.github/workflows/ci.yml`) | каждый `push` и pull request | тесты + артефакты сборки Windows и Linux |
| **Release** (`.github/workflows/release.yml`) | тег `v*` или ручной запуск | файлы, прикреплённые к GitHub Release |

> **Важно про ветки.** GitHub запускает workflow только если файл `.github/workflows/*.yml`
> есть в **той ветке, куда идёт push**. Рабочая ветка `arena/4ce070d3-csl-vpn`
> содержит `ci.yml`, поэтому CI на ней работает. `release.yml` появится в списке
> Actions только после слияния ветки в `main` (или пушем по `main`); до слияния
> релиз собирается кнопкой **Actions → CI → Run workflow** — установщики лежат
> в Artifacts.

Артефакты CI (вкладка **Actions → нужный запуск → Artifacts**):

* `cslvpn-windows-client` — `CSL-VPN-Setup-<версия>.exe` (Inno Setup),
  `CSL-VPN-Client-<версия>-x64.msi` (WiX), `CSL-VPN.exe` (портативный);
* `cslvpn-linux-packages` — `cslvpn-client_<версия>_amd64.deb`, `cslvpn-client-<версия>-*.rpm`.

## Как получить установщик Windows

**Вариант 1 — без тега (быстро):**
1. GitHub → **Actions** → **CI** → **Run workflow** (ветка `arena/4ce070d3-csl-vpn`).
2. Дождаться зелёного «Сборка Windows-клиента» (~10 минут).
3. Внизу страницы запуска — **Artifacts → cslvpn-windows-client**.

**Вариант 2 — релиз (постоянная ссылка):** после слияния ветки в `main`
```bash
git tag v0.1.0
git push origin v0.1.0
```
Через ~15 минут: GitHub → **Releases** → `CSL-VPN 0.1.0` с файлами.
Ссылка вида `https://github.com/squids911/CSL-VPN/releases/latest` остаётся постоянной.

Версию можно задать и без тега: **Actions → Release → Run workflow** → ввести `0.1.0`
(кнопка доступна, когда `release.yml` есть в ветке по умолчанию — см. врезку выше).

## Как файлы попадают на сервер

Собранные установщики раздаёт сам сервер (`https://v.csl.by/install` и раздел
«Сборки клиента» в панели). Выгрузка одной командой — см. **`docs/upload-clients.md`**:

```bash
bash scripts/upload-client-artifacts.sh -H 37.17.55.196 -p 55777 -u root -k ~/.ssh/cslvpn \
  --branch arena/4ce070d3-csl-vpn --domain v.csl.by
```

Скрипт берёт последний зелёный запуск CI, скачивает артефакты, проверяет состав и
кладает их в `<CSLVPN_DATA>/downloads` (по умолчанию `/var/lib/cslvpn/downloads`),
затем проверяет раздачу через `curl`.

## Что проверяется в CI до сборки

| Шаг | Что ловит |
|---|---|
| серверные тесты (110) | логика API, панели, IPAM |
| клиентские тесты (37) | работа против **живого** сервера, который CI поднимает сам |
| `check-ps1.py` | `.ps1` без BOM/CRLF, «умные кавычки», непарные скобки |
| `check-env-quoting.py` | пароли со спецсимволами в `server.env` (bash + systemd) |
| `bash -n` по всем `.sh` | синтаксис bash-скриптов |
| `check-wxs.py` | ссылки MSI на файлы, `ComponentRef`, KeyPath, парность `<?if?>` |
| `make check-upload` | синтаксис и `--help` скрипта выгрузки на сервер |
| `smoke_gui.py` | все окна GUI строятся (Tkinter-заглушки, без дисплея) |

Те же проверки локально:

```bash
make check-ps check-env check-wxs check-gui
```

## Зависимости Windows-сборки

`scripts/build-client-windows.ps1` читает `packaging/windows/deps.json`:

* **WireGuard for Windows** (MSI) — нужен только для протокола WireGuard;
* **SoftEther VPN Client 4.44** (официальный `.exe` с GitHub Releases) — для
  SSTP / OpenVPN / SE-UDP / L2TP-хаба. Тихих ключей у установщика SoftEther нет
  (см. [SoftEtherVPN#195](https://github.com/SoftEtherVPN/SoftEtherVPN/issues/195)),
  поэтому в Setup.exe он запускается интерактивно, а в GUI клиента есть кнопка
  «Установить»;
* нативный **L2TP/IPsec** — зависимостей нет, штатный стек Windows.

Файлы скачиваются в `packaging/windows/redist/` и кэшируются между запусками
(в git не попадают). Сборка не падает, если что-то не скачалось: MSI ставит только клиент, а Setup.exe
соберутся без этого компонента (в `.wxs` состав задаётся `-d HasWireGuard=0/1`
и `-d HasSoftEther=0/1`), а в GUI останутся кнопки «Установить».

Состав последней удачной сборки печатается аннотациями check-run
(`gh api repos/<owner>/<repo>/check-runs/<id>/annotations`): размеры
`CSL-VPN.exe`, MSI и Setup.exe и наличие файлов в `redist/`. Это единственный
способ увидеть подробности: **логи job'ов через API в этом репозитории не
отдаются** (блоб-хранилище GitHub отвечает `EOF`), поэтому и в шагах сборки
хвост лога дублируется аннотациями `::error::`.

## Если сборка упала

| Симптом | Причина и лечение |
|---|---|
| `ISCC.exe` не найден | choco ставит Inno Setup в `Common Files` — скрипт ищет и там; проверьте шаг «Установить Inno Setup» |
| `WIX7015: must accept the Open Source Maintenance Fee` | поставилась WiX v6/v7; в workflow версия зафиксирована `--version 5.0.2` — не убирайте её |
| `WIX0103: Cannot find the File file` | у `wix build` нет `-bindpath packaging/windows` (относительные `Source` ищутся от текущего каталога) — в `build-client-windows.ps1` он передаётся |
| `wix: command not found` | шаг `dotnet tool install --global wix --version 5.0.2` не выполнился; MSI тогда не собирается, но Setup.exe будет |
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
