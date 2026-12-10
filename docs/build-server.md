# Сборка установщика на сервере (Linux, Wine)

Запасной путь на случай, когда Windows-машины или CI нет: установщик собирается
на самом сервере CSL-VPN тем же набором шагов, что и `scripts/build-client-windows.ps1`
на Windows. Основной путь остаётся Windows/CI; этот файл — про сервер.

> **Зачем это появилось.** С 10.12.2026 GitHub Actions в репозитории не запускает
> задания: любой workflow (включая минимальный `echo`) падает за ~2 секунды без
> шагов, раннер `YA-PC-HOME` при этом `online` и не занят. Логи заданий не
> создаются. Пока это не починено, установщик собирается здесь.

## Что установлено на сервере

| Компонент | Где | Версия |
|---|---|---|
| Wine | `apt` из Ubuntu 26.04 | 10.0 |
| Windows Python | `/opt/cslvpn-build/wine/drive_c/Python312/python.exe` | 3.12.8 |
| PyInstaller | тот же Python (`-m PyInstaller`) | 6.22.3 |
| PySide6-Essentials | тот же Python | **6.8.3** (см. ниже) |
| Inno Setup | `/opt/cslvpn-build/wine/drive_c/Inno/ISCC.exe` | 6.7.4 |
| .NET Runtime | `C:\Program Files\dotnet` (для справки; pwsh под Wine не работает) | 8.0.11 |
| Xvfb, innoextract, imagemagick | `/usr/bin` | из `apt` |

Клон репозитория для сборки: `/opt/cslvpn-build/CSL-VPN`
(обновляется копированием архива, потому что origin приватный, а на сервере
нет GitHub-токена — см. «Обновить код»).

### Почему PySide6 именно 6.8.3

PySide6-Essentials 6.12 собирает Qt6Core.dll, которая на Wine падает с
`ImportError: DLL load failed while importing QtCore` (не находится `icuuc.dll`).
С 6.8.3 тот же импорт работает: `QtCore OK 6.8.3`. Не обновляйте PySide6 в
префиксе без повторной проверки:

```bash
xvfb-run -a wine64 "C:\\Python312\\python.exe" -c "import PySide6.QtCore as q; print(q.qVersion())"
```

### PowerShell под Wine не работает

`pwsh.exe` 7.4.6 в этом префиксе запускается, загружает сборки, но не выполняет
команды и не возвращает код выхода (stderr пустой). Поэтому на Linux сборку
выполняет bash-скрипт `scripts/build-client-wine.sh`, повторяющий шаги ps1-скрипта.
ps1 остаётся единственным для Windows и CI.

## Собрать и выложить

```bash
# обновить код (см. ниже), затем:
SKIP_PUBLISH=1 bash /opt/cslvpn-build/CSL-VPN/scripts/build-client-wine.sh   # только сборка
bash /opt/cslvpn-build/CSL-VPN/scripts/build-client-wine.sh                   # сборка + выкладка

# или одной командой с проверками и выкладкой:
bash /opt/cslvpn-build/CSL-VPN/scripts/build-on-server.sh feature/windows-service
```

Что делает `build-client-wine.sh`:

1. берёт версию из `scripts/bump-version.py --print`;
2. скачивает WireGuard MSI (если нет) и сверяет SHA-256 с `packaging/windows/deps.json`;
3. собирает GUI `--onefile` → `packaging/windows/CSL-VPN.exe`;
4. собирает службу **`--onedir`** → `packaging/windows/CSL-VPN-Service/`
   (режим `--onefile` ломает SCM: события 7039/7023) и проверяет, что файлов ≥ 5;
5. собирает helper `--onefile` для проверок до изменения файлов;
6. собирает `CSL-VPN-Setup-<версия>.exe` через Inno Setup;
7. печатает размер и SHA-256.

Выкладка — `scripts/publish-client-build.sh`: файл попадает в
`/var/lib/cslvpn/downloads`, права `root:cslvpn 0644`, пишется
`SHA256-<файл>.txt`, затем **скачивается обратно и сверяется по SHA-256**,
проверяются коды 200 у прямой и постоянной ссылок.

## Проверить результат (без Windows)

```bash
# установка в отдельный префикс — как на чистой машине
export WINEPREFIX=/opt/cslvpn-build/wine
cd /tmp && xvfb-run -a wine64 \
  /opt/cslvpn-build/CSL-VPN/packaging/windows/dist/CSL-VPN-Setup-0.3.4.exe \
  /VERYSILENT /SUPPRESSMSGBOXES /NORESTART "/TASKS=desktopicon"
ls "/opt/cslvpn-build/wine/drive_c/Program Files/CSL-VPN"

# запуск GUI и снимок окна
Xvfb :77 -screen 0 1200x900x24 & export DISPLAY=:77
wine64 "C:\\Program Files\\CSL-VPN\\CSL-VPN.exe" &
sleep 40 && import -window root /tmp/gui.png
```

Снимок окна должен показать сеть из панели (например `Test · 10.93.0.0/24`),
сервер `https://v.csl.by` и версию в статус-строке.

## Обновить код в клоне

Origin приватный, токена на сервере нет. Обновление — архивом с вашего ПК:

```bash
# локально
git clone --depth 1 -b feature/windows-service \
  "https://x-access-token:<токен>@github.com/squids911/CSL-VPN.git" /tmp/cslrepo
tar -czf /tmp/cslrepo.tgz -C /tmp cslrepo
scp -P 55777 /tmp/cslrepo.tgz root@37.17.55.196:/tmp/

# на сервере
rm -rf /tmp/cslrepo /opt/cslvpn-build/CSL-VPN
tar -xzf /tmp/cslrepo.tgz -C /tmp && mv /tmp/cslrepo /opt/cslvpn-build/CSL-VPN
chmod +x /opt/cslvpn-build/CSL-VPN/scripts/*.sh
git config --global --add safe.directory /opt/cslvpn-build/CSL-VPN
```

Когда появится свой git (Gitea на этом же узле) — `git fetch` заменит архив.

## Откат

Всё, что скрипт добавляет на узел, лежит в `/opt/cslvpn-build` и не связано с
продуктом. Откат — удалить каталог и, при желании, пакеты:

```bash
systemctl is-active cslvpn-server        # продукт должен остаться active
rm -rf /opt/cslvpn-build /var/log/cslvpn-build.log
apt-get remove --purge -y wine64 wine winbind xvfb innoextract imagemagick
```

Выложенные файлы в `/var/lib/cslvpn/downloads` остаются — они раздаются
панелью; удалить конкретную сборку: `rm /var/lib/cslvpn/downloads/CSL-VPN-Setup-<версия>.exe`.

## Ограничения этого пути

* подпись кода не применяется — SmartScreen покажет предупреждение;
* установка проверяется под Wine, а не на чистой Windows 10/11;
* сборка идёт на том же узле, что раздаёт панель: при нехватке памяти
  PyInstaller может уронить соседей. Запускайте сборку с ограничением:
  `systemd-run --scope -p MemoryMax=2G -p CPUQuota=200% bash scripts/build-client-wine.sh`;
* Wine 10 + Qt — не официальная комбинация: смена версии PySide6 или Qt требует
  повторной проверки запуска GUI.
