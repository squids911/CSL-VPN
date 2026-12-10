# Свой git на сервере: Gitea + Gitea Actions

Всё стоит на том же узле `srv-vpn` (37.17.55.196) и доступно через уже
открытый порт 8080:

| Что | Адрес | Кто обслуживает |
|---|---|---|
| панель и API продукта | `https://v.csl.by/` (локально `:8081`) | uvicorn `cslvpn-server` |
| свой git | `https://v.csl.by/git/` (локально `:3001`) | Gitea 1.27.3 |
| раздача сборок | `https://v.csl.by/download/...` | тот же продукт |
| раннер сборки | `gitea-runner.service` → `/opt/cslvpn-build/runner` | act_runner 0.3.0 |

Порт 8080 теперь слушает **nginx** и разводит трафик по путям: `/git/` → Gitea,
всё остальное → продукт. Новый порт не понадобился — 8080 уже был открыт в
ufw и проброшен снаружи.

## Что заменяет GitHub

* репозиторий `csladmin/CSL-VPN` (приватный), ветки `feature/windows-service`,
  `main`, теги `v0.3.2`, `v0.3.4`;
* Gitea Actions: `.gitea/workflows/build-client.yml` — сборка установщика под
  Wine на своём раннере, с выкладкой в «Сборки клиента»;
* вход: пользователь `csladmin` (админ). Пароль хранится на сервере в
  `/root/.gitea-csladmin-password`, токен API — `/root/.gitea-token`.
  Пароль смените при первом входе через UI.

## Устройство

```
                      ┌──────────── nginx :8080 ─────────────┐
Интернет ──▶ openresty ─▶│ /git/  → 127.0.0.1:3001 (Gitea)      │
(v.csl.by)              │ /      → 127.0.0.1:8081 (uvicorn)   │
                        └─────────────────────────────────────┘
                                       │
                          gitea-runner (act_runner, host-режим)
                                       │  bash scripts/build-client-wine.sh
                                       ▼
                    /opt/cslvpn-build/wine (Python 3.12 + PyInstaller + Inno)
                                       │
                                       ▼
              /var/lib/cslvpn/downloads → /download/latest/windows-setup
```

Файлы:

| Путь | Что |
|---|---|
| `/usr/local/bin/gitea` | бинарник Gitea 1.27.3 |
| `/etc/gitea/app.ini` | конфиг (владелец `gitea`, 0640) |
| `/var/lib/gitea` | данные, репозитории, логи Gitea |
| `/etc/nginx/sites-available/cslvpn-router` | разводка по путям |
| `/etc/systemd/system/cslvpn-server.service.d/port.conf` | uvicorn на 8081 |
| `/opt/cslvpn-build/runner` | act_runner + `.runner` + рабочие каталоги |
| `/opt/cslvpn-build/CSL-VPN` | клон репозитория для локальной сборки |

Ограничения памяти в юнитах: `gitea.service` — `MemoryMax=900M`,
`gitea-runner.service` — `MemoryMax=2200M`, чтобы сборка не выела память у
панели.

## Запустить сборку установщика

Кнопкой: `https://v.csl.by/git/csladmin/CSL-VPN/actions` → «Установщик (свой git)»
→ Run workflow → `publish` = true.

Через API на сервере:

```bash
PW=$(cat /root/.gitea-csladmin-password)
curl -X POST -u "csladmin:$PW" -H "Content-Type: application/json" \
  -d '{"ref":"feature/windows-service","inputs":{"publish":"true"}}' \
  http://127.0.0.1:3001/api/v1/repos/csladmin/CSL-VPN/actions/workflows/build-client.yml/dispatches
```

Раннер выполняет `bash scripts/build-client-wine.sh`: проверка WireGuard по
SHA-256, GUI `--onefile`, служба `--onedir`, helper `--onefile`, Setup.exe через
Inno Setup, затем `scripts/publish-client-build.sh` — выкладка в каталог выгрузки
со сверкой SHA-256 скачанного обратно файла. Сборка занимает ~5 минут.

`publish=false` — только собрать, без выкладки (проверка).

## Отправить код в свой git

```bash
git remote add gitea https://csladmin@v.csl.by/git/csladmin/CSL-VPN.git
git push gitea feature/windows-service        # пароль — из /root/.gitea-csladmin-password
```

По SSH выкладка не работает: Gitea слушает HTTP на 3001 за nginx, а SSH-порт
узла 55777 отдан root. HTTP + пароль (или токен в URL) — рабочий путь.

## Что проверить после изменений

```bash
systemctl is-active cslvpn-server gitea nginx gitea-runner
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8081/install      # продукт напрямую
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/install      # через nginx
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/git/         # git через nginx
journalctl -u gitea-runner -n 50 --no-pager
```

## Откат

Полный откат своего git (продукт остаётся работать):

```bash
systemctl disable --now gitea-runner gitea
rm -f /etc/systemd/system/gitea-runner.service /etc/systemd/system/gitea.service
# nginx: убрать только /git/ — либо вернуть прямой порт продукту
rm -f /etc/nginx/sites-enabled/cslvpn-router
# продукт обратно на 8080
rm -f /etc/systemd/system/cslvpn-server.service.d/port.conf
systemctl daemon-reload && systemctl restart cslvpn-server
systemctl disable --now nginx
rm -rf /var/lib/gitea /etc/gitea /opt/cslvpn-build/runner
```

Точечно: если сломается только Gitea — `systemctl stop gitea`, продукт
продолжает работать через nginx (`/git/` вернёт 502, остальное — 200).

## Проверено на живом узле (10.12.2026)

| Шаг | Результат |
|---|---|
| Gitea 1.27.3 за nginx (`/git/`) | 200, ассеты отдаются, вход `csladmin` |
| миграция репозитория | ветки `feature/windows-service`, `main`, теги `v0.3.2`, `v0.3.4` |
| раннер `srv-vpn-runner` (act_runner 0.3.0, host-режим) | `online`, job'ы доходят |
| сборка в Gitea Actions | **0.3.5**: `Job succeeded`, ~3.5 мин |
| выкладка из job'а | `CSL-VPN-Setup-0.3.5.exe` → `/var/lib/cslvpn/downloads`, `http=200` |
| постоянная ссылка после job'а | `https://v.csl.by/download/latest/windows-setup` → 0.3.5, SHA-256 совпал |
| страница `/install` | показывает `v0.3.5` |

## Ограничения

* **Сборка Windows-бинарника на Linux.** Подпись кода не применяется,
  установка проверена под Wine, а не на чистой Windows. Для скриптов
  `windows-latest`-раннера (node24-экшены, MSI-сборка) свой раннер не годится:
  act_runner 0.3.0 понимает `composite`/`node20`, и Windows-команд нет.
* **GitHub остаётся** источником правды для старого CI и релизов: `.github/`
  никуда не делся, push идёт в оба места (или в свой git, если GitHub
  недоступен).
* Gitea Actions не поддерживает `secrets` в том же виде, что GitHub; для сборки
  они и не нужны — Wine-префикс лежит на узле.
* Порты 3001, 8081 и 8090 (nginx) слушают только локально/через 8080;
  снаружи открыт один порт 8080.
