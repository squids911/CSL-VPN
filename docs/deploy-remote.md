# Удалённое развёртывание CSL-VPN

Два сценария, оба запускаются **с вашего ПК в PowerShell**:

```
Ваш ПК (Windows)  ──SSH(22)──▶  Ubuntu 26.04 (v.csl.by)  ──▶ WireGuard / SoftEther / L2TP
```

## 0. Что нужно от вас (одно сообщение)

| Параметр | Пример | Зачем |
|---|---|---|
| `IP` или `домен` сервера | `185.10.20.30` | SSH-подключение |
| `порт SSH` | `22` | если нестандартный |
| `пользователь` | `root` или `ubuntu` + sudo | установка |
| `способ входа` | пароль **или** публичный ключ | ключ предпочтительнее |
| `домен сервиса` | `v.csl.by` | панель, endpoint клиентов, TLS |
| `e-mail` | `admin@csl.by` | Let's Encrypt |
| DNS | A-запись `v.csl.by` → IP сервера | **заведена** |
| TLS | Nginx Proxy Manager | сертификат Let's Encrypt выдаётся там, на узле nginx/certbot не нужны |

Пароль в переписке присылать не нужно: скрипт запросит его интерактивно,
либо вы один раз ставите SSH-ключ (см. ниже). **Никогда не передавайте пароль в чат.**

> **Быстрый путь через обычный SSH-терминал** (без PowerShell-скриптов):
> залить архив и запустить установщик — §5 «Ручной запуск по SSH».
> Это ваш собственный приватный репозиторий, поэтому на сервере понадобится deploy key
> (один раз) или токен — см. §5.1–5.2. Совсем без токенов — архив с ПК (§5.3).

## 0.1. Агент для ПК (PowerShell) — установка и отладка клиента

```powershell
# диагностика «одним файлом» (секретов не содержит, можно присылать в чат)
.\scripts\Get-CslVpnDiagnostics.ps1 -Server https://v.csl.by

# установка/настройка клиента на этом ПК: выбор сети, мастер-пароль, профили, туннель
.\scripts\Start-CslVpnAgent.ps1 -Server https://v.csl.by
.\scripts\Start-CslVpnAgent.ps1 -Server https://v.csl.by -Network ofis-minsk -Protocol wireguard
```

`Start-CslVpnAgent.ps1` запрашивает мастер-пароль через `SecureString`, не пишет его на диск,
сохраняет профили в `%ProgramData%\CSL-VPN` и (при правах администратора) поднимает службу
туннеля WireGuard. В конце печатает диагностику — её можно скопировать в чат.

## 0.2. Принятая схема TLS: Nginx Proxy Manager

```
Браузер/клиент ──HTTPS 443──▶ Nginx Proxy Manager (v.csl.by, Let's Encrypt)
                                   │ HTTP 8080
                                   ▼
                             cslvpn-server (узел)  ──▶ WireGuard / SoftEther / L2TP
```

NPM стоит на **отдельном сервере** и уже настроен; на VPN-узле nginx/certbot нет вообще.

В NPM — один **Proxy Host**: `v.csl.by` → `http` → `<IP VPN-узла>:8080`,
✅ Websockets, ✅ Block Common Exploits, SSL → сертификат + Force SSL.
На узле панель слушает `0.0.0.0:8080`, `CSLVPN_TRUSTED_HOSTS=*`, а uvicorn запускается
с `--forwarded-allow-ips=*` (прокси приходит с другого IP, не с 127.0.0.1).

⚠️ `CSLVPN_COOKIE_SECURE=1` требует именно **HTTPS** в браузере. Если вы откроете
`http://<IP узла>:8080` напрямую для проверки, вход не сработает — смотрите панель через
домен `https://v.csl.by` или временно поставьте `CSLVPN_COOKIE_SECURE=0`.
Скрипты развёртывания вызывают `install-server.sh --no-certbot`: nginx и certbot на узле
не устанавливаются. SSTP по умолчанию `4443/tcp` (443 занят NPM); в панели протокол
можно включить/выключить, а порт меняется через `CSLVPN_SSTP_PORT` при установке.

## 0.6. Чтобы не вводить пароли несколько раз

Одна команда: ключ SSH ставится один раз, дальше всё без пароля, пароль панели —
тот, что вы задали:

```powershell
.\scripts\Bootstrap-CslVpn.ps1 -Server 37.17.55.196 -Port 55777 -Domain v.csl.by -Email admin@csl.by
# свой пароль панели:
.\scripts\Bootstrap-CslVpn.ps1 -Server 37.17.55.196 -Port 55777 -AdminPassword "МойПароль8"
```

Что происходит: создаётся `~\.ssh\cslvpn_ed25519` → **один** запрос пароля SSH для
копирования ключа → `Deploy-CslVpn.ps1` идёт уже по ключу (scp/ssh без пароля) →
пароль администратора панели ставится в `server.env` и в хеш БД (по stdin, не в
командной строке) и печатается в конце.

Пароль в панели вводится только при входе, а браузер может его запомнить:

| Где | Как не вводить каждый раз |
|---|---|
| Вход в панель | менеджер паролей браузера (Chrome/Edge предложат сохранить) |
| Панель по HTTPS за NPM | включить **Force SSL** — тогда работает автозаполнение по домену |
| Клиент на ПК | `Start-CslVpnAgent.ps1` спрашивает мастер-пароль **сети** один раз, профили сохраняются |
| SSH к серверу | ключ из `Bootstrap-CslVpn.ps1` (или `-IdentityFile`), пароль больше не нужен |

## 0.5. Что делает Deploy-CslVpn.ps1 (и почему 2 запроса пароля)

```
1) tar.exe → %TEMP%\cslvpn-src.tgz + %TEMP%\cslvpn-deploy.sh
2) scp оба файла → /tmp/                    ← запрос пароля SSH №1
3) ssh 'sudo bash /tmp/cslvpn-deploy.sh …'  ← запрос пароля SSH №2
   python3 (если нет) → распаковка в /opt/cslvpn → install-server.sh → проверки
```

Передача намеренно «тупая»: **никаких многострочных команд и никакого stdin**.
Windows PowerShell 5.1 портит и то, и другое (в консоли видно `: invalid option name`,
`pefail`) — скрипт и архив копируются через `scp`, а запуск это одна короткая строка.

Один запрос пароля — с ключом:

```powershell
ssh-keygen -t ed25519 -f $env:USERPROFILE\.ssh\cslvpn_ed25519
type $env:USERPROFILE\.ssh\cslvpn_ed25519.pub | ssh -p 55777 root@37.17.55.196 "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"
.\scripts\Deploy-CslVpn.ps1 -Server 37.17.55.196 -Port 55777 -IdentityFile ~\.ssh\cslvpn_ed25519
```

Повторный запуск безопасен (идемпотентно): код перезаливается, сервис перезапускается.
Если установка прервалась — **просто запустите скрипт снова**.

## 0.4. Где запускать скрипт (важно)

Скрипт должен запускаться **из распакованной папки проекта**, где рядом лежат `server/`
и `scripts/`:

```
CSL-VPN\
  server\cslvpn\main.py
  scripts\install-server.sh
  scripts\Deploy-CslVpn.ps1
```

Проверка: `Test-Path .\server\cslvpn\main.py` → `True`.

Исходники **заливаются с ПК по scp** (репозиторий приватный — git на сервере не нужен).
Если папки `server\` нет, скрипт честно скажет: «Не найден корень проекта» — значит
скачан только один файл `.ps1`, нужно распаковать архив целиком:

```powershell
# вариант через Git (если git установлен)
git clone -b arena/4ce070d3-csl-vpn https://github.com/squids911/CSL-VPN.git
cd CSL-VPN
.\scripts\Deploy-CslVpn.ps1 -Server 37.17.55.196 -Port 55777 -Domain v.csl.by -Email admin@csl.by
```

Скрипт умеет запускаться и из корня (`CSL-VPN\Deploy-CslVpn.ps1`) — корень проекта
ищется автоматически вверх по дереву каталогов.

## 0.2b. Краказябры в выводе (`╨Я╤А╨╛╨▓╨╡╤А╨║╨░`) — кодировка консоли

Симптом:

```
╨Я╤А╨╛╨▓╨╡╤А╨║╨░ ╨┐╤А╨╕╨╗╨╛╨╢╨╡╨╜╨╕╤П (import cslvpn.main ╨╛╤В ╨┐╨╛╨╗╤М╨╖╨╛╨▓╨░╤В╨╡╨╗╤П cslvpn)
```

Это **не сбой установки** — так Windows PowerShell 5.1 показывает UTF-8 текст,
прочитанный как cp866/cp1251. Сервер отдаёт UTF-8, а `ssh.exe` пишет байты в
консоль, которую PowerShell декодирует по текущей кодовой странице (обычно 866).

Исправлено в скриптах (версия от 2026-12-03): каждый `*.ps1` в начале выставляет
`[Console]::OutputEncoding`/`$OutputEncoding` в UTF-8 без BOM и делает `chcp 65001`,
а удалённая команда запускается с `LC_ALL=C.UTF-8` — вывод одинаковый при любой локали
сервера.

Точка приложения фикса — обе стороны:

* `*.ps1` при старте ставят UTF-8 в консоли (приватная копия консоли, глобальные
  настройки Windows не меняются);
* bash-скрипты (`install-server.sh`, `cslvpn-diagnose.sh`, `cslvpn-l2tp-setup.sh`,
  `reset-admin-password.sh`) выставляют `LC_ALL=C.UTF-8`, если такая локаль есть,
  а установка запускается через `export LC_ALL=C.UTF-8` — вывод одинаковый на
  сервере с `POSIX`-локалью и на русской Ubuntu.

Разово в текущей сессии PowerShell (если правите вручную или старый скрипт):

```powershell
chcp 65001
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
```

Ещё варианты:

| Что | Команда / настройка |
|---|---|
| PowerShell 7 (`pwsh`) | UTF-8 по умолчанию, кракозябр нет |
| Профиль PowerShell | добавить три строки выше в `$PROFILE` |
| Читать журнал на сервере | `ssh … "LC_ALL=C.UTF-8 journalctl -u cslvpn-server -n 40"` |
| Терминал Windows | «Параметры → Дополнительно → Язык и регион» → «Бета: использовать Юникод UTF-8» (осторожно: влияет на старые программы) |

Важно: **файлы** `.ps1` кодировку не теряют — они лежат в UTF-8 с BOM (иначе
PowerShell 5.1 падал бы с «Непредвиденная лексема», см. §0.3), BOM сохраняет
`.gitattributes`. Проверка: `python3 scripts/check-ps1.py`.

## 0.3. Если PowerShell выдаёт «Непредвиденная лексема»

Признак: в тексте ошибки видно мусор вида `РЎС‚СЂР°РЅРёС†Р°`, `в†’`, `РџР°РЅРµР»СЊ`.
Причина — файл `.ps1` сохранён **без UTF-8 BOM**: Windows PowerShell 5.1 читает его как ANSI,
байты кириллицы превращаются в `‘ ’ “ ”` и рвут строку.

Лечение (любое):

* взять свежую версию из репозитория — в ней BOM уже стоит, а `.gitattributes` его сохраняет;
* `Deploy-CslVpn.ps1` и `Connect-CslServer.ps1` умеют чинить себя сами: при первом запуске
  они добавляют BOM и перезапускаются (появится строка «Файл был без UTF-8 BOM - кодировка исправлена»).

Проверка перед запуском без Windows: `make check-ps` (или `python3 scripts/check-ps1.py`) —
проверяет BOM, «умные» кавычки, парность строк и скобок во всех `scripts/*.ps1`.

## 0.6b. «Имя ".\scripts\Bootstrap-CslVpn.ps1" не распознано» — что это значит

`CommandNotFoundException` — это **не** ошибка скрипта: PowerShell не нашёл файл по
указанному пути. Скрипт лежит в ветке `arena/4ce070d3-csl-vpn`, а `main` — пустая
заготовка с одним `README.md`, поэтому после `git pull` в ветке `main` папки `scripts\`
просто нет.

Проверка в текущей папке:

```powershell
Test-Path .\scripts\Bootstrap-CslVpn.ps1   # False → вы не в той папке/ветке
git rev-parse --abbrev-ref HEAD            # должно быть arena/4ce070d3-csl-vpn
```

Лечение — перейти в папку проекта и на нужную ветку:

```powershell
cd E:\!Github\CSL-VPN-repo
git fetch origin
git checkout arena/4ce070d3-csl-vpn
git pull
Test-Path .\scripts\Bootstrap-CslVpn.ps1   # True
.\scripts\Bootstrap-CslVpn.ps1 -Server 37.17.55.196 -Port 55777 -AdminPassword "Ex4mple*(+"
```

Если папка называется иначе (`CSL-VPN` вместо `CSL-VPN-repo`) — сначала `cd` в неё;
подсказка: `Get-ChildItem -Recurse -Filter Bootstrap-CslVpn.ps1` (искать от `E:\!Github`).
Запускать можно и по полному пути, но **только** из корня проекта либо из `scripts\`
(скрипт сам ищет корень вверх по дереву).

## 0.6c. `Permission denied (publickey,password)` **сразу**, без запроса пароля

Симптом: скрипт создал ключ, тут же выдал

```
ssh.exe : root@37.17.55.196: Permission denied (publickey,password).
+ FullyQualifiedErrorId : NativeCommandError
```

Почему: это проверка `BatchMode=yes` (есть ли уже ключ на сервере) — она **обязана**
упасть, когда ключа ещё нет. Но `$ErrorActionPreference = "Stop"` в Windows PowerShell 5.1
превращает любой stderr от `ssh.exe` в фатальную ошибку, поэтому скрипт умирал раньше,
чем доходил до запроса пароля. **В версии от 2026-12-03 это исправлено** (`Invoke-Native`
перехватывает stderr, код возврата читается из `$LASTEXITCODE`).

Если вы всё же видите такое сообщение как **последнее** (после «Сейчас будет ОДИН запрос
пароля SSH»), значит пароль не подошёл или вход по паролю для root запрещён. Проверьте:

```powershell
ssh -p 55777 root@37.17.55.196            # спрашивает пароль? вход проходит?
```

```bash
# на сервере (консоль хостера)
grep -E 'PermitRootLogin|PasswordAuthentication|PubkeyAuthentication' /etc/ssh/sshd_config
ls -ld /root /root/.ssh; tail -3 /root/.ssh/authorized_keys
```
Нужно: `PermitRootLogin yes` (или `prohibit-password` — тогда пароль не пустит, только ключ),
`PasswordAuthentication yes`, `PubkeyAuthentication yes`. После правки — `systemctl reload ssh`.

Обходной путь, если возиться с ключом не хочется (два запроса пароля, зато сразу):

```powershell
.\scripts\Deploy-CslVpn.ps1 -Server 37.17.55.196 -Port 55777 -Domain v.csl.by -Email admin@csl.by
```

Ещё две вещи, которые скрипт теперь проверяет сам:

* ключ создан **без** парольной фразы (иначе `ssh -i` спрашивал бы фразу каждый раз) —
  проверка `ssh-keygen -y -P "" -f <ключ>`; если фраза есть, скрипт попросит удалить ключ
  или указать другой `-KeyPath`;
* ключ добавляется в `authorized_keys` **без дубля** (`grep -qxF … || echo …`), права
  `700`/`600` выставляются автоматически.

## 1. Вариант «уже есть SSH-доступ» (рекомендуется)

Если SSH слушает нестандартный порт (например `55777`), указывайте его явно:
`-Port 55777` у `Deploy-CslVpn.ps1`, `-p 55777` у обычного `ssh`.

```powershell
# 1) однократно: ключ вместо пароля
ssh-keygen -t ed25519 -f $env:USERPROFILE\.ssh\cslvpn_ed25519
type $env:USERPROFILE\.ssh\cslvpn_ed25519.pub | ssh root@185.10.20.30 "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"

# 2) развёртывание
cd CSL-VPN\scripts
.\Deploy-CslVpn.ps1 -Server 185.10.20.30 -Domain v.csl.by -Email admin@csl.by `
    -IdentityFile ~\.ssh\cslvpn_ed25519
```

Скрипт: проверит ОС → поставит git/python → склонирует репозиторий в `/opt/cslvpn`
→ запустит `install-server.sh` (nginx, certbot, WireGuard, SoftEther, L2TP/IPsec, systemd, ufw)
→ покажет пароль администратора и проверит `/api/v1/health`.

Без ключа (`-IdentityFile` не указан) OpenSSH спросит пароль в консоли — он не сохраняется.

## 2. Вариант «свежий сервер, только IP и пароль root»

```powershell
.\Deploy-CslVpn.ps1 -Server 185.10.20.30 -Domain v.csl.by -Email admin@csl.by
```

Тот же сценарий, пароль запрашивается при подключении. Для самоподписанного стенда без DNS:
`-SkipTls` (панель будет по `http://IP:8080`, только для тестов).

## 3. Повседневные операции

```powershell
# статус и туннели
.\Connect-CslServer.ps1 -Server v.csl.by -Command "systemctl status cslvpn-server --no-pager; wg show; ipsec statusall"

# обновление кода
.\Connect-CslServer.ps1 -Server v.csl.by -Deploy -Domain v.csl.by -Email admin@csl.by

# журнал приложения
.\Connect-CslServer.ps1 -Server v.csl.by -Command "journalctl -u cslvpn-server -n 100 --no-pager"

# перезапуск и проверка
.\Connect-CslServer.ps1 -Server v.csl.by -Command "systemctl restart cslvpn-server; sleep 2; curl -s http://127.0.0.1:8080/api/v1/health"
```

## 4. Что скрипты НЕ делают

* не сохраняют пароли и ключи в файлах репозитория;
* не отключают SELinux/AppArmor и файрвол — только добавляют нужные разрешения (ufw);
* не трогают чужие конфиги nginx/ipsec/xl2tpd — добавляют `include`-директивы с пометкой
  `cslvpn managed`, перед изменением делают `.bak`.

## 5. Ручной запуск по SSH (без PowerShell)

Репозиторий — **ваш** (`squids911/CSL-VPN`, приватный), поэтому на сервере нужна
аутентификация. Три варианта, от самого удобного.

### 5.1. Deploy key — один раз и навсегда (рекомендуется)

На сервере:

```bash
ssh-keygen -t ed25519 -N "" -f /root/.ssh/cslvpn_deploy -C cslvpn@$(hostname)
cat /root/.ssh/cslvpn_deploy.pub
```

GitHub → ваш репозиторий → **Settings → Deploy keys → Add deploy key** → вставить ключ,
доступ только на чтение (`Allow write access` не нужен).

```bash
# порт 22 иногда закрыт у хостера — тогда через 443:
GIT_SSH_COMMAND='ssh -i /root/.ssh/cslvpn_deploy -o IdentitiesOnly=yes' \
git clone --depth 1 -b arena/4ce070d3-csl-vpn git@github.com:squids911/CSL-VPN.git /opt/cslvpn
# если 22 недоступен:
GIT_SSH_COMMAND='ssh -i /root/.ssh/cslvpn_deploy -o IdentitiesOnly=yes -p 443' \
git clone --depth 1 -b arena/4ce070d3-csl-vpn ssh://git@ssh.github.com:443/squids911/CSL-VPN.git /opt/cslvpn
```

Дальше обновления — `git -C /opt/cslvpn pull` без паролей.

### 5.2. Токен (если deploy key не хочется)

```bash
read -rsp 'GitHub token: ' GH_TOKEN; echo            # токен не попадает в историю
sudo GIT_ASKPASS=/bin/true git -c credential.helper= clone --depth 1 \
     -b arena/4ce070d3-csl-vpn \
     "https://x-access-token:$GH_TOKEN@github.com/squids911/CSL-VPN.git" /opt/cslvpn
unset GH_TOKEN
```

Токен нужен со scope **repo** (Settings → Developer settings → Personal access tokens).
После `clone` URL с токеном остаётся в `.git/config` — уберите его:

```bash
sudo git -C /opt/cslvpn remote set-url origin https://github.com/squids911/CSL-VPN.git
```

### 5.3. Архив с ПК (без токенов вообще)

```powershell
cd E:\!Github\CSL-VPN-repo
tar.exe -czf "$env:TEMP\cslvpn-src.tgz" --exclude=.git --exclude=node_modules `
        --exclude=__pycache__ --exclude=.venv .
scp -P 55777 "$env:TEMP\cslvpn-src.tgz" root@37.17.55.196:/tmp/
```

```bash
mkdir -p /opt/cslvpn && tar -xzf /tmp/cslvpn-src.tgz -C /opt/cslvpn && rm -f /tmp/cslvpn-src.tgz
```

### 5.3b. `/opt/cslvpn` уже существует — «destination path already exists»

Так бывает почти всегда: каталог остался от прошлой попытки, распаковки архива или
прерванной установки. Удалять его не нужно — есть три спокойных пути.

**А. Просто запустить установщик** — он сам «усыновит» каталог (git init + fetch +
checkout, посторонние файлы остаются):

```bash
cd /opt/cslvpn            # там уже лежит scripts/install-server.sh
bash scripts/install-server.sh --domain v.csl.by --no-certbot \
     --ssh-key /root/.ssh/cslvpn_deploy
```

**Б. Довести клонирование руками** (то же самое, но по шагам):

```bash
cd /opt/cslvpn
git init
git remote add origin git@github.com:squids911/CSL-VPN.git
GIT_SSH_COMMAND='ssh -i /root/.ssh/cslvpn_deploy -o IdentitiesOnly=yes' \
  git fetch --depth 1 origin arena/4ce070d3-csl-vpn
git checkout -f -B arena/4ce070d3-csl-vpn FETCH_HEAD
git log --oneline -1        # видно коммит → всё получилось
```

**В. Начать с чистого листа** (если в каталоге мусор и он не нужен):

```bash
cd /opt && mv cslvpn cslvpn.old.$(date +%s)     # не удаляем, а отодвигаем
GIT_SSH_COMMAND='ssh -i /root/.ssh/cslvpn_deploy -o IdentitiesOnly=yes' \
  git clone --depth 1 -b arena/4ce070d3-csl-vpn git@github.com:squids911/CSL-VPN.git /opt/cslvpn
```

Проверка ключа, если `git fetch` ругается на `Permission denied (publickey)`:

```bash
ssh -i /root/.ssh/cslvpn_deploy -T git@github.com     # ждём: "Hi squids911/CSL-VPN! You've successfully authenticated"
```

Ключ должен быть добавлен в **Settings → Deploy keys** именно этого репозитория
(у deploy key нет доступа к другим репозиториям — это нормально).

### 5.3c. `неизвестный аргумент: --ssh-key` — на сервере старая копия скрипта

Симптом: флаг новый, а скрипт в `/opt/cslvpn` — из архива/прошлой попытки и о нём не знает.
Сначала обновляем код (установщик для этого не нужен), потом запускаем установку.

**Одна команда — `scripts/bootstrap-ssh.sh`** (он скачивается даже без git на сервере):

```bash
# скачать и запустить (подтянет ветку и сразу поставит)
curl -fsSL -o /tmp/cslvpn-boot.sh \
  https://raw.githubusercontent.com/squids911/CSL-VPN/arena/4ce070d3-csl-vpn/scripts/bootstrap-ssh.sh
sudo bash /tmp/cslvpn-boot.sh --repo git@github.com:squids911/CSL-VPN.git \
     --domain v.csl.by --ssh-key /root/.ssh/cslvpn_deploy --no-certbot
```

Только обновить код (без установки):

```bash
sudo bash /tmp/cslvpn-boot.sh --update --ssh-key /root/.ssh/cslvpn_deploy
```

**Вручную, то же самое:**

```bash
cd /opt/cslvpn
git init
git remote add origin git@github.com:squids911/CSL-VPN.git
GIT_SSH_COMMAND='ssh -i /root/.ssh/cslvpn_deploy -o IdentitiesOnly=yes' \
  git fetch --depth 1 origin arena/4ce070d3-csl-vpn
git checkout -f -B arena/4ce070d3-csl-vpn FETCH_HEAD
grep -c -- '--ssh-key' scripts/install-server.sh    # >0 → скрипт свежий
```

После обновления установщик умеет: `--ssh-key`, `--repo`, `--refetch`, `--no-git`.
Флаг `--refetch` принудительно обновляет код из git, даже если в каталоге стоит маркер
`.cslvpn-source` («залито с ПК»).

Проверка, что запускается именно то, что нужно: установщик печатает первой строкой
`Запущен скрипт: /opt/cslvpn/scripts/install-server.sh | код: arena/... @ <коммит>`.

### 5.3d. «Код уже загружен с ПК (маркер .cslvpn-source)» — а хочется git

Маркер `.cslvpn-source` ставится `Deploy-CslVpn.ps1`, когда код заливался архивом.
Если при этом в каталоге есть `.git` (вы сделали `git init` + `fetch`), старый маркер
не должен перекрывать git — и не перекрывает: с версии от 2026-12-03 установщик
смотрит на `.git` первым, делает `fetch` + `checkout -f -B <ветка> FETCH_HEAD`,
удаляет маркер и печатает актуальный коммит.

Если у вас всё же старая копия скрипта (видно по первой строке без `Запущен скрипт:`),
обновите код как в §5.3c, а потом:

```bash
sudo bash scripts/install-server.sh --domain v.csl.by --no-certbot --refetch
```

`--refetch` = «обновить код из git, даже если стоит маркер / залито с ПК».
Если во время обновления изменился сам `install-server.sh`, скрипт продолжит работу
с копии в `/tmp` (bash читает файл по мере выполнения — подменять себя на ходу нельзя).

### 5.3e. `Username for 'https://github.com'` → «Password authentication is not supported»

Установщик (или `bootstrap-ssh.sh`) сам поставил `origin` на `https://…`, и git стал
спрашивать логин/пароль. GitHub **не принимает пароль** — нужен токен или SSH-ключ.

Почему так вышло: раньше установщик всегда перезаписывал `origin` значением по
умолчанию (`https://…`), затирая ваш рабочий SSH-адрес. Исправлено: `origin`
меняется только если задан `--repo` (или remote вообще отсутствует), иначе
используется существующий. В логе видно строку
`origin уже настроен (git@github.com:…) — не меняю, использую его`.

**Починить сейчас (одна строка) — вернуть SSH-адрес:**

```bash
cd /opt/cslvpn
git remote set-url origin git@github.com:squids911/CSL-VPN.git
GIT_SSH_COMMAND='ssh -i /root/.ssh/cslvpn_deploy -o IdentitiesOnly=yes' \
  git fetch --depth 1 origin arena/4ce070d3-csl-vpn
git checkout -f -B arena/4ce070d3-csl-vpn FETCH_HEAD
```

Чтобы ключ подхватывался и дальше, пропишите его для этого репозитория:

```bash
git config core.sshCommand 'ssh -i /root/.ssh/cslvpn_deploy -o IdentitiesOnly=yes'
git fetch                     # уже без GIT_SSH_COMMAND
```

**Если предпочитаете HTTPS** — нужен токен, а не пароль:

```bash
git remote set-url origin https://x-access-token:<ТОКЕН>@github.com/squids911/CSL-VPN.git
git config credential.helper store     # необязательно: сохранит токен в ~/.git-credentials
```

Проверка, что доступ есть (без приватных данных в выводе):

```bash
ssh -i /root/.ssh/cslvpn_deploy -T git@github.com     # → "Hi squids911/CSL-VPN! …"
git ls-remote --heads origin arena/4ce070d3-csl-vpn   # → строка с хешем
```

### 5.4. Установка (после любого из 5.1–5.3e)

```bash
cd /opt/cslvpn
bash scripts/install-server.sh --domain v.csl.by --email admin@csl.by --no-certbot
```

Если код тянется по SSH, ключ удобнее передать флагом — `sudo` не сохраняет
`GIT_SSH_COMMAND` из вашего окружения:

```bash
bash scripts/install-server.sh --domain v.csl.by --no-certbot --ssh-key /root/.ssh/cslvpn_deploy
```

Если запуск идёт через `ssh root@… "bash …"`, то `sudo` вообще не нужен — вы уже root,
и `GIT_SSH_COMMAND='ssh -i …'` доедет до `git` как обычно.

* 10–25 минут: `apt-get`, venv, сборка SoftEther из исходников;
* `--no-certbot` обязателен — TLS делает Nginx Proxy Manager на другом сервере;
* повторный запуск безопасен: есть `.git` — сделает `fetch/pull`, нет — оставит файлы как есть;
* `--no-git` — вообще не трогать код (только зависимости и служба);
* `--repo <url>` — другой адрес репозитория (форк, зеркало);
* если `git clone` не удался, скрипт прямо скажет про токен/архив и не оставит
  полупустой `/opt/cslvpn`.

### 5.5. Что смотреть после установки

```bash
systemctl status cslvpn-server --no-pager        # active (running)
curl -s http://127.0.0.1:8080/api/v1/health      # {"status":"ok"}
grep -E '^CSLVPN_ADMIN_(USER|PASSWORD)=' /etc/cslvpn/server.env
ss -lntup | grep -E ':(8080|4443|500|4500|1701|51820)\b'
```

Панель по IP: `http://37.17.55.196:8080` (логин `admin`). Публично — `https://v.csl.by`
через NPM. Полная диагностика одной командой:

```bash
bash /opt/cslvpn/deploy/server/cslvpn-diagnose.sh
```

### 5.6. Обновление кода по SSH

```bash
cd /opt/cslvpn && git pull            # или заново распакуйте архив из 5.3
bash scripts/install-server.sh --domain v.csl.by --no-certbot
```

Данные (`/var/lib/cslvpn`) и секреты (`/etc/cslvpn/server.env`) не затрагиваются.

## 6. Проверка после развёртывания

| Проверка | Команда | Ожидание |
|---|---|---|
| панель | `curl -sI https://v.csl.by/login` | `200` |
| API | `curl -s https://v.csl.by/api/v1/health` | `{"status":"ok"}` |
| WireGuard | `wg show` | интерфейсы `csl1…` после создания сетей |
| SoftEther | `systemctl status softether-vpnserver` | `active (running)` |
| L2TP | `ipsec statusall`, `systemctl status xl2tpd` | соединения и `active` |
| порты | `ss -lunpt \| grep -E '518|1701|500|4500|443'` | слушают |
| журнал | `journalctl -u cslvpn-server -n 50` | без ERROR |

## 7. Типовые проблемы при удалённой установке

| Симптом | Причина | Решение |
|---|---|---|
| `Permission denied (publickey)` | ключ не добавлен / другой пользователь | `ssh-copy-id`, проверить `-User` |
| `Host key verification failed` | новый сервер | `-AcceptNewHostKey` или удалить запись из `known_hosts` |
| certbot: `DNS problem` | A-запись ещё не обновилась | подождать TTL, `certbot --nginx -d v.csl.by` |
| `address already in use :443` | занят другим сайтом | остановить чужой vhost или вынести SSTP на отдельный IP |
| SoftEther не собрался | нет `build-essential`/памяти < 1 ГБ | `CSLVPN_SOFTETHER=0`, добавить swap |
| L2TP не поднимается | нет `500/4500/1701 udp` | открыть порты, `systemctl restart strongswan-starter xl2tpd` |
