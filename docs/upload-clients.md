# Выгрузка клиентов на сервер

Установщики собирает **GitHub Actions** (`docs/ci-cd.md`), а раздаёт их **ваш сервер**:
страница `https://v.csl.by/install` и раздел «Сборки клиента» в панели берут файлы
из каталога выгрузки — `CSLVPN_DOWNLOADS`, по умолчанию `/var/lib/cslvpn/downloads`.

```
GitHub Actions (артефакты)  ──scripts/upload-client-artifacts.sh──▶  /var/lib/cslvpn/downloads
                                                                     │
                                        https://v.csl.by/install  ◀──┘  (панель: /download)
```

> **Где запускать.** Скрипт лежит в репозитории (ваш ПК) либо скачивается на сервер
> одной строкой — см. §2б. Если на сервере `srv-nginx-npm` получить `No such file or
> directory`, значит команда запущена не там, где есть репозиторий.

## 1. Один раз: SSH-ключ

Пароль в скрипт не передаётся — только ключ:

```powershell
ssh-keygen -t ed25519 -f $env:USERPROFILE\.ssh\cslvpn -N '""'
type $env:USERPROFILE\.ssh\cslvpn.pub | ssh -p 55777 root@37.17.55.196 "mkdir -p ~/.ssh; cat >> ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys"
```

Проверка: `ssh -p 55777 -i $env:USERPROFILE\.ssh\cslvpn root@37.17.55.196 'echo ok'`.

> Порты и адреса — ваши: сервер `37.17.55.196`, SSH `55777`, root; подключение к VPN
> идёт по `10.254.100.252`. Скрипт принимает их параметрами, ничего не зашито.

## 2. Залить последнюю сборку

```powershell
# токен нужен только потому, что репозиторий приватный; на сервер он не попадает
$env:GH_TOKEN = "<токен>"
bash scripts/upload-client-artifacts.sh `
  -H 37.17.55.196 -p 55777 -u root -k "$env:USERPROFILE\.ssh\cslvpn" `
  --branch main --domain v.csl.by
```

Что произойдёт:

1. скрипт найдёт **последний успешный** запуск CI для ветки и скачает артефакты
   `cslvpn-windows-client` и `cslvpn-linux-packages`;
2. проверит состав (MSI, `Setup.exe`, `.deb`, `.rpm`) и размер `CSL-VPN.exe`;
3. определит каталог выгрузки **на сервере** из юнита `cslvpn-server.service`
   (`CSLVPN_DATA`/`Group`), создаст `<CSLVPN_DATA>/downloads`;
4. скопирует файлы `scp`, поставит `root:<группа сервиса>` и `0644`;
5. проверит раздачу через `curl` к `127.0.0.1:8080/download/<файл>` и напечатает ссылки.

Сначала можно посмотреть без копирования: добавьте `--dry-run`.
Если артефакты уже скачаны вручную (Actions → Artifacts → zip), укажите каталог:

```powershell
bash scripts/upload-client-artifacts.sh -H 37.17.55.196 -p 55777 -u root -k ~/.ssh/cslvpn --from-dir C:\Temp\artifacts
```

## 2в. Выложить один готовый файл (быстрее всего)

Если Setup.exe уже собран (локально, в релизе GitHub или в CI), раскладывать
артефакты по каталогам не нужно — есть скрипт на один файл:

```bash
# с вашего ПК: копирует по SSH и выкладывает на сервере
bash scripts/publish-client-build.sh ~/Downloads/CSL-VPN-Setup-0.3.4.exe \
     --host 37.17.55.196 --port 55777 --key ~/.ssh/cslvpn

# уже на сервере
bash scripts/publish-client-build.sh /root/CSL-VPN-Setup-0.3.4.exe
```

Скрипт проверяет имя (`CSL-VPN-Setup-<версия>.exe`), кладёт файл в каталог
выгрузки с правами `root:cslvpn 0644`, пишет `SHA256-<файл>.txt` и **сверяет
SHA-256 скачанного обратно файла** с исходным, а также коды `200` у прямой и
постоянной ссылок. Без этой сверки «выложено» ничего не значит.

Постоянная ссылка после выкладки: `https://v.csl.by/download/latest/windows-setup`
(раздел панели — **Сборки клиента**, страница для пользователей — `/install`).

> **Про GitHub Actions.** С 10.12.2026 задания GitHub Actions в репозитории не
> запускаются вовсе (падают за 2 секунды без шагов, включая минимальный
> `echo`), поэтому установщик выкладывается вручную этим скриптом, а не
> workflow. Как только Actions заработает или появится свой сервер сборки —
> выкладка вернётся в `installer.yml` (шаг «Выкладка в «Сборки клиента»»,
> секрет `CSLVPN_DEPLOY_KEY`).

## 2а. Одной командой из PowerShell (рекомендуется)

В репозитории есть обёртка: сама копирует скрипт на узел, артефакты — тоже, и
запускает их там.

```powershell
cd E:\!Github\CSL-VPN-repo

# ВАРИАНТ 1: узел сам скачает последний зелёный CI (токен уже в ~/.cslvpn-gh-token)
.\scripts\Upload-CslVpnClients.ps1 -Server 10.254.100.252 `
    -Branch main -UseServerToken

# ВАРИАНТ 2: вы скачали zip в браузере (Actions -> запуск -> Artifacts)
# можно несколько сразу; имена можно не указывать — возьмутся свежие
# cslvpn-*.zip из Downloads, а скрипт напечатает, что именно нашёл
.\scripts\Upload-CslVpnClients.ps1 -Server 10.254.100.252 `
    -ArtifactsZip cslvpn-windows-client.zip, cslvpn-linux-packages.zip

# ВАРИАНТ 3: несколько zip/файлов распакованы в каталог
.\scripts\Upload-CslVpnClients.ps1 -Server 10.254.100.252 -ArtifactsDir C:\Temp\artifacts

# посмотреть без изменений на узле
.\scripts\Upload-CslVpnClients.ps1 -Server 10.254.100.252 -ArtifactsDir C:\Temp\artifacts -DryRun
```

Параметры: `-Server` (обязателен), `-Port` (по умолчанию 22), `-User` (root),
`-Key ~\.ssh\cslvpn`, `-Domain v.csl.by`.

Ключ для входа скрипт находит сам: `-Key`, затем переменная `CSLVPN_SSH_KEY`,
затем `~/.ssh/cslvpn`, `~/.ssh/cslvpn_ed25519`, `id_ed25519`, `id_ecdsa`, `id_rsa`
(несколько сразу — ssh перебирает по порядку). Если ключа нет, добавьте
`-AskPassword`: скрипт снимет `BatchMode` и ssh/scp спросят пароль в этом окне.

> **Совет про копирование команд из чата.** Ссылки из ответов вставляются в
> терминал как `[файл](http://файл)` — Windows ищет файл со скобками в имени и
> пишет `No such file or directory`. Копируйте текст из блока кода (кнопка
> «копировать») или набирайте имя файла вручную. Обёртка выгрузки такие строки
> понимает сама: `-ArtifactsZip "[a.zip](http://a.zip), [b.zip](http://b.zip)"`
> разбирается на имена, лишние кавычки и типографские символы снимаются.

### Если ssh пишет «REMOTE HOST IDENTIFICATION HAS CHANGED»

Два пути: принять новый ключ (если он правильный) или **перегенерировать ключи
узла** (если кажется, что они «не те» / остались от старой установки).

**Перегенерация ключей узла** — скрипт `scripts/reset-ssh-host-keys.sh`. Запускать
его удобнее с ПК, не копируя руками (обёртка найдёт файл в локальном репозитории,
скопирует на узел и выполнит):

```powershell
cd E:\!Github\CSL-VPN-repo
# 1) показать текущие ключи и план (ничего не меняет)
& (Get-ChildItem .\scripts\Invoke-CslVpnNodeScript.ps1).FullName -Server 10.254.100.252 `
    -Script reset-ssh-host-keys.sh -ScriptArgs "--dry-run"

# 2) перегенерировать (ed25519+rsa+ecdsa) и перезапустить sshd
& (Get-ChildItem .\scripts\Invoke-CslVpnNodeScript.ps1).FullName -Server 10.254.100.252 `
    -Script reset-ssh-host-keys.sh
```

Прямо на узле (root) это же делается так:

```bash
bash /tmp/cslvpn-reset-ssh-host-keys.sh --dry-run
bash /tmp/cslvpn-reset-ssh-host-keys.sh
bash /tmp/cslvpn-reset-ssh-host-keys.sh --only ed25519
```

Что делает скрипт: сохраняет старые `/etc/ssh/ssh_host_*` в
`/root/ssh-hostkeys-backup/<дата>/`, генерирует новые (600/644), проверяет
конфиг `sshd -t` **до** перезапуска (при ошибке откатывает ключи), перезапускает
sshd и проверяет через `ssh-keyscan`, что узел отдаёт именно новые ключи.
`authorized_keys` не меняется — вход по вашему ключу остаётся прежним, а уже
открытые сессии при перезапуске sshd не рвутся.

Если ключи перегенерированы **на узле**, старые отпечатки в `known_hosts`
навсегда не совпадут — их нужно удалить (см. ниже).

**На ПК** (Windows, PowerShell):

```powershell
# что известно про узел и что он отдаёт сейчас
& (Get-ChildItem .\scripts\Reset-CslSshHostKey.ps1).FullName -Server 10.254.100.252

# удалить старые записи (с бэкапом known_hosts) и сверить отпечаток с ожидаемым
& (Get-ChildItem .\scripts\Reset-CslSshHostKey.ps1).FullName -Server 10.254.100.252 `
    -Apply -Expect "SHA256:..."
```

Отпечаток нового ключа скрипт на узле печатает в конце — скопируйте его в
`-Expect`, чтобы принять ключ только при совпадении.

Без скриптов, руками: `ssh-keygen -R 10.254.100.252` и
`ssh-keygen -R "[10.254.100.252]:22"`.

> **Порядок, если делать по-настоящему безопасно:** сначала убедиться, что у вас
> есть **второй** доступ к узлу (консоль панели провайдера, второй ключ/пароль,
> `srv-nginx-npm` как точка входа) — и только потом менять ключи и перезапускать
> sshd. Иначе ошибка в конфиге sshd = потеря доступа.

## 2б. Запуск на самом VPN-узле (srv-vpn)

Репозитория на узле может не быть — это нормально: скрипту нужен только он сам.
Перенесите его с ПК (репозиторий приватный, `raw.githubusercontent.com` без токена
не отдаст файл):

```powershell
scp -P 22 scripts/upload-client-artifacts.sh root@<IP srv-vpn>:/tmp/upload.sh
```

Дальше на **srv-vpn** (без `-H` скрипт сам работает в локальном режиме):

```bash
# 1. токен GitHub (репозиторий приватный) — один раз, в файл с правами 600
install -m 600 /dev/null ~/.cslvpn-gh-token
read -rsp "GitHub token: " t && printf '%s' "$t" > ~/.cslvpn-gh-token; echo; unset t

# 2. посмотреть, что есть (необязательно)
GH_TOKEN=$(cat ~/.cslvpn-gh-token) bash /tmp/upload.sh \
  --list --branch main --run 47124959717

# 3. скачать последний зелёный CI и разложить в каталог выгрузки
GH_TOKEN=$(cat ~/.cslvpn-gh-token) bash /tmp/upload.sh \
  --branch main --domain v.csl.by
```

Скрипт сам определит каталог выгрузки по юниту `cslvpn-server.service`
(`/var/lib/cslvpn/downloads`), выставит `root:cslvpn 0644` и проверит раздачу
через `curl http://127.0.0.1:8080/download/<файл>`.

**Если артефакт не скачивается.** Файлы артефактов GitHub отдаёт не с `api.github.com`,
а с `productionresultssa*.blob.core.windows.net` (302). Если из вашей сети этот адрес
закрыт, скрипт скажет об этом и выйдет с кодом 3. Тогда:

```bash
# на машине с доступом к GitHub: Actions → запуск → Artifacts → скачать zip
scp -P 22 CSL-VPN-Artifacts.zip root@<IP srv-vpn>:/root/

# на srv-vpn — разложить из архива (или из распакованного каталога):
bash /tmp/upload.sh --from-file /root/CSL-VPN-Artifacts.zip
bash /tmp/upload.sh --from-file /root/cslvpn-windows-client.zip,/root/cslvpn-linux-packages.zip
bash /tmp/upload.sh --from-dir /root/artifacts
```

Проще всего — обёртка из §2а: она скопирует zip на узел и вызовет `--from-file`
за вас (несколько архивов через запятую); `bash /tmp/upload.sh` — это и есть
скопированный `scripts/upload-client-artifacts.sh`.

**Нужен `unzip`** (на минимальных серверах его нет): `apt install -y unzip`.

**Токен GitHub** (один раз, на узле). Создайте fine-grained токен: GitHub →
Settings → Developer settings → Personal access tokens → Fine-grained tokens →
Repository access: только `squids911/CSL-VPN` → Permissions: **Actions: Read-only**
(+ обязательный Metadata). Затем на узле:

С ПК — одной командой (токен спрашивается скрытым вводом, передаётся по scp,
в историю и в командную строку не попадает):

```powershell
& (Get-ChildItem .\scripts\Set-CslVpnGhToken.ps1).FullName -Server 10.254.100.252 -Verify
```

Прямо на узле — то же самое вручную:

```bash
install -m 600 /dev/null ~/.cslvpn-gh-token
read -rsp "GitHub token: " t && printf '%s' "$t" > ~/.cslvpn-gh-token; echo; unset t
```

Скрипт находит файл `~/.cslvpn-gh-token` автоматически — ни `GH_TOKEN`, ни
`--token-file` указывать не нужно. Проверка: `bash /tmp/upload.sh --list --branch <ветка>`.

## 2в. Сборки: Windows собирается в Actions, Linux — локально

* `CSL-VPN-Setup-*.exe`, `CSL-VPN-Client-*.msi`, `CSL-VPN.exe` — только из CI
  (PyInstaller + WiX + Inno Setup работают на Windows-раннере);
* `cslvpn-client_*_amd64.deb`, `cslvpn-client-*.rpm` — можно собрать прямо на узле:
  `bash scripts/build-client-deb.sh 0.1.0 && bash scripts/build-client-rpm.sh 0.1.0`
  (для этого на узле нужен репозиторий; пакеты появятся в `packaging/*/dist/`).

## 2г. Проверить, что уже лежит на узле

```powershell
& (Get-ChildItem .\scripts\Invoke-CslVpnNodeScript.ps1).FullName -Server 10.254.100.252 `
    -Script upload-client-artifacts.sh -ScriptArgs "--status"
```

Показывает каталог выгрузки, файлы с размерами, HTTP-код каждого файла через
`http://127.0.0.1:8080/download/<файл>` и состояние сервиса. Ничего не меняет.

## 3. Проверка

| Что | Где |
|---|---|
| публичная страница с кнопками | `https://v.csl.by/install` |
| список файлов выгрузки | панель → **Сборки клиента** (`https://v.csl.by/download`) |
| прямая ссылка на файл | `https://v.csl.by/download/CSL-VPN-Setup-0.1.0.exe` |

Страница установки формирует ссылки по версии из настроек сервера
(`CSLVPN_CLIENT_VERSION`, по умолчанию `0.1.0`). Если вы подняли версию, обновите
её в `/etc/cslvpn/server.env` и перезапустите сервис:

```bash
ssh -p 55777 root@37.17.55.196
sed -i "s/^CSLVPN_CLIENT_VERSION=.*/CSLVPN_CLIENT_VERSION=0.1.1/" /etc/cslvpn/server.env
systemctl restart cslvpn-server
```

## 4. Вручную, если скрипт недоступен

```bash
# на сервере — каталог выгрузки
install -d -o root -g cslvpn -m 0755 /var/lib/cslvpn/downloads

# с ПК (тот же ключ)
scp -P 55777 -i ~/.ssh/cslvpn \
  CSL-VPN-Setup-0.1.0.exe CSL-VPN-Client-0.1.0-x64.msi CSL-VPN.exe \
  cslvpn-client_0.1.0_amd64.deb cslvpn-client-0.1.0-1.noarch.rpm \
  root@37.17.55.196:/var/lib/cslvpn/downloads/

ssh -p 55777 root@37.17.55.196 \
  "chown root:cslvpn /var/lib/cslvpn/downloads/* && chmod 0644 /var/lib/cslvpn/downloads/*"
```

Права важны: сервис работает под пользователем `cslvpn` и должен **читать** файлы
(0644), но не менять их. Каталог принадлежит `root`, чтобы клиент не мог подменить
свой же установщик.

## 5. Если что-то не так

| Симптом | Причина и лечение |
|---|---|
| `NO_UNIT: нет юнита cslvpn-server.service` | сервер не установлен — сначала `docs/install-server.md` |
| `FAIL <файл> (HTTP 404)` | каталог выгрузки на сервере не тот, что у сервиса: сравните `CSLVPN_DOWNLOADS` в `/etc/cslvpn/server.env` и в юните |
| `FAIL <файл> (HTTP 500)` | права: файл должен читаться пользователем `cslvpn` (`chmod 0644`, группа `cslvpn`) |
| скрипт не находит запуск CI | ветка указана неверно, либо успешных запусков ещё нет (Actions → CI) |
| `No such file or directory: scripts/upload-client-artifacts.sh` | команда запущена не в каталоге репозитория (например, на сервере) — см. §2б |
| `SKIP ... сервис не отвечает на 127.0.0.1:8080` | сервис не запущен или слушает другой порт: `systemctl status cslvpn-server` |
| `gh: HTTP 401` | истёк `GH_TOKEN` |
| на странице старый файл | обновите страницу (Ctrl+F5) — список читается при каждом запросе |
| SmartScreen ругается на установщик | подписи нет (см. `docs/ci-cd.md`, «Ограничения») |

## 6. Автоматизация (по желанию)

Чтобы выгрузка шла сама после зелёного CI, можно позже добавить в CI шаг
`scp` на сервер с SSH-ключом из секретов (`SSH_HOST`, `SSH_PORT`, `SSH_USER`,
`SSH_KEY`). Пока сделано руками: это безопаснее — на сервер попадает только то,
что вы сами решили выложить.
