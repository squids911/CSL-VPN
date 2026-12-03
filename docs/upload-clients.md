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
  --branch arena/4ce070d3-csl-vpn --domain v.csl.by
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

## 2а. Одной командой из PowerShell (рекомендуется)

В репозитории есть обёртка: сама копирует скрипт на узел, артефакты — тоже, и
запускает их там.

```powershell
cd E:\!Github\CSL-VPN-repo

# ВАРИАНТ 1: узел сам скачает последний зелёный CI (токен уже в ~/.cslvpn-gh-token)
.\scripts\Upload-CslVpnClients.ps1 -Server 10.254.100.252 `
    -Branch arena/4ce070d3-csl-vpn -UseServerToken

# ВАРИАНТ 2: вы скачали zip в браузере (Actions -> запуск -> Artifacts)
.\scripts\Upload-CslVpnClients.ps1 -Server 10.254.100.252 `
    -ArtifactsZip "$env:USERPROFILE\Downloads\cslvpn-windows-client.zip"

# ВАРИАНТ 3: несколько zip/файлов распакованы в каталог
.\scripts\Upload-CslVpnClients.ps1 -Server 10.254.100.252 -ArtifactsDir C:\Temp\artifacts

# посмотреть без изменений на узле
.\scripts\Upload-CslVpnClients.ps1 -Server 10.254.100.252 -ArtifactsDir C:\Temp\artifacts -DryRun
```

Параметры: `-Server` (обязателен), `-Port` (по умолчанию 22), `-User` (root),
`-Key ~\.ssh\cslvpn`, `-Domain v.csl.by`.

> **Совет про копирование команд из чата.** Ссылки из ответов вставляются в
> терминал как `[файл](http://файл)` — Windows ищет файл со скобками в имени и
> пишет `No such file or directory`. Копируйте текст из блока кода (кнопка
> «копировать») или набирайте имя файла вручную.

### Если ssh пишет «REMOTE HOST IDENTIFICATION HAS CHANGED»

Ключ узла сменился. При **той же машине** это нормально: ключи хоста
перегенерируются при переустановке/пересоздании узла, обновлении OpenSSH,
восстановлении из снапшота. Опасен не сам факт смены, а невозможность проверить,
что это тот узел.

**Проверка без SSH** (консоль панели провайдера, как у `srv-nginx-npm`):

```bash
hostnamectl; ip -brief addr          # тот ли это узел, тот ли адрес
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
systemctl status cslvpn-server --no-pager
```

Сверьте отпечаток с тем, что показывает ваш ПК (`SHA256:cNQqwjr/...`).
Дополнительно полезно: `journalctl -u ssh -b | head` — когда sshd перезапускался,
и `ls -l /etc/ssh/ssh_host_*` — не пересозданы ли ключи только что.

Если это действительно ваш узел — принять новый ключ:

```powershell
# вариант 1: тем же скриптом (сделает бэкап known_hosts)
& (Get-ChildItem .\scripts\Upload-*.ps1).FullName -Server 10.254.100.252 -FixHostKey -ShowHostKeys

# вариант 2: руками
ssh-keygen -R 10.254.100.252
ssh-keygen -R "[10.254.100.252]:22"
ssh -i $env:USERPROFILE\.ssh\cslvpn root@10.254.100.252 "echo ok"
```

Если отпечаток не совпал и узел вы не переустанавливали — не подключайтесь:
по адресу отвечает другая машина (VPN-адрес из пула мог достаться другому
устройству). Работайте через внешний адрес `37.17.55.196:55777`.

`-ShowHostKeys` только печатает ключи узла (ничего не меняет),
`-FixHostKey` удаляет старую запись и делает бэкап `known_hosts`,
`-StrictHostKey` запрещает приём нового ключа.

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
  --list --branch arena/4ce070d3-csl-vpn --run 47124959717

# 3. скачать последний зелёный CI и разложить в каталог выгрузки
GH_TOKEN=$(cat ~/.cslvpn-gh-token) bash /tmp/upload.sh \
  --branch arena/4ce070d3-csl-vpn --domain v.csl.by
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
bash /tmp/upload.sh --from-dir /root/artifacts
```

**Нужен `unzip`** (на минимальных серверах его нет): `apt install -y unzip`.

## 2в. Сборки: Windows собирается в Actions, Linux — локально

* `CSL-VPN-Setup-*.exe`, `CSL-VPN-Client-*.msi`, `CSL-VPN.exe` — только из CI
  (PyInstaller + WiX + Inno Setup работают на Windows-раннере);
* `cslvpn-client_*_amd64.deb`, `cslvpn-client-*.rpm` — можно собрать прямо на узле:
  `bash scripts/build-client-deb.sh 0.1.0 && bash scripts/build-client-rpm.sh 0.1.0`
  (для этого на узле нужен репозиторий; пакеты появятся в `packaging/*/dist/`).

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
