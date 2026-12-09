# Установка и работа клиента CSL-VPN

Клиент один и тот же на всех платформах: графический интерфейс на PySide6 + CLI `cslvpn`.
Транспорт один — **WireGuard**; L2TP/SSTP/OpenVPN/SoftEther из продукта удалены.
При первом запуске открывается **мастер установки**:

1. адрес сервера (по умолчанию `https://v.csl.by`);
2. **выпадающий список сетей (групп клиентов)** с числом устройств и онлайн;
3. кнопка **«＋ Новая сеть»** — заявка на создание своей сети (одобряет администратор);
4. поле **мастер-пароля сети** (единый пароль на присоединение; кнопка «показать»);
   альтернатива — персональный код приглашения;
5. **протокол** — только WireGuard (поле оставлено для совместимости и всегда `wireguard`);
6. e-mail для учёта устройств (необязательно).

После регистрации устройство получает IP, профиль `wireguard` (сеть) и профиль
`wireguard-exit` (выход в интернет через узел, `*-internet.conf`), после чего клиент
начинает слать heartbeat (30 с) — в панели отображаются статус, трафик и endpoint.

---

## Android

Собственное приложение не требуется (MVP). Единственный вариант — WireGuard:

| Способ | Что нужно | Где взять параметры |
|---|---|---|
| **WireGuard** | приложение *WireGuard* из Google Play | панель → Сеть → «Android» → QR-код; или `.conf` из клиента/панели |
| **WireGuard · выход в интернет** | тот же клиент, второй профиль | файл `*-internet.conf` (`AllowedIPs = 0.0.0.0/0`) или QR в панели |

Импортируется обычный `.conf`: сетевой профиль даёт доступ к устройствам сети,
`*-internet.conf` — весь трафик через узел. Одновременно держите включённым только один
из них.

Порядок: администратор создаёт для телефона отдельное устройство (`android-<владелец>`),
затем панель → сеть → «Android» → выбрать устройство → отсканировать QR.

В клиенте Windows/Linux кнопка **«Android (QR)»** выгружает `.conf` (сеть и `*-internet.conf`):
```
cslvpn android --out ./android        # CLI
```
Также можно зарегистрировать телефон напрямую из CLI:
```
cslvpn enroll --network ofis-minsk --password CSL-OFFICE-2026 --device-os android
```

---

## Windows 10 / 11 / Server 2016+

### Что нужно по протоколам

| Протокол | Что установить | Где взять |
|---|---|---|
| **WireGuard** | WireGuard for Windows (MSI, ~10 МБ) | кнопка **«Установить»** в клиенте, `packaging\windows\deps.json` → `redist\wireguard-amd64-0.5.3.msi` или [wireguard.com/install](https://www.wireguard.com/install/) |

Больше ничего ставить не нужно: RAS-адаптеры, IPsec Policy Agent и SoftEther VPN Client
не используются — они остались в прошлом продукта. Клиент сам проверяет окружение при
запуске и показывает «⚠ WireGuard for Windows не найден» с кнопкой установки и
«⚠ Нужны права администратора» с кнопкой перезапуска через UAC (`Start-Process -Verb RunAs`).

Ссылки и версии зависимостей лежат в одном месте — `packaging/windows/deps.json`
(их использует и сборка: `build-client-windows.ps1` качает оттуда в `redist/`).

### Маршрутизация: сеть по умолчанию, интернет — по желанию

Основной профиль `wireguard` содержит `AllowedIPs` только для подсети сети
(`10.255.x.0/24`, приходит с сервера) — split tunnel, интернет идёт напрямую.

Выход в интернет через узел — **отдельная функция**. Правый клик по сети в трее или в
списке сетей → **«Выход в интернет через узел…»** → выберите узел: клиент поднимает
второй туннель `cslvpn-<сеть>-exit` из профиля `wireguard-exit`
(`AllowedIPs = 0.0.0.0/0`), и весь трафик машины уходит в интернет с адреса узла.
Пункт меню же и выключает выход. Из CLI:

```powershell
cslvpn exit --list                 # узлы и текущее состояние
cslvpn exit --on --node srv-vpn    # включить выход через узел
cslvpn exit --off                  # выключить
```

Изменять `AllowedIPs` у работающей службы WireGuard-Windows нельзя, поэтому выход
поднимается отдельным туннелем, а не правкой основного профиля.

### Проверка и первое подключение (без GUI)

```powershell
# что мешает подключению на этой машине
CSL-VPN.exe doctor            # или: python -m cslvpn_client --cli doctor

# регистрация конкретно для Windows (профиль WireGuard + выход в интернет)
python -m cslvpn_client --cli enroll --network ofis-minsk --windows

# включить выход в интернет через узел после подключения
python -m cslvpn_client --cli exit --on
```

`doctor` проверяет: права администратора, наличие WireGuard, доступность сервера,
регистрацию устройства и выключенный DRY-RUN. Код возврата 0 — всё в порядке.

### Установка

1. Скачайте `CSL-VPN-Setup-0.1.0.exe` (Inno Setup) или `CSL-VPN-Client-0.1.0-x64.msi`.
   MSI устанавливает только CSL-VPN. WireGuard for Windows ставится отдельно
   (или кнопкой в клиенте, или Setup.exe ставит его из `redist\`).
2. Запустите от имени администратора. Установщик:
   * копирует клиент в `C:\Program Files\CSL-VPN`;
   * ставит **WireGuard for Windows** (тихо);
   * создаёт ярлыки и (опционально) автозапуск;
   * предлагает открыть мастер настройки.
3. Мастер: выберите сеть → при необходимости введите код приглашения → «Зарегистрировать и подключиться».

Служба `CslVpnClient` держит туннель и heartbeat после входа в систему.

### Требования
* x64, .NET не требуется (клиент — самостоятельный exe);
* исходящие: `443/tcp` (API) и `51820+N/udp` (WireGuard-порт вашей сети).

### Сборка пакета
```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-client-windows.ps1 -Version 0.1.0
```
Нужны Python 3.11+, PyInstaller, WiX v4 (`dotnet tool install --global wix`), Inno Setup 6 (опционально).

---

## Ubuntu 24.04 / 26.04

```bash
sudo apt update
sudo apt install ./cslvpn-client_0.1.0_amd64.deb
sudo apt install -y wireguard-tools            # если не подтянулось зависимостями
cslvpn setup                                   # мастер в терминале (или «CSL-VPN» из меню)
```

Графический запуск: меню приложений → **CSL-VPN** (`cslvpn-gui`), либо `cslvpn-gui --setup`.
CLI: `cslvpn networks`, `cslvpn enroll --network ofis-minsk`, `cslvpn connect --foreground`.

Служба для постоянного туннеля:
```bash
sudo systemctl enable --now cslvpn-client.service
systemctl status cslvpn-client
journalctl -u cslvpn-client -f
```

Сборка пакета: `./scripts/build-client-deb.sh 0.1.0` → `packaging/debian/dist/*.deb`.

---

## Rocky Linux 9 / 10

```bash
sudo dnf install -y ./cslvpn-client-0.1.0-1.noarch.rpm
sudo dnf install -y wireguard-tools
sudo cslvpn setup
```

Дальше — так же, как в Ubuntu. SELinux: пакет не требует отключения; если включаете
`cslvpn-client.service`, разрешите чтение `/etc/cslvpn-client`:
```bash
sudo semanage fcontext -a -t etc_t "/etc/cslvpn-client(/.*)?"
sudo restorecon -Rv /etc/cslvpn-client
```

Сборка пакета: `sudo dnf install rpm-build rpmdevtools && ./scripts/build-client-rpm.sh 0.1.0`.

---

## Где хранятся данные

| ОС | Каталог | Содержимое |
|---|---|---|
| Windows | `C:\ProgramData\CSL-VPN` | `client.json` (состояние), `wireguard\cslvpn.conf` |
| Linux | `/etc/cslvpn-client` (root) или `~/.config/cslvpn-client` | то же; файл `client.json` с правами `0600` |

Переменная `CSLVPN_CLIENT_DATA` переопределяет каталог (используется в тестах и портативном режиме).

## Переменные окружения клиента

| Переменная | Назначение |
|---|---|
| `CSLVPN_SERVER` | адрес сервера по умолчанию |
| `CSLVPN_CLIENT_DATA` | каталог состояния |
| `CSLVPN_DRY_RUN=1` | не поднимать туннель (демо/тесты) |

## Команды клиента

| Команда | Что делает |
|---|---|
| `cslvpn` (без аргументов) | графический интерфейс |
| `cslvpn --setup` | только мастер первого запуска |
| `cslvpn --cli networks` | список сетей на сервере |
| `cslvpn --cli doctor` | проверка окружения (права, WireGuard, сервер, профиль) |
| `cslvpn --cli enroll --network <slug> --windows` | регистрация устройства как Windows |
| `cslvpn --cli exit --on\|--off\|--list [--node]` | выход в интернет через узел: включить, выключить, список узлов |
| `cslvpn --cli connect --foreground` | поднять туннель и держать heartbeat |
| `cslvpn --cli android --out ./android` | `.conf` WireGuard и параметры для Android |
| `cslvpn --cli status` / `config` / `disconnect` | состояние, профили, отключение |

Флаг `--server https://v.csl.by` можно указать перед подкомандой — он сохраняется в профиле.

## Устранение неполадок

| Симптом | Решение |
|---|---|
| «Нет связи с сервером» | проверить `curl https://v.csl.by/api/v1/health`, прокси/файрвол |
| «Не установлен wireguard-tools» | `apt install wireguard-tools` / `dnf install wireguard-tools` |
| «Не установлен WireGuard for Windows» | переустановить пакет с компонентом WireGuard |
| «Доступ закрыт сервером» | устройство заблокировано или истёк срок — обратиться к администратору |
| «Требуется мастер-пароль сети» | введите пароль сети (выдаёт администратор) |
| «Неверный мастер-пароль» | уточните пароль; регистр/дефисы не важны, важны буквы и цифры |
| Туннель поднялся, но нет доступа к устройствам сети | проверить `ip route`, `AllowedIPs` профиля, firewall на сервере |
| Включил выход через узел, но интернета нет | проверить, что поднялся туннель `cslvpn-<сеть>-exit` (`cslvpn exit --list`), что на сервере есть MASQUERADE (`iptables -t nat -S CSLVPN-POST`) и узел доступен по UDP-порту сети |
