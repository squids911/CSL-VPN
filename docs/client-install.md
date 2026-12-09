# Установка и работа клиента CSL-VPN

Клиент один и тот же на всех платформах: графический интерфейс на Python/Tkinter + CLI `cslvpn`.
При первом запуске открывается **мастер установки**:

1. адрес сервера (по умолчанию `https://v.csl.by`);
2. **выпадающий список сетей (групп клиентов)** с числом устройств и онлайн;
3. кнопка **«＋ Новая сеть»** — заявка на создание своей сети (одобряет администратор);
4. поле **мастер-пароля сети** (единый пароль на присоединение; кнопка «показать»);
   альтернатива — персональный код приглашения;
5. выбор **протокола** — все шесть: WireGuard, SSTP (TLS), L2TP/IPsec (SoftEther),
   нативный L2TP/IPsec, OpenVPN, SoftEther UDP;
6. e-mail для учёта устройств (необязательно).

После регистрации устройство получает IP, профили под все протоколы сети, и клиент начинает
слать heartbeat (30 с) — в панели отображаются статус, трафик и endpoint.

---

## Android

Собственное приложение не требуется (MVP). Три способа, от простого к универсальному:

| Способ | Что нужно | Где взять параметры |
|---|---|---|
| **WireGuard** (рекомендуется) | приложение *WireGuard* из Google Play | панель → Сеть → «Android» → QR-код; или `.conf` из клиента/панели |
| **L2TP/IPsec PSK** | ничего (системный VPN Android) | панель → Сеть → «Android» → блок `l2tp-ipsec` |
| **OpenVPN** | *OpenVPN for Android* | профиль из панели + логин/пароль |
| **SSTP** | сторонний SSTP-клиент | панель → блок `softether-sstp` (обход DPI) |

Порядок: администратор создаёт для телефона отдельное устройство (`android-<владелец>`),
затем панель → сеть → «Android» → выбрать устройство → отсканировать QR.

В клиенте Windows/Linux кнопка **«Android (QR)»** выгружает `.conf` и текстовые параметры:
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
| **L2TP/IPsec (нативный)** | ничего — штатный VPN Windows (RAS) | клиент сам создаёт подключение + маршруты |
| **WireGuard** | WireGuard for Windows (MSI, ~10 МБ) | кнопка **«Установить»** в клиенте или [wireguard.com/install](https://www.wireguard.com/install/) |
| **SSTP / OpenVPN / SE-UDP / L2TP (SoftEther)** | SoftEther VPN Client 4.44 | кнопка **«Установить»** в клиенте (официальный установщик с GitHub Releases) или `packaging\windows\deps.json` → `redist\softether-vpnclient.exe` |

Клиент сам проверяет окружение при запуске и показывает, чего не хватает:
«⚠ WireGuard for Windows не найден» с кнопкой установки,
«⚠ SoftEther VPN Client не найден» с кнопкой установки (установщик SoftEther
**интерактивный** — тихих ключей у него нет, поэтому открывается его мастер; так же
он ведёт себя при установке из MSI/Setup.exe) и «⚠ Нужны права администратора»
с кнопкой перезапуска через UAC (`Start-Process -Verb RunAs`).

Если SoftEther нет, всё равно работают **WireGuard** и **нативный L2TP/IPsec**
(штатный стек Windows, без стороннего ПО).

Ссылки и версии зависимостей лежат в одном месте — `packaging/windows/deps.json`
(их использует и сборка: `build-client-windows.ps1` качает оттуда в `redist/`).

### Маршрутизация: только сеть, без интернет-шлюза

Клиент намеренно **не** добавляет `0.0.0.0/0`: в RAS-подключении включён
split tunnel, а маршруты добавляются по `Add-VpnConnectionRoute` только для подсети
сети (`10.255.x.0/24`, приходит с сервера в `protocol_info.network_cidr`).
WireGuard-профиль содержит `AllowedIPs` с той же подсетью. Выход в интернет через
VPN не используется по требованию заказчика.

### Проверка и первое подключение (без GUI)

```powershell
# что мешает подключению на этой машине
CSL-VPN.exe doctor            # или: python -m cslvpn_client --cli doctor

# регистрация конкретно для Windows (профили WireGuard + L2TP/IPsec)
python -m cslvpn_client --cli enroll --network ofis-minsk --windows --protocol l2tp-ipsec

# параметры нативного L2TP, если нужен только системный VPN
python -m cslvpn_client --cli l2tp
```

`doctor` проверяет: права администратора, наличие WireGuard, доступность сервера,
регистрацию устройства и выключенный DRY-RUN. Код возврата 0 — всё в порядке.

### Установка

1. Скачайте `CSL-VPN-Setup-0.1.0.exe` (Inno Setup) или `CSL-VPN-Client-0.1.0-x64.msi`.
   MSI устанавливает только CSL-VPN. Для WireGuard установите WireGuard for Windows
   отдельно (или кнопкой в клиенте); SoftEther также устанавливается отдельно.
   Setup.exe может предложить установку дополнительных компонентов.
2. Запустите от имени администратора. Установщик:
   * копирует клиент в `C:\Program Files\CSL-VPN`;
   * ставит **WireGuard for Windows** (тихо) и распаковывает **SoftEther VPN Client**;
   * создаёт ярлыки и (опционально) автозапуск;
   * предлагает открыть мастер настройки.
3. Мастер: выберите сеть → при необходимости введите код приглашения → «Зарегистрировать и подключиться».

Служба `CslVpnClient` держит туннель и heartbeat после входа в систему.

### Требования
* x64, .NET не требуется (клиент — самостоятельный exe);
* для L2TP — включённая служба «IPsec Policy Agent» (включена по умолчанию);
* исходящие: `443/tcp`, `51821+/udp`, `1701/udp`, `500/udp`, `4500/udp`.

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
| `CSLVPN_VPNCMD` | путь к `vpncmd` SoftEther |

## Команды клиента

| Команда | Что делает |
|---|---|
| `cslvpn` (без аргументов) | графический интерфейс |
| `cslvpn --setup` | только мастер первого запуска |
| `cslvpn --cli networks` | список сетей на сервере |
| `cslvpn --cli doctor` | проверка окружения (права, WireGuard, сервер, профиль) |
| `cslvpn --cli enroll --network <slug> --windows` | регистрация устройства как Windows |
| `cslvpn --cli l2tp` | сервер/логин/пароль/PSK для нативного L2TP/IPsec |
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
| Android: L2TP «не удалось подключиться» | проверьте PSK и тип VPN «L2TP/IPsec PSK», порт 1701/udp открыт |
| Туннель поднялся, но нет интернета | проверить `ip route`, NAT на сервере, `AllowedIPs` сети |
| SSTP не подключается | порт `443/tcp` занят другим сервисом на сервере (панель использует vhost по SNI) |
| L2TP зависает на «Проверка подлинности» | Windows: включить IPsec Policy Agent; на сервере — `500/4500/1701 udp` |
| «L2TP не подключается», а в диагностике `SoftEther : False` | для L2TP (`softether-l2tp` и `l2tp-ipsec`) SoftEther VPN Client **не нужен** — оба идут через штатный RAS Windows; SoftEther-клиент требуется только для SSTP/SE-UDP/OpenVPN |
| «L2TP не подключается» | запустите `scripts\Get-CslVpnDiagnostics.ps1` и найдите строки `L2TP WAN Miniport`, `L2TP NAT-T` и `L2TP попытки и коды`: код отказа RasClient указывает на этап (см. таблицу ниже) |
| L2TP висит в «Подключение…» в GUI, в журнале RasClient только повторы 20221/20222/20227 с кодом 0, `RasEnumConnections` показывает 0 активных, в IPC-состоянии `connecting` | Служба и `rasdial` используют разные профили: экспериментальный драйвер службы создаёт свою запись и вызывает `RasDialW` с пустым путём телефонной книги, а профиль из GUI `--cli l2tp` живёт в пользовательской телефонной книге. Пока драйвер не приведён к системному пути, туннель поднимайте через `rasdial`/`--cli l2tp`, а не через кнопку службы; причина требует подтверждения на живой попытке |
| L2TP зависает на «Проверка подлинности» (ошибки 691) | неверные логин/пароль; учётная запись должна быть в том же хабе SoftEther, к которому подключён L2TP-листенер |
| Синхронизация пишет `vpncmd: Error occurred. (Error code: 152) TLS handshake has failed.` | `cslvpn-wg-sync` не смог прочитать состояние SoftEther (тот перезапускался или ещё не поднялся), поэтому `IPsecEnable` **не применялся**. Дождитесь `systemctl is-active softether-vpnserver`, затем повторите `systemctl start cslvpn-wg-sync` и проверьте `IPsecGet` |
| L2TP просит логин, а имя сети (`testminsk` и т. п.) не подходит | в SoftEther логин участника — `u<8 hex>` (например `u9e54f7e2`); имя сети логином не является. L2TP всегда садится в хаб из `/DEFAULTHUB`, а синхронизация ставит туда хаб **первой активной сети** с протоколом `softether-l2tp`. Проверка: `vpncmd localhost /SERVER /HUB:CSL_TEST /CMD:UserList` |
| Код 811, затем 789 у L2TP/IPsec | это `ERROR_VPN_BAD_PSK` и `ERROR_OAKLEY_GENERAL_PROCESSING`: не совпал PSK. В стеке `softether` ключ **один на весь узел** (`CSLVPN_L2TP_PSK` в `/etc/cslvpn/server.env`, 9 символов — норма), в стеке `native` — свой у каждой сети. Порты при этой паре кодов ни при чём: IKE-пакеты до сервера доходят |
| Код 789 без 811 | PSK совпал, но ломается согласование: чаще блокировка UDP 500/4500, NAT-T (`AssumeUDPEncapsulationContextOnSendRule` = 1 или 2) или несовпадение IKE-предложений |
| Код 809 / 800 | сервер не отвечает: закрыты `500/4500/1701 udp` (файрвол, NAT, провайдер) или L2TP-листенер не слушает |
| Код 788 / 792 / 793 | IPsec-параметры не совпали или истёк таймаут согласования |
