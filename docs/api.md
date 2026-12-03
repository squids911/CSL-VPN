# API CSL-VPN

Базовый URL: `https://v.csl.by`. Интерактивная документация: `/api/docs` (OpenAPI).
Формат — JSON, кодировка UTF-8. Ошибки: `{"detail": "текст"}` с HTTP-кодом.

## Публичные маршруты (клиенты)

### `GET /api/v1/networks`
Список сетей для выпадающего меню установщика. Скрытые сети не показываются.

```json
[
  {
    "slug": "ofis-minsk",
    "name": "Офис Минск",
    "cidr": "10.90.0.0/24",
    "description": "Основной офис",
    "allow_internet": true,
    "protocols": ["wireguard", "softether-sstp", "softether-l2tp"],
    "members": 12,
    "online": 7
  }
]
```

### `POST /api/v1/networks/request` → `202`
Заявка «создать новую сеть» (кнопка «＋ Добавить новую сеть» в установщике).
Сеть создаётся только после одобрения администратором.

```json
{"name": "Сеть склада", "cidr": "10.100.0.0/24", "description": "WMS", "email": "a@csl.by"}
```

Ошибки: `409` — подсеть пересекается с существующей или дубль заявки; `422` — некорректный CIDR.

### `POST /api/v1/enroll`
Регистрация устройства и выдача профилей.

```json
{
  "network_slug": "ofis-minsk",
  "hostname": "DESKTOP-7Q2",
  "device_os": "windows",
  "device_arch": "x64",
  "device_id": "HWID-стабильный-идентификатор",
  "protocol": "wireguard",
  "token": "код-приглашения (для скрытых сетей обязателен)",
  "email": "user@csl.by"
}
```

Ответ:

```json
{
  "member_id": 42,
  "network": {"slug": "ofis-minsk", "name": "Офис Минск", "cidr": "10.90.0.0/24"},
  "vpn_ip": "10.90.0.15",
  "gateway": "10.90.0.1",
  "dns": "10.90.0.1, 1.1.1.1",
  "agent_token": "member:42|agent|1764...",
  "active_protocol": "wireguard",
  "configs": {
    "wireguard": {"filename": "cslvpn-ofis-minsk-DESKTOP-7Q2.conf", "config": "...", "description": "..."},
    "softether-sstp": {"filename": "...", "config": "...", "description": "..."}
  }
}
```

Коды: `403` — токен недействителен/сеть скрытая; `404` — сеть не найдена.

### `POST /api/v1/heartbeat` 🔒
```json
{"member_id": 42, "rx_bytes": 10240, "tx_bytes": 4096, "endpoint": "95.46.1.2:51820", "protocol": "wireguard"}
```
Обновляет статус, трафик и endpoint. Ответ: `{"ok": true, "server_time": "...", "vpn_ip": "..."}`.

### `GET /api/v1/me` 🔒
Профиль устройства: сеть, IP, протокол, срок действия.

### `POST /api/v1/config` 🔒
Повторная выдача профилей и/или смена протокола:
`{"member_id": 42, "protocol": "softether-sstp"}`.

🔒 — заголовок `Authorization: Bearer <agent_token>`.

## Административный API

Заголовок `Authorization: Bearer <admin_token>`. Токен выдаётся на странице `/settings`
(время жизни 12 часов), также может быть сгенерирован программно
`make_api_token(username, scope="admin")`.

| Маршрут | Описание |
|---|---|
| `GET /api/admin/overview` | сводка: сети, устройства, онлайн |
| `GET /api/admin/members?network=<slug>` | список устройств |

## Админ-панель (HTML)

| Путь | Назначение |
|---|---|
| `/` | дашборд |
| `/networks`, `/networks/{id}` | сети, параметры, серверные конфиги |
| `/members`, `/members/{id}` | устройства, блокировка, перевыпуск ключей |
| `/requests` | заявки на новые сети (одобрить/отклонить) |
| `/tokens` | коды приглашения |
| `/audit`, `/audit.csv` | журнал событий |
| `/download` | сборки клиента |

## Пример: регистрация из PowerShell (Windows)

```powershell
$body = @{ network_slug="ofis-minsk"; hostname=$env:COMPUTERNAME; device_os="windows";
           device_id=(Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Cryptography).MachineGuid;
           protocol="wireguard" } | ConvertTo-Json
$r = Invoke-RestMethod -Method Post -Uri https://v.csl.by/api/v1/enroll -Body $body -ContentType application/json
$r.configs.wireguard.config | Out-File "$env:ProgramData\CSL-VPN\cslvpn.conf" -Encoding ascii
```

## Ошибки и лимиты

| Код | Причина |
|---|---|
| 401 | нет/истёк токен |
| 403 | устройство заблокировано, истёк срок, неверный токен/сеть скрытая |
| 404 | сеть/устройство не найдено |
| 409 | конфликт (пересечение подсетей, дубль) |
| 422 | невалидные данные (CIDR, неизвестный протокол) |

Рекомендуется ограничить частоту enroll/heartbeat на nginx (`limit_req`) и включить fail2ban.
