<div align="center">

<img src="./docs/icon.svg" alt="Antigravity Bridge" width="76" height="76" />

# Antigravity Bridge

**Защищённый веб-мост для удалённого управления локальным Google Antigravity 2 с телефона**

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=arsennnnny_antigravity-bridge&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=arsennnnny_antigravity-bridge)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=arsennnnny_antigravity-bridge&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=arsennnnny_antigravity-bridge)
[![Vulnerabilities](https://sonarcloud.io/api/project_badges/measure?project=arsennnnny_antigravity-bridge&metric=vulnerabilities)](https://sonarcloud.io/summary/new_code?id=arsennnnny_antigravity-bridge)
[![Bugs](https://sonarcloud.io/api/project_badges/measure?project=arsennnnny_antigravity-bridge&metric=bugs)](https://sonarcloud.io/summary/new_code?id=arsennnnny_antigravity-bridge)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![Node.js](https://img.shields.io/badge/Node.js-22%2B-339933)
![Platforms](https://img.shields.io/badge/OS-Windows%20%7C%20Linux%20%7C%20macOS-blue)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

[Открыть веб-приложение](https://arsennnnny.github.io/antigravity-bridge/) · [Модель безопасности](./SECURITY.md) · [Отчёт SonarQube Cloud](https://sonarcloud.io/project/overview?id=arsennnnny_antigravity-bridge)

</div>

---

## Что это такое

**Antigravity Bridge** позволяет подключиться к вашему домашнему ПК с запущенным **Google Antigravity 2** прямо с iPhone или Android — создавать новые переписки, продолжать существующие, выбирать модели и видеть ответы агента в реальном времени.

При этом:
- **Фронтенд** размещается на статическом **GitHub Pages** (`docs/`) и **не содержит ни одного секрета** (ни паролей, ни 2FA-ключей, ни адреса вашего ПК).
- **Бэкенд** работает локально на вашем ПК как официальный **Antigravity Sidecar**, слушает строго `127.0.0.1:8787`, написан на чистом **Node.js 22 без единой сторонней npm-зависимости** и поддерживает **Windows, Linux и macOS**.

---

## Возможности

- **Настоящая интеграция с Antigravity 2** — официальные `ConversationService` и `agentapi --as-user`: все переписки и сообщения синхронизируются прямо с окном Antigravity 2 на вашем ПК.
- **Выбор моделей на сайте** — `Gemini 4 Neon` (`XHigh / High / Medium / Low`), `Claude Opus 5.5`, `Gemini 4 Hydrogen`, а также уровни `Pro / Flash / Flash Lite` с сохранением выбора.
- **Минималистичный мобильный PWA-интерфейс** — устанавливается на экран «Домой» iPhone и Android как отдельное приложение без адресной строки, с тёмной OLED-темой, защитой от автозума iOS (`16px`) и копированием блоков кода.
- **Двухфакторная защита (пароль + Google Authenticator)** — `scrypt` (`N=65536`) + TOTP RFC 6238 с защитой от повтора кода (anti-replay) + 8 одноразовых резервных кодов.
- **Доверенные устройства (30 дней)** — опциональное запоминание телефона с обязательной ротацией 256-битного токена при каждом автологине и мгновенным сбросом всех устройств кнопкой **«Сбросить все»**.
- **Кроссплатформенность** — готовые установщики для **Windows 10/11** (`PowerShell`) и **Linux / macOS** (`Bash`).

---

## Архитектура

```mermaid
flowchart LR
    Phone["📱 Телефон (PWA)\nGitHub Pages (docs/)\n0 секретов · Strict CSP · 0 innerHTML"]
    Tunnel["🔒 Постоянный HTTPS\nTailscale Funnel / Cloudflare Tunnel"]
    Bridge["🛡️ Локальный бэкенд-sidecar (ПК)\n127.0.0.1:8787 · Node.js 22 (0 deps)\nscrypt + Google Auth 2FA + Rate Limit"]
    AG["⚡ Google Antigravity 2\nConversationService + agentapi --as-user"]

    Phone -- "HTTPS + Bearer Token" --> Tunnel
    Tunnel -- "localhost" --> Bridge
    Bridge -- "Official Local API" --> AG
```

---

## Безопасность

Код проверен в **SonarQube Cloud** (**Quality Gate: PASSED**, рейтинг **A / A / A** — `0` уязвимостей, `0` Security Hotspots, `0` багов, `0` Code Smells) и покрыт **18 автотестами безопасности**.

| Уровень защиты | Реализация |
| --- | --- |
| **Ноль секретов в Git** | Хэш пароля, TOTP-секрет, резервные коды и доверенные устройства хранятся только локально в `~/.config/antigravity-bridge/auth.json` (`0600` на Linux/macOS, owner-only NTFS ACL на Windows). |
| **Пароль + 2FA** | `crypto.scrypt` (`N=65536, r=8, p=1`, 32-байтная соль, constant-time сравнение + защита от timing-атак) + 6-значный **Google Authenticator (TOTP RFC 6238)** с постоянной защитой от повторного использования кода. |
| **Защита от брутфорса** | Per-IP и глобальный sliding-window rate-limiter с экспоненциальной блокировкой (`429 Retry-After`) + автосгорание 2FA-челленджа после 3 неверных попыток. |
| **Сессии и устройства** | 256-битные случайные токены (на сервере хранится только SHA-256 хэш), привязка к `User-Agent`, idle-таймаут 30 мин, ротация токена устройства при каждом входе. |
| **Защита от XSS / инъекций** | Ноль `innerHTML`/`eval`/внешних CDN, строгий CSP `connect-src https:`, безопасный DOM-рендер Markdown (блокировка `javascript:`/`data:`), строгая проверка UUID против Path Traversal, `execFile(..., { shell: false })` с `--`. |
| **Безопасный PWA-кэш** | `sw.js` кэширует исключительно статическую оболочку своего origin и полностью игнорирует API-запросы и токены. |

Подробнее — в [SECURITY.md](./SECURITY.md).

---

## Установка на Windows (10 / 11)

### Требования
- Установленный **Google Antigravity 2**
- **Node.js 22+** (`winget install OpenJS.NodeJS.LTS`)
- **Tailscale** для бесплатного постоянного HTTPS-адреса (`winget install Tailscale.Tailscale`)

### Шаг 1. Скачайте проект и запустите установщик
Откройте **PowerShell**:
```powershell
git clone https://github.com/arsennnnny/antigravity-bridge.git
cd antigravity-bridge
powershell -ExecutionPolicy Bypass -File .\scripts\install-windows.ps1
```
*(Если вы используете свой форк GitHub Pages, передайте `-AllowedOrigin "https://<ваш-логин>.github.io"`.)*

Скрипт автоматически:
1. Проверит версию Node.js 22+.
2. Запустит мастер создания логина, пароля (мин. 12 символов) и привязки **Google Authenticator** (покажет QR-код прямо в терминале + 8 одноразовых резервных кодов).
3. Ограничит права NTFS на `%USERPROFILE%\.config\antigravity-bridge` только для вашего пользователя Windows (`icacls`).
4. Зарегистрирует sidecar в `%USERPROFILE%\.gemini\config\sidecars\antigravity-bridge\sidecar.json` и включит его в `config.json`.

### Шаг 2. Перезапустите Antigravity 2
Полностью закройте и снова откройте **Antigravity 2** — мост запустится в фоне автоматически. Проверка в PowerShell:
```powershell
curl.exe http://127.0.0.1:8787/api/health
# Ответ: {"ok":true}
```

### Шаг 3. Включите постоянный HTTPS через Tailscale Funnel
1. Откройте [login.tailscale.com/admin/dns](https://login.tailscale.com/admin/dns) и включите **MagicDNS** + **HTTPS Certificates** (Enable HTTPS).
2. В **PowerShell (от имени администратора)** выполните:
   ```powershell
   tailscale up
   tailscale funnel --bg --https=443 http://127.0.0.1:8787
   tailscale funnel status
   ```
3. Скопируйте выданный постоянный адрес вида `https://<имя-пк>.<tailnet>.ts.net`. Он **не меняется после перезагрузки Windows** (Tailscale на Windows работает как системная служба и сам поднимает Funnel при старте).

---

## Установка на Linux / macOS

### Требования
- **Google Antigravity 2**, **Node.js 22+**, **Tailscale**

### Шаг 1. Клонируйте репозиторий и запустите установщик
```bash
git clone https://github.com/arsennnnny/antigravity-bridge.git
cd antigravity-bridge
chmod +x scripts/install-linux.sh
./scripts/install-linux.sh
```
*(Для своего форка: `BRIDGE_ALLOWED_ORIGINS="https://<ваш-логин>.github.io" ./scripts/install-linux.sh`.)*

### Шаг 2. Перезапустите Antigravity 2
Полностью перезапустите Antigravity 2 и проверьте локальный мост:
```bash
curl http://127.0.0.1:8787/api/health
# Ответ: {"ok":true}
```

### Шаг 3. Включите постоянный HTTPS через Tailscale Funnel
1. Включите **MagicDNS** и **HTTPS Certificates** в [login.tailscale.com/admin/dns](https://login.tailscale.com/admin/dns).
2. Выполните:
   ```bash
   sudo systemctl enable --now tailscaled
   sudo tailscale up
   sudo tailscale funnel --bg --https=443 http://127.0.0.1:8787
   tailscale funnel status
   ```
   *(На Fedora при использовании `tailscale serve` дополнительно откройте доверенный интерфейс: `sudo firewall-cmd --zone=trusted --add-interface=tailscale0 --permanent && sudo firewall-cmd --reload`.)*

---

## Альтернатива Tailscale: Cloudflare Tunnel

Если нужен доступ через Cloudflare Tunnel (работает поверх любого VPN по IPv4 HTTP/2):
- **Временный Quick Tunnel (адрес меняется после перезагрузки):**
  ```bash
  npm run tunnel
  ```
- **Постоянный Named Tunnel (со своим доменом в Cloudflare Zero Trust):**
  Задайте переменную окружения `CLOUDFLARE_TUNNEL_TOKEN` и запустите `npm run tunnel`.

---

## Установка на телефон как веб-приложение (PWA)

На телефоне **не нужен Tailscale** (при использовании Tailscale Funnel или Cloudflare Tunnel) — работает с любого мобильного интернета и Wi-Fi.

### iPhone (iOS)
1. Откройте **https://arsennnnny.github.io/antigravity-bridge/** в **Safari** *(или Chrome)*.
2. Нажмите кнопку **«Поделиться»** → **«На экран „Домой“»** → **«Добавить»**.
3. Запустите иконку **Antigravity** с рабочего стола.

### Android
1. Откройте **https://arsennnnny.github.io/antigravity-bridge/** в **Chrome**.
2. Нажмите **«Установить приложение»** в меню браузера (или в боковом меню сайта).

---

## Использование

1. **Первый вход:**
   - **Адрес моста:** вставьте ваш постоянный URL `https://<ваш-пк>.<tailnet>.ts.net` (сохраняется на телефоне).
   - **Логин и пароль:** введённые при `npm run setup`.
   - **Код 2FA:** 6 цифр из **Google Authenticator** + оставьте галочку **«Запомнить это устройство (30 дней)»**, чтобы больше не вводить пароль и код при каждом открытии.
2. **Работа с Antigravity 2:**
   - Выберите модель в компактном переключателе прямо в поле ввода (`Gemini 4 Neon · High / XHigh / Medium / Low`, `Claude Opus 5.5` и др.).
   - Напишите задачу — в Antigravity 2 на вашем ПК сразу создастся новая переписка.
   - Нажмите `☰` слева сверху, чтобы переключаться между существующими переписками, обновлять список или отправить переписку в архив.
3. **Экстренная безопасность:**
   - Если потеряли телефон — нажмите **«Сбросить все»** с любого другого устройства (или удалите массив `trustedDevices` в `~/.config/antigravity-bridge/auth.json` на ПК и перезапустите Antigravity 2).
   - Если потеряли доступ к Google Authenticator — введите на шаге 2FA любой из 8 сохранённых одноразовых резервных кодов формата `XXXX-XXXX-XXXX-XXXX`.

---

## Публикация своего форка на GitHub Pages

1. Сделайте **Fork** этого репозитория.
2. Откройте **Settings → Pages** → выберите **Source: Deploy from a branch** → ветка `main`, папка **`/docs`** → **Save** *(либо **Source: GitHub Actions**)*.
3. При установке на ПК укажите ваш домен GitHub Pages в `BRIDGE_ALLOWED_ORIGINS="https://<ваш-логин>.github.io"` (для строгого CORS).

---

## Структура проекта

```text
antigravity-bridge/
├── docs/                        # Статический PWA-фронтенд (GitHub Pages)
│   ├── index.html               # Минималистичный мобильный UI + Strict CSP
│   ├── styles.css               # OLED-тёмная тема + iOS safe-area
│   ├── app.js                   # Логика 2FA, автологина, чатов и выбора моделей
│   ├── markdown.js              # Zero-XSS рендер Markdown (createElement/textContent)
│   ├── sw.js                    # Безопасный Service Worker (только статика)
│   ├── manifest.webmanifest     # PWA-манифест
│   └── icon*.png / icon.svg     # Иконки iOS / Android
├── server/                      # Локальный бэкенд на ПК (Node.js 22, 0 deps)
│   ├── index.mjs                # Точка входа (fail-closed, только 127.0.0.1)
│   ├── app.mjs                  # HTTP-роутер, CORS/PNA, лимиты, заголовки
│   ├── auth.mjs                 # scrypt, TOTP RFC 6238, anti-replay, доверенные устройства
│   ├── rate-limit.mjs           # Sliding-window rate-limit + блокировка брутфорса
│   ├── antigravity.mjs          # Адаптер ConversationService + agentapi + transcript.jsonl
│   ├── setup.mjs                # Интерактивный мастер пароля и Google Authenticator
│   ├── qr.mjs                   # Локальный генератор QR-кодов в терминале (без сети)
│   ├── register-sidecar.mjs     # Кроссплатформенный регистратор sidecar (Win/Linux/macOS)
│   └── start-tunnel.mjs         # Лаунчер Cloudflare Tunnel по IPv4 HTTP/2
├── scripts/
│   ├── install-windows.ps1      # 1-клик установщик для Windows 10/11
│   └── install-linux.sh         # 1-клик установщик для Linux / macOS
└── test/                        # 18 автотестов безопасности (node:test)
```

---

## Запуск тестов безопасности

```bash
npm test
```

## Частые проблемы

- **«Не удалось подключиться к ПК»:** проверьте, что ПК не спит, Antigravity 2 запущен (`curl http://127.0.0.1:8787/api/health` → `{"ok":true}`) и туннель активен (`tailscale funnel status`).
- **На ПК запущен другой VPN (например, Amnezia VPN):** используйте **Tailscale Funnel** (`tailscale funnel --bg --https=443 http://127.0.0.1:8787`), а не приватный `tailscale serve` — Funnel работает через публичный DNS и не требует включать Tailscale на телефоне.
- **Код Google Authenticator не подходит:** проверьте синхронизацию системного времени на ПК и телефоне; каждый 6-значный код одноразовый (дождитесь следующего 30-секундного интервала).
- **Сброс пароля или 2FA:** повторно запустите `npm run setup` на ПК и перезапустите Antigravity 2.

---
p.s. для win и macos программу тестировала нейросеть
## Лицензия

[MIT](./LICENSE)
