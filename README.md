# 🛡️ AutoSec Recon & Web Auditor

![Node.js](https://img.shields.io/badge/Node.js-v18.13%2B-green?logo=nodedotjs)
![Bash](https://img.shields.io/badge/Shell-Bash-4EAA25?logo=gnu-bash)
![Platform](https://img.shields.io/badge/OS-macOS%20%7C%20Linux-lightgrey)
![License](https://img.shields.io/badge/License-MIT-blue)

**AutoSec Recon & Web Auditor** — это автоматизированный инструментарий для проведения разведки инфраструктуры (Reconnaissance) и комплексного аудита безопасности веб-приложений. Пайплайн объединяет популярные утилиты командной строки и Node.js-скрипты, формируя наглядный автономный HTML-отчёт (дашборд) по завершении работы.

---

## 🚀 Основные возможности

### 1. Инфраструктурный Recon (`scanner.js`)
* **Поиск поддоменов**: Сбор поддоменов с помощью `subfinder`.
* **DNS-аудит и Почтовая безопасность**:
  * Проверка наличия и конфигурации **SPF** и **DMARC** записей (только чтение DNS, без HTTP-запросов и отправки почты). Чанки одной TXT-записи из ответа `dns.resolveTxt` склеиваются без разделителя в порядке следования, поэтому длинные SPF/DMARC/MTA-STS/TLS-RPT-записи разбираются целиком; плоский массив строк по-прежнему поддерживается.
  * Детект нескольких SPF-записей, политик `+all`, `~all`/`?all`, отсутствия `all` и превышения лимита **10 DNS-lookup** (`include`/`a`/`mx`/`ptr`/`exists`/`redirect`; `ip4`/`ip6`/`all`/`exp=` не считаются).
  * Для DMARC: политика `p=none`, неполное применение `pct<100`, отсутствие `rua` (адреса агрегированных отчётов); `policy`, `pct`, `rua` и число lookup попадают в `summary.json` и DNS-секцию отчёта.
  * **CAA**, **MTA-STS** (`_mta-sts.<domain>`, `v=STSv1`) и **TLS-RPT** (`_smtp._tls.<domain>`, `v=TLSRPTv1`): проверяется только наличие/разбор DNS-записи (находки `dns.caa.missing`, `dns.mta-sts.missing`, `dns.tls-rpt.missing`). HTTPS-политика MTA-STS (`/.well-known/mta-sts.txt`) не запрашивается и проверяется вручную; отсутствие `dns.resolveCaa` или ошибка DNS не роняют скан.
  * Анализ **CNAME всех поддоменов** на **Subdomain Takeover** (GitHub Pages, Heroku, AWS S3 / S3 Website, Azure, Zendesk, Shopify, Bitbucket, Netlify, Vercel, Surge, Unbounce, Fastly, Pantheon, Ghost, Readme.io, Statuspage и др.): обход CNAME-цепочек до 5 шагов с детектом циклов, `chain`/`reason` в `summary.dnsAudit.cnames`. Подтверждённый takeover (`takeoverRisk: true`, critical-находка `takeover.<subdomain>`) ставится только при реальном отсутствии цели у провайдера (`NXDOMAIN`/`ENOTFOUND`/`ENODATA` и нет A/AAAA); временные ошибки DNS (`SERVFAIL`, `ETIMEDOUT`, `ECONNREFUSED` и т.п.) дают `reason: "unresolved-transient"` и не считаются takeover; список fingerprint'ов требует сопровождения.
* **Проверка доступности хостов**: Валидация живых HTTP/HTTPS узлов через `httpx -json -status-code -tech-detect`; в `summary.hosts` сохраняется структурированный инвентарь (`url`, `status`, `title`, `tech`, `webserver`, `cdn`, `host`, `ip`) с дедупликацией/лимитом и фильтром домена, а `summary.liveHosts` остаётся обратносовместимым списком URL для TLS/заголовков. Хранятся только поля, которые вернул httpx (без сырых заголовков/тел ответов); query/fragment из URL удаляются, при старом текстовом формате работает fallback-парсер.
* **DNS Резолвинг**: Получение IP-адресов с помощью `dnsx`.
* **Сканирование портов**: Сканирование портов и определение версий сервисов через `nmap` с таймаутами на хост; структурированный разбор XML (`hosts`/`nmapHosts`, `openPorts`) с hostnames, CPE, tunnel/method/extraInfo и фильтром только открытых портов.
* **Автогенерация Metasploit RC**: Создание `.rc`-скрипта с санитизацией данных из баннеров сервисов.

### 2. Глубокий веб-аудит (`web_scanner.js`)
* **TLS-аудит**: Проверка сертификатов на apex и всех живых хостах (до 25): цепочка, срок действия, предупреждение об истечении менее чем за 30 дней, отдельный статус по каждому хосту в отчёте. Дополнительно для валидных хостов отдельными handshake без HTTP-данных проверяется поддержка устаревших TLS 1.0/1.1 (`weakProtocols` в `summary.tlsHosts`, находка `tls.weak-protocol:<host>` severity `medium`, рекомендация отключить TLS < 1.2). Из сертификатов извлекаются DNS-имена SAN (`san` в `summary.tlsHosts`), а в `summary.certSubdomains` собираются уникальные same-scope кандидаты без wildcard/IP; SAN-хосты не добавляются в `liveHosts` и не проверяются автоматически в этом прогоне — это пассивный кандидат для следующего запуска или ручной проверки.
* **Анализ HTTP-заголовков безопасности**: Проверка `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `CSP` и `Referrer-Policy` на apex-домене и живых поддоменах (до 25 хостов).
* **Профили аутентификации и роли**: Отдельные cookie/заголовки/token для `guest`, `user`, `admin` (или своих ролей), активный профиль через `--auth-profile` и сравнение ответов между ролями с изоляцией учётных данных.
* **Фаззинг веб-ресурсов**: Поиск скрытых каталогов и чувствительных файлов (`.env`, `.git`, `wp-config.php` и др.) с помощью `ffuf`, ограничением скорости и фильтрацией по кодам ответа. Опционально `ffuf.extensions` добавляет перебор расширений (`-e`, по умолчанию список пуст — поведение как раньше); JSON-вывод разбирается безопасно (`url/status/length/redirectLocation/contentType/words/lines/durationMs/input/position`, без тел и заголовков, дедупликация и лимит `ffuf.maxResults`).
* **Детекция CMS и стека**: Эвристическое определение CMS (Next.js, WordPress, 1C-Bitrix, Drupal, Joomla, Shopify, Nuxt, Tilda) и веб-сервера; учитываются HTML-маркеры, заголовки, cookie и `meta generator`, список признаков с уверенностью сохраняется в `cmsDetails`.
* **Краулер ссылок и форм**: Same-origin обход с учётом `robots.txt` и `sitemap.xml`, ограничение глубины и числа страниц, инвентарь страниц, ссылок, форм, внешних JS и query-параметров (в едином `inventory.json`). Источники URL: `<a href>`, `<area href>`, `<iframe src>`, `<frame src>`, `<embed src>`, `<object data>`, `<meta http-equiv="refresh">` (без выполнения) и первый валидный `<base href>` для разрешения относительных ссылок, `action` форм и `src` внешних скриптов (inline-скрипты и абсолютные URL не меняются, чужие origin не запрашиваются); `#`, `javascript:`, `mailto:`, `tel:`, `data:`, `blob:` пропускаются. Формы не отправляются; пароль в GET-форме и HTTP-action помечаются находками.
* **JS endpoints**: Извлечение same-origin API-путей и параметров из `fetch`/`axios`/jQuery/XHR, URL-свойств и шаблонов (`:id`, `${id}`) во всех crawled-скриптах и inline-блоках; дедупликация и вывод в отчёте.
* **API discovery**: Поиск OpenAPI/Swagger-схем (JSON) по фиксированным путям и дополнительно по same-origin кандидатам из JS-endpoint'ов и ссылок/форм краулера (`openapi|swagger|api-docs` с `.json`/без расширения или `.json` рядом с API-путём; до 10 дополнительных кандидатов, дедупликация, robots/лимиты размера); у найденной схемы сохраняется `source`: `path`/`js`/`crawl-link`/`crawl-form`. GraphQL introspection (read-only `GET` с `query=`, лимит `api.maxSpecBytes`) выполняется по фиксированным `graphqlPaths` и дополнительно по same-origin кандидатам из JS-endpoint'ов и ссылок/форм краулера, у которых в пути есть точный сегмент `graphql` или `gql` (например, `/api/graphql/v2`, `/gql/query`; `mygraphql` не подходит): дедупликация с фиксированными путями, robots, до 10 дополнительных кандидатов (константа `maxExtraGraphqlPaths`, без CLI-флага); у записи `graphql` сохраняется `source`: `path`/`js`/`crawl-link`/`crawl-form`; id находок `api.graphql-introspection.*` не менялись. Проверка типовых API-путей и endpoint'ов из JS/краулера через `OPTIONS`/`GET`; в `parameters` операции попадают имена параметров, полей `requestBody.content[*].schema` (через локальные `$ref`, глубина 2, лимит), ключи `example` (только имена, без значений), а также Swagger 2.0 `in: body` properties и `formData` names — без значений и секретов. Сохранение схемы, методов и параметров в `api.json`; YAML-спецификации не парсятся без отдельной зависимости.
* **Инвентарь технологий**: Версии nginx/Apache/Node.js/PHP/WordPress/Next.js и других компонентов из заголовков, cookie и HTML; точные версии клиентских JS-библиотек (`jquery`, `lodash`, `bootstrap`, `moment`, `handlebars`, `vue`, `react`, `underscore`) из имён script/preload URL и CDN-путей; JS-чанки из HTML (`<script src>`/preload), `crawl.scripts`, build-манифестов и содержимого уже загруженных скриптов/source maps (строки и dynamic import с same-origin путями `static/chunks`, `static/js`, `assets/chunks`, `_next/static`, до 50 ссылок на источник, в `chunks` с `source: "script-content"`, без дополнительных сетевых запросов, общий лимит `inventory.maxChunks`); Next.js build data и манифесты; офлайн-кэш CVE/OSV с точным сопоставлением версий и `npm audit` для локального проекта (`tech.json`).
* **Единый инвентарь**: `inventory.json` объединяет URL-индекс, параметры, формы, ссылки, JS-endpoint'ы, API discovery и технологии; структура описана JSON Schema (`INVENTORY_SCHEMA`) и проверяется при записи.
* **Фреймворк проверок**: Реестр пассивных и активных проверок, выбор через `--check`, `--dry-run` и `--active`; evidence capture с маскированием секретных заголовков, URL/query-параметров, токенов, cookie и PII (`lib/evidence.js`), лимит запросов на проверку и общий rate limit.
* **Пассивные клиентские проверки**: CSP (unsafe-inline/unsafe-eval/wildcard, object-src, base-uri), HSTS (max-age, includeSubDomains), clickjacking (X-Frame-Options/CSP frame-ancestors), CORS (отражение Origin, credentials, wildcard), cookie-флаги (Secure/HttpOnly/SameSite/префиксы), open redirect по параметрам из инвентаря и CSRF-токены в формах. Дубли с этапом `headers` снимаются: канонические находки — `checks.csp.missing`, `checks.hsts.missing`, `checks.clickjacking.missing`; старая `header.*` удаляется из `summary.findings`, её evidence с хостами объединяется в `checks.*`, и `checks.json` синхронизируется. Если соответствующая проверка не запускалась или не дала находку, старая `header.*` остаётся.
* **Reflected XSS (active)**: Подстановка уникального HTML/JS payload в query-параметры из инвентаря и подтверждение неэкранированного отражения в HTML; только `GET`, запускается явно через `--active`.
* **SQLi (active, safe mode)**: Error-based поиск сигнатур SQL-ошибок относительно baseline и time-based проверка `SLEEP`/`pg_sleep`/`WAITFOR` с повторным подтверждением задержки; только `GET`, требует `--active`.
* **Path traversal/LFI (active)**: Подстановка относительных и абсолютных traversal-payload'ов в query-параметры из инвентаря, проверка сигнатур `/etc/passwd` и `win.ini` относительно baseline и подтверждение повторным запросом; только `GET`, требует `--active`.
* **SSRF (active, OOB)**: Подстановка URL локального OOB-listener'а с уникальным токеном в query-параметры из инвентаря; находка создаётся только по фактическому callback от целевого сервера. По умолчанию listener слушает `127.0.0.1`, внешние адреса — явный opt-in через `checks.ssrf`.
* **Контроль доступа (active/passive)**: `access.forced-browsing` проверяет чувствительные пути из `robots.txt`/inventory под гостевым профилем, `access.idor` сравнивает ответы ролей на URL с идентификаторами объектов и строит роль-матрицу, `access.methods` через `OPTIONS` ищет TRACE/TRACK и неожиданные state-changing методы, `access.mass-assignment` пассивно ищет привилегированные поля в write-формах и endpoint'ах. Изменяющие запросы не отправляются.
* **Аутентификация и сессии**: `auth.jwt` пассивно собирает JWT из cookie/ответа/URL и проверяет `alg:none`, отсутствие подписи и `exp`; `auth.session` ищет токены в query-параметрах, слишком широкий `Domain` у session-cookie и добавляет info-чек-лист ручной проверки session fixation/logout/MFA; `auth.login-surface` пассивно помечает info-находкой login/signin/auth/admin-пути со статусом 2xx из результатов FFUF и `inventory.urls` (без запросов и query в evidence); `auth.default-creds` — активная проверка паролей по умолчанию с двойным opt-in (`--active` + `checks.auth.defaultCreds=true`), лимитом попыток и паузой. Значения токенов, cookie и паролей не сохраняются.
* **Загрузка файлов и race conditions**: `upload.surface` пассивно находит file-формы, multipart-enctype и upload-endpoint'ы, `upload.probe` (opt-in: `--active` + `checks.upload.probe=true`) загружает только безвредный `text/plain` `.txt` с маркером и напоминает удалить файл вручную; `race.surface` пассивно помечает купоны/переводы/оплату/голосования/приглашения для **ручной** проверки гонок. Активные параллельные state-changing запросы не отправляются.
* **Зависимости и CVE**: `cve.inventory` пассивно превращает в находки точные совпадения из офлайн-кэша OSV/NVD и `npm audit` локального проекта (`--advisories`, `--project`), всегда указывая версию и источник; `cve.nuclei` — активная двойная opt-in проверка (`--active` + `checks.cve.nuclei=true`), запускающая nuclei только по CVE-шаблонам без interactsh и intrusive/bruteforce/fuzz/dos. Результат nuclei считается кандидатом на ручное подтверждение.
* **JS-OSINT Разведка**: Скачивание внешних и инлайн JavaScript-файлов и source maps (директива `sourceMappingURL` в строковых и блочных комментариях; при её отсутствии — fallback `<script>.map`; только same-origin, `data:` и внешние URL отбрасываются, один map-URL не загружается дважды). Поиск:
  * Путей API (`/api/v1/...`).
  * Известных форматов секретов: AWS Access Key ID (`AKIA...`), GitHub token (`ghp_/gho_/ghu_/ghs_/ghr_...`), Slack token (`xox[baprs]-...`), Google API key (`AIza...`), приватные ключи (`-----BEGIN ... PRIVATE KEY-----` без тела), токены Telegram-ботов.
  * Обобщённых `Potential Key`/`secret`/`token`/`api_key` c порогом энтропии.
  * Сырые значения секретов не сохраняются и не попадают в `summary.json`, `findings.json`, `report.html` и экспорт: в matches/evidence используются маскированные маркеры `[redacted]`, `[redacted-aws]`, `[redacted-github]`, `[redacted-slack]`, `[redacted-google]`, `[redacted-private-key]`, `[redacted-telegram-token]`, параметры URL скриптов маскируются. Новые форматы дают находки `js.secret.<kind>.<script>` (severity не ниже high; приватный ключ — critical), прежние `js.key.<script>` и `js.telegram.<script>` сохранены. Source map v3 разбирается безопасно (`parseSourceMap`): при наличии `sourcesContent` каждый исходник сканируется отдельно с безопасной стабильной меткой `<URL map>#source-<индекс>`, JSON-экранирование и Unicode-последовательности декодируются, а исходники не сохраняются в summary/отчёт; лимиты — 100 исходников и 2 МБ общего содержимого, нестроковые/пустые значения игнорируются. При отсутствии `sourcesContent` или невалидном JSON сохраняется прежний fallback сканирования сырого текста map; лимиты `js.maxScripts`/`js.maxBytes` не ослабляются. Дедупликация совпадений `type:match` и лимит совпадений считаются в пределах одного источника (скрипта, inline-блока или исходника из `sourcesContent`): повторы внутри источника схлопываются, а одинаковый тип секрета/API-пути из разных скриптов даёт отдельные записи `summary.jsSecrets` и находки с id, привязанным к URL соответствующего скрипта. Сами ID находок, формат `jsSecrets` и маскирование не меняются; endpoint'ы по-прежнему дедуплицируются глобально по URL.

### 3. Автономный HTML-отчёт
* Полностью автономный отчёт: CSS и SVG-диаграммы встроены в HTML, без CDN и внешних зависимостей.
* Единая модель находок с уровнями **Critical / High / Medium / Low / Info**, категориями и рекомендациями.
* **Executive summary** для заказчика: итоговая оценка риска, счётчики, главные риски, бизнес-влияние и первоочередные действия.
* У каждой находки — **CVSS** с качественной оценкой (бейдж выводится только при наличии явной оценки; без неё оценка не подставляется), бизнес-влияние, блок «Воспроизведение» (PoC/request/наблюдаемый признак), рекомендация, ссылки и **retest-статус** (`Новая` / `Открыта` / `Регрессия` / `Исправлена` / `Нет сравнения`).
* Все данные экранируются перед вставкой в HTML.
* Блок «Доказательства» у находки: request/response, PoC и скриншоты (только безопасные растровые image-типы); секреты повторно маскируются перед рендером.
* Отчёт открывается офлайн и пригоден для передачи заказчику одним файлом.
* Сравнение с предыдущим прогоном: новые, исчезнувшие и сохранившиеся находки + `diff.json`; статусы используются в executive summary и карточках находок.
* **Ретест по baseline**: статусы `new` / `open` / `regressed` / `fixed`, раздел «Ретест по baseline» в HTML, `retest` в `summary.json` и JSON/SARIF-экспорте; рост критичности известной находки считается регрессией, а не новой находкой. Старые baseline-файлы с `header.*` сравниваются с каноническими `checks.*` по карте алиасов (и в diff, и при фильтрации известных находок), поэтому дают `open`, а не ложные `new`/`fixed`; id находок в выводе не переименовываются.
* Секция краулера в HTML показывает список Disallow-путей `robots.txt` (экранированных) с пояснением, что владелец считает их чувствительными и их нужно проверить вручную; это информационный контекст, а не находка — счётчики severity, `findings.json`, diff, baseline и SARIF не меняются.
* Машиночитаемый экспорт: стабильный `findings.json`, SARIF 2.1.0 и baseline для CI (`--format`, `--baseline`); `artifacts.json` описывает HTML/JSON/SARIF, `summary.json` (и другие служебные файлы прогона, если они переданы) с размером и SHA-256 для upload-artifact.
* Опциональные уведомления о блокировке: webhook и/или Telegram, только сводка и верхние находки без evidence, `request`/`response` и секретов.
* Автоматическое открытие отчета в браузере по завершении сканирования (macOS и Linux).

### 4. Локальная лаборатория

* **Docker-стенд** с намеренно уязвимыми приложениями: OWASP Juice Shop, DVWA + MariaDB, OWASP crAPI и локальный HTTPS с самоподписанным сертификатом.
* **Фиксированные версии образов**, порты только на `127.0.0.1`: core-сервисы поднимаются по умолчанию, crAPI и MailHog — профилем Compose `crapi`; health-check `npm run lab:smoke` поддерживает профили `core`/`full` и не запускает сканер и активные проверки.
* Подробности и безопасные сценарии запуска — в [`lab/README.md`](lab/README.md).

---

## 📐 Архитектура работы

```text
               [ ./run.sh example.com ]
                          │
                          ▼
            ┌───────────────────────────┐
            │       scanner.js          │
            │  (Subdomains, DNS, Nmap)  │
            └─────────────┬─────────────┘
                          │  запись в summary.json
                          ▼
            ┌───────────────────────────┐
            │      web_scanner.js       │
            │ (Headers, FFUF, Crawler,   │
            │        JS-OSINT)           │
            └─────────────┬─────────────┘
                          │  генерация report.html
                          ▼
            ┌───────────────────────────┐
            │   Автономный HTML-отчёт   │
            └───────────────────────────┘
```

---

## 🛠️ Системные требования и зависимости

### Системные утилиты
Для полноценной работы скриптов в системе должны быть установлены следующие бинарные утилиты:

* [Subfinder](https://github.com/projectdiscovery/subfinder)
* [Httpx](https://github.com/projectdiscovery/httpx)
* [Dnsx](https://github.com/projectdiscovery/dnsx)
* [Nmap](https://nmap.org/)
* [FFUF](https://github.com/ffuf/ffuf)

#### Установка утилит на macOS (через Homebrew):
```bash
brew install subfinder httpx dnsx nmap ffuf
```

#### Установка утилит на Linux (Debian/Ubuntu):
```bash
sudo apt update && sudo apt install -y nmap ffuf
# Утилиты ProjectDiscovery (subfinder, httpx, dnsx) рекомендуются к установке через Go/Binary release
```

### Зависимости Node.js
* Node.js (>= 18.13, как указано в `package.json` → `engines`)
* `axios`
* `xml2js`

### Проверка после установки
```bash
npm run check
```
Команда запускает тесты, `node --check` для `scanner.js`, `web_scanner.js`, `scripts/lab-smoke.js`, `tests/lab/e2e-runner.js` и `tests/lab/fixture-server.js`, `bash -n run.sh` и `npm audit --omit=dev`. Эта же команда выполняется в GitHub Actions (`.github/workflows/ci.yml`). Тесты проверяют экранирование отчёта, Report v2 (executive summary, бизнес-влияние, reproduction, retest), ретест по baseline (`new`/`open`/`regressed`/`fixed`), санитизацию RC, нормализацию доменов, ограничение конкурентности, классификацию находок, разбор FFUF JSON и расширений, TLS, экспорт JSON/SARIF, baseline, изоляцию auth-профилей, сравнение ролей, краулер ссылок/форм, robots, извлечение JS-endpoint'ов, API discovery, инвентарь технологий и единый `inventory.json`, фреймворк проверок и пассивные/активные проверки (XSS, SQLi, LFI, SSRF, access control, auth/session, upload/race, CVE/nuclei), evidence/redaction, манифест артефактов, webhook/Telegram-уведомления и Docker-лабораторию. Интеграционные smoke-тесты поднимают локальный HTTP-стенд и прогоняют `web_scanner.js` целиком, включая сценарий `guest/user/admin`; ffuf при отсутствии пропускается. Тесты лаборатории проверяют compose без Docker: фиксированные версии, loopback-порты, профили и health-check, а офлайн-фикстура — полный конвейер сканера без Docker.

---

## 📥 Установка и настройка

1. **Клонируйте репозиторий:**
   ```bash
   git clone https://github.com/your-username/autosec-recon.git
   cd autosec-recon
   ```

2. **Установите зависимости Node.js:**
   ```bash
   npm install
   ```

3. **Сделайте скрипт запуска исполняемым:**
   ```bash
   chmod +x run.sh
   ```

---

## 🚀 Использование

Для запуска полного цикла сканирования передайте целевой домен в качестве аргумента скрипту `run.sh`:

```bash
./run.sh example.com
```

### Запуск отдельных модулей

* **Только инфраструктурное сканирование:**
  ```bash
  node scanner.js example.com     # или: npm run scan -- example.com
  ```

* **Только веб-аудит:**
  ```bash
  node web_scanner.js example.com # или: npm run web -- example.com
  ```

* **Полный пайплайн:** `./run.sh example.com` или `npm start -- example.com`.

### Конфигурация

Параметры сканирования находятся в `config.json`:

```json
{
  "maxLiveHosts": 25,
  "dnsConcurrency": 20,
  "httpConcurrency": 5,
  "timeoutsMinutes": { "subfinder": 10, "httpx": 15, "dnsx": 10, "nmap": 45, "ffuf": 15 },
  "nmap": { "enabled": true, "maxRate": 150, "hostTimeout": "300s", "fullPorts": false },
  "auth": {
    "profile": "",
    "cookie": "",
    "headers": {},
    "allowInsecureTls": false,
    "allowInsecureHttp": false,
    "profiles": {}
  },
  "ffuf": { "threads": 20, "rate": 50, "timeoutSeconds": 10, "wordlist": "wordlists/common.txt", "extensions": [], "maxResults": 500 },
  "js": { "maxScripts": 30, "maxBytes": 5242880 },
  "crawl": {
    "enabled": true,
    "maxDepth": 2,
    "maxPages": 50,
    "maxForms": 100,
    "maxLinks": 1000,
    "maxScripts": 200,
    "maxSitemapUrls": 200,
    "respectRobots": true
  },
  "api": {
    "enabled": true,
    "maxCandidates": 40,
    "maxSpecBytes": 2097152,
    "maxSpecPaths": 300,
    "introspectGraphql": true,
    "respectRobots": true
  },
  "inventory": {
    "enabled": true,
    "advisoriesPath": "",
    "localProject": "",
    "npmAudit": true,
    "npmAuditTimeoutMs": 60000,
    "manifests": true,
    "maxManifests": 5,
    "maxChunks": 200
  },
  "checks": {
    "enabled": true,
    "selected": [],
    "dryRun": false,
    "active": false,
    "maxRequestsPerCheck": 20,
    "rate": 5,
    "burst": 5,
    "timeoutMs": 15000,
    "ssrf": {
      "listenHost": "127.0.0.1",
      "callbackBase": "",
      "port": 0,
      "waitMs": 1500
    },
    "auth": {
      "defaultCreds": false,
      "maxAttempts": 3,
      "delayMs": 1000,
      "credentials": []
    },
    "upload": {
      "probe": false,
      "maxForms": 2,
      "maxBytes": 32768
    },
    "race": {
      "maxFindings": 3
    },
    "cve": {
      "maxFindings": 50,
      "nuclei": false,
      "nucleiTimeoutMs": 120000,
      "nucleiRateLimit": 10,
      "nucleiSeverity": "critical,high,medium"
    }
  },
  "output": { "formats": ["html"], "baseline": "" }
}
```

Секция `notify` (webhook/Telegram) по умолчанию выключена и описана ниже в разделе «CI-артефакты и уведомления».

Часть параметров можно переопределить флагами:

```bash
./run.sh example.com --no-nmap
./run.sh example.com --max-hosts 10 --rate 20
./run.sh example.com --full-ports
node scanner.js example.com --config ./config.local.json

# Аутентифицированный скан: cookie и дополнительные заголовки
./run.sh example.com --cookie "session=abc123; csrftoken=xyz"
./run.sh example.com --header "Authorization: Bearer <token>" --header "X-Env: staging"

# Профили ролей (guest/user/admin) задаются в config.json, активный — флагом
./run.sh example.com --auth-profile admin

# Self-signed стенд: разрешить auth при lenient TLS (небезопасно)
./run.sh staging.example.com --cookie "session=abc" --insecure-auth-tls

# Локальный plain HTTP стенд: явно разрешить auth по HTTP (небезопасно)
./run.sh local.example --cookie "session=abc" --insecure-auth-http

# Машиночитаемые отчёты для CI и baseline известных находок
./run.sh example.com --format html,json,sarif --baseline baseline.json

# Краулер: ограничить глубину/число страниц или отключить
./run.sh example.com --crawl-depth 1 --crawl-pages 20
./run.sh example.com --no-crawl

# API discovery: ограничить кандидатов или отключить
./run.sh example.com --api-candidates 20
./run.sh example.com --no-api

# Инвентарь технологий: офлайн-кэш CVE/OSV и npm audit локального проекта
./run.sh example.com --advisories ./data/osv-cache.json
./run.sh example.com --project ../target-app
./run.sh example.com --project ../target-app --no-npm-audit
./run.sh example.com --no-inventory

# Проверки: только выбранные, dry-run без запросов или активный режим
./run.sh example.com --check http.security-txt
./run.sh example.com --check http.security-txt,headers.csp --dry-run
./run.sh example.com --check headers.csp,headers.hsts,headers.clickjacking,cors.policy
./run.sh example.com --check cookies.flags,redirects.open,csrf.tokens
./run.sh example.com --active --check xss.reflected
./run.sh example.com --active --check sqli.error,sqli.time
./run.sh example.com --active --check lfi.traversal,ssrf.oob
./run.sh example.com --check access.mass-assignment
./run.sh example.com --active --check access.forced-browsing,access.idor,access.methods
./run.sh example.com --active --check auth.jwt,auth.session
./run.sh example.com --check upload.surface,race.surface
./run.sh example.com --check cve.inventory
./run.sh example.com --active --check cve.nuclei
./run.sh example.com --active
```

Доступные флаги: `--config`, `--max-hosts`, `--rate`, `--threads`, `--timeout`, `--wordlist`, `--cookie`, `--header`, `--auth-profile`, `--insecure-auth-tls`, `--insecure-auth-http`, `--format`, `--baseline`, `--notify`, `--notify-policy`, `--crawl-depth`, `--crawl-pages`, `--no-crawl`, `--api-candidates`, `--no-api`, `--project`, `--advisories`, `--no-npm-audit`, `--no-inventory`, `--check`, `--dry-run`, `--active`, `--full-ports`, `--no-nmap`, `--allow-proxied-nmap`, `-h/--help`.

Флаг `--format` принимает список через запятую: `html`, `json`, `sarif`. По умолчанию пишется только HTML-отчёт. `findings.json` использует стабильную схему (`schemaVersion`, `generator`, `target`, `counts`, `findings`), `findings.sarif` — SARIF 2.1.0 для GitHub Code Scanning и других CI.

`--baseline <path>` фильтрует известные находки в JSON/SARIF-экспорте и управляет кодом возврата: если файла нет, он создаётся из текущего прогона; если есть — новые и регрессировавшие `critical`/`high` дают код `1` (для CI), а известные находки без роста критичности не считаются регрессией. Сравнение с baseline даёт статусы `new` (нет в baseline), `open` (известна), `regressed` (критичность выросла) и `fixed` (исчезла); они попадают в раздел «Ретест по baseline» HTML-отчёта, `summary.json` и блок `retest` экспорта. `summary.json` и HTML-отчёт всегда содержат полный список находок, а в `findings.json`/`findings.sarif` при наличии baseline попадают только новые и регрессировавшие находки.

### CI-артефакты и уведомления

Каждый прогон дополнительно пишет `artifacts.json` — манифест для CI:

```json
{
  "schemaVersion": "1.0",
  "status": "blocked",
  "blocking": true,
  "counts": { "total": 9, "bySeverity": { "critical": 0, "high": 2 } },
  "files": [
    { "kind": "html", "path": "report.html", "bytes": 12345, "sha256": "…" },
    { "kind": "json", "path": "findings.json", "bytes": 6789, "sha256": "…" },
    { "kind": "sarif", "path": "findings.sarif", "bytes": 4321, "sha256": "…" },
    { "kind": "summary", "path": "summary.json", "bytes": 9000, "sha256": "…" }
  ]
}
```

`web_scanner.js` добавляет в манифест `report.html`, `findings.json`, `findings.sarif` и `summary.json` (в зависимости от выбранных форматов). В манифест попадают только существующие файлы внутри каталога прогона; абсолютные пути и файлы вне `run_*` отбрасываются. `status` равен `blocked`, когда новые или регрессировавшие `critical`/`high` должны уронить CI. Готовый workflow `.github/workflows/ci.yml` (job `artifacts`) запускает `npm run demo:ci`: локальный стенд без внешней сети, baseline, чистый прогон с кодом `0`, прогон с новой CORS high-находкой и кодом `1`, затем `actions/upload-artifact@v4` публикует `ci-artifacts/` (HTML/JSON/SARIF и `artifacts.json`).

Уведомления опциональны и выключены по умолчанию. Включаются секцией `notify` в отдельном конфиге (например, `config.local.json`, не коммитить секреты; запуск с `--config config.local.json` — файл заменяет `config.json`, недостающие ключи берутся из значений по умолчанию) или переменными окружения:

```json
"notify": {
  "enabled": true,
  "policy": "blocking",
  "timeoutMs": 10000,
  "maxFindings": 10,
  "webhook": {
    "url": "https://hooks.example.test/autosec",
    "headers": { "Authorization": "Bearer <token>" }
  },
  "telegram": { "botToken": "<token>", "chatId": "<chat>" }
}
```

```bash
AUTOSEC_NOTIFY=1 \
AUTOSEC_NOTIFY_POLICY=blocking \
AUTOSEC_WEBHOOK_URL=https://hooks.example.test/autosec \
AUTOSEC_WEBHOOK_HEADERS='{"Authorization":"Bearer <token>"}' \
AUTOSEC_TELEGRAM_BOT_TOKEN=<token> \
AUTOSEC_TELEGRAM_CHAT_ID=<chat> \
node web_scanner.js example.com --format html,json,sarif --baseline baseline.json
```

`policy: blocking` отправляет уведомление только при новых/регрессировавших `critical`/`high`, `always` — после каждого скана. Payload содержит `event`, `status`, `blocking`, счётчики, `retest`, baseline-сводку, верхние находки (`id`/`title`/`severity`/`category`/`status`) и список артефактов. Evidence, `request`/`response`, PoC, cookie и токены не отправляются; webhook-редиректы запрещены, а ошибки доставки не роняют скан и не раскрывают URL/токен в логах. `npm run demo:ci` проверяет и уведомление через локальный webhook.

`--check <ids>` запускает только перечисленные проверки (через запятую), `--dry-run` показывает выбранные проверки без единого запроса, `--active` разрешает проверки с `active: true`. Пассивные проверки выполняются по умолчанию; результат и evidence сохраняются в `checks.json`. Evidence проходит через `lib/evidence.js`: заголовки `Authorization`/`Cookie`/`Set-Cookie`, значения query-параметров вроде `token`/`password`/`api_key`, Bearer/JWT, приватные ключи, e-mail и телефоны маскируются; тело ответа обрезается, а скриншоты ограничены по типу и размеру.

SSRF-проверка `ssrf.oob` по умолчанию поднимает listener на `127.0.0.1` и подставляет его адрес в параметры цели. Для удалённой цели, которая не может достучаться до loopback, задайте address, доступный с целевого сервера, и при необходимости listen-host/порт:

```json
"checks": {
  "ssrf": {
    "listenHost": "0.0.0.0",
    "callbackBase": "http://192.0.2.10:8080",
    "port": 8080,
    "waitMs": 1500
  }
}
```

`callbackBase` должен указывать на этот же listener (или на ваш OOB-сервис с тем же путём `/ssrf/<token>`), иначе подтверждение невозможно. Не направляйте callback на внутренние сервисы цели: listener отвечает `204` и не выполняет запросов дальше.

Cookie и заголовки передаются в HTTP-запросы и ffuf только для целевого домена и его поддоменов. На сторонние CDN/JS-хосты они не отправляются. При наличии auth-данных HTTPS-запросы и ffuf используют strict TLS (проверку сертификата); для самоподписанных стендов auth при lenient TLS включается только явно через `--insecure-auth-tls` или `auth.allowInsecureTls`. По plain HTTP (включая HTTP-hop после редиректа https→http) учётные данные по умолчанию **не отправляются**: если auth задан, а цель доступна только по `http://`, сканер завершается с ошибкой до сетевых запросов. Для доверенных локальных стендов передачу auth по HTTP можно явно разрешить через `--insecure-auth-http`, `auth.allowInsecureHttp` или `auth.profiles.<name>.allowInsecureHttp`; сканер выводит предупреждение о незашифрованном соединении. Для секретов лучше использовать отдельный `config.local.json` (добавлен в `.gitignore`) через `--config config.local.json`, а не CLI: аргументы командной строки видны в списке процессов.

Профили ролей задаются в `auth.profiles`; у каждого профиля свои `cookie`, `headers` или `token` (сокращение для `Authorization: Bearer`). `--auth-profile <name>` выбирает профиль для основного скана, а при наличии двух и более профилей сканер сравнивает ответы по ролям и показывает различия в статусах как info-находки. Заголовки разных профилей не смешиваются, а учётные данные не попадают в `summary.json`, отчёт и экспорт. Профиль может локально переопределить opt-in для TLS/HTTP: `allowInsecureTls` и `allowInsecureHttp`.

```json
"auth": {
  "profile": "user",
  "profiles": {
    "guest": {},
    "user": { "cookie": "session=user" },
    "admin": { "token": "admin-token" }
  }
}
```

Для `access.forced-browsing` нужен неаутентифицированный профиль (обычно `guest: {}`), а для `access.idor` — минимум два профиля. Если гостевого профиля нет, forced browsing пропускается с заметкой в `checks.json`; роль-матрица строится по доступным профилям. Проверки не отправляют POST/PUT/PATCH/DELETE: method surface читается через `OPTIONS`, mass assignment анализируется только по inventory. Ответы ролей сравниваются по статусу и длине тела, содержимое объектов в evidence не сохраняется.

`auth.default-creds` и `upload.probe` — единственные встроенные проверки, которые отправляют POST через HTTP-клиент сканера. Обе выключены по умолчанию и требуют одновременно `--active` и соответствующий флаг в конфиге (`checks.auth.defaultCreds` / `checks.upload.probe`). Для них создаётся отдельный HTTP-клиент, которому разрешён только `POST`; действуют общий scope/rate limit и лимиты попыток. Пароли не попадают в `checks.json`, evidence, отчёт или логи, а тела POST-запросов evidence не сохраняет. `cve.nuclei` — отдельный внешний инструмент: он выключен по умолчанию, ограничен safe-шаблонами и не использует этот HTTP-клиент.

```json
"checks": {
  "auth": {
    "defaultCreds": true,
    "maxAttempts": 3,
    "delayMs": 1000,
    "credentials": [
      { "username": "admin", "password": "<пароль-из-документации>" }
    ]
  }
}
```

`auth.jwt` делает один GET базовой страницы и разбирает JWT из `Set-Cookie`, тела ответа и query-параметров inventory. Находки: `alg:none`, отсутствие подписи, отсутствующий/истёкший `exp`, `nbf`/`iat` в будущем. Сам токен в evidence не сохраняется. `auth.session` ищет session-токены в URL и широкий `Domain` у session-cookie, а при наличии login-формы добавляет info-находку с чек-листом ручной проверки session fixation, logout, таймаутов и MFA. `auth.login-surface` полностью пассивна: берёт результаты FFUF (`summary.fuzzResults`, передаются в `runChecks` как `context.fuzzResults`) и `inventory.urls`, отбирает пути с сегментом `login`/`signin`/`auth`/`admin` и статусом 2xx, исключает статику/файлы и дедуплицирует pathname. Находка `checks.auth.login-surface.<hash>` имеет severity `info`, в evidence только pathname, статус и источник (без query/токенов), а remediation просит вручную проверить rate limit, lockout, MFA и CAPTCHA; запросов проверка не делает. Cookie-флаги по-прежнему проверяет `cookies.flags` (C2.2).

`upload.surface` и `race.surface` пассивные: они анализируют только inventory (формы, методы, URL) и не делают запросов. Внутренние пути Next.js `/_next/*` (`/_next/image`, `/_next/static`, `/_next/data`) не считаются upload-endpoint'ами; если в `inventory.urls` есть `/_next/image` со статусом 2xx, добавляется одна info-находка `next.image-optimizer` — только pathname без query и внешних URL, с пометкой, что SSRF не подтверждён и требуется ручная проверка `images.remotePatterns` (при пустом конфиге внешние URL отклоняются). `upload.probe` загружает ровно один безвредный `text/plain` `.txt` с уникальным маркером на POST-форму (до `maxForms`), не пытается загрузить `php/jsp/svg/html` и не обходит фильтры. Файл **не удаляется** — в находке есть явное предупреждение, что его нужно убрать вручную. `race.surface` намеренно не выполняет параллельные state-changing запросы: гонки (купон, перевод, оплата, голосование, приглашение) помечаются info-находкой с чек-листом для ручного теста на стенде.

```json
"checks": {
  "upload": { "probe": true, "maxForms": 2, "maxBytes": 32768 },
  "race": { "maxFindings": 3 }
}
```

`cve.inventory` — пассивная проверка: она не делает запросов и работает только с уже собранным единым inventory (`inventory.json`). Совпадения берутся из офлайн-кэша OSV/NVD (`--advisories`) и `npm audit` (`--project`), причём только по точной версии или semver-диапазону; если кэш не задан, CVE не выдумываются. В evidence каждой находки есть имя компонента, версия и источник (`server-header`, `npm audit` и т.п.).

`cve.nuclei` — активная и выключенная по умолчанию проверка. Она запускается только при `--active` и `checks.cve.nuclei=true`, требует установленный `nuclei` и использует только CVE-шаблоны (`-tags cve`) с исключением `intrusive,bruteforce,fuzz,dos`, без interactsh и с ограничением rate limit. Найденные срабатывания — кандидаты на ручное подтверждение: сканер не сохраняет тела запросов/ответов nuclei и не пытается эксплуатировать уязвимость.

```json
"checks": {
  "cve": {
    "nuclei": true,
    "nucleiTimeoutMs": 120000,
    "nucleiRateLimit": 10,
    "nucleiSeverity": "critical,high,medium"
  }
}
```

### Коды возврата

* `0` — все этапы выполнены;
* `1` — отсутствуют зависимости, домен некорректен, один из этапов сканирования завершился ошибкой (подробности в `scan.log`) или при `--baseline` найдены новые либо регрессировавшие `critical`/`high`.

### Ограничения

- Определение поддержки TLS 1.0/1.1 — эвристика, зависящая от OpenSSL/Node и сетевой доступности: пустой `weakProtocols` не гарантирует отключение старых протоколов, а ошибка/таймаут probe трактуются как отсутствие поддержки.
- SAN-имена из TLS-сертификатов (`certSubdomains`) — пассивные кандидаты: сканер не добавляет их в `liveHosts`, не делает по ним HTTP/TLS-запросов и не разворачивает wildcard `*.`; список ограничен scope (`scope.allowsUrl` или домен цели) и лимитом 100.

* Самостоятельный запуск `web_scanner.js` всегда создаёт новый каталог `scans/<domain>/run_<timestamp>/` и не перезаписывает предыдущий прогон. В пайплайне `run.sh` оба этапа (`scanner.js` и `web_scanner.js`) получают общий идентификатор через служебную переменную `AUTOSEC_RUN_ID` (14 цифр, `YYYYMMDDHHMMSS`) и пишут в один каталог; некорректное значение переменной игнорируется, а ручной запуск `scanner.js` и `web_scanner.js` по отдельности создаёт два разных прогона.
* CMS, JS-OSINT, краулер и фаззинг выполняются только по apex-домену; HTTP-заголовки, TLS и сравнение ролей проверяют apex и поддомены в пределах лимита `maxLiveHosts` (`--max-hosts`, по умолчанию 25 целей всего, то есть apex + до 24 поддоменов).
* Краулер соблюдает `robots.txt` (включая цели, найденные в iframe/frame/embed/object/meta refresh), остаётся в пределах origin и никогда не отправляет формы — только собирает инвентарь для ручной проверки. JS не исполняется: `<base href>` и `meta refresh` только разбираются как разметка, внешние origin-ссылки не запрашиваются. JS-endpoint'ы извлекаются из уже загруженных скриптов и не вызываются.
* API discovery пассивен: использует только `GET`/`HEAD`/`OPTIONS`, GraphQL introspection — read-only GET-запрос; найденные endpoint'ы не атакуются и значения параметров не подставляются. Дополнительные spec-кандидаты и GraphQL-кандидаты берутся только из same-origin JS/краулера (лимит 10 каждый; для GraphQL — точный сегмент пути `graphql|gql`, дедупликация с `graphqlPaths`, robots и `api.maxSpecBytes`); YAML-ответы не парсятся (JSON-парсер возвращает null) — для них нужна отдельная зависимость, которой в проекте нет.
* JS-чанки из содержимого скриптов/source maps только фиксируются в инвентаре (`extractScriptChunks` → `summary.jsChunks` → `tech.chunks`/`inventory.json`) и не скачиваются: сканер не проверяет их доступность и не разворачивает динамические конкатенации/webpack-runtime (`"static/chunks/" + id + ".js"`). Извлекаются только полные литеральные `.js`/`.mjs`-ссылки с типовыми путями, same-origin, дедупликация и лимит 50 на источник; общий `inventory.maxChunks` (по умолчанию 200) остаётся жёстким ограничением, лишние чанки отбрасываются с `truncated.chunks`.
* Фреймворк проверок C2.1 выполняет пассивную `http.security-txt`, активные проверки требуют `--active`, а HTTP-клиент в safe mode всё равно пропускает только `GET`/`HEAD`/`OPTIONS`. C2.2 добавляет пассивные `headers.csp`, `headers.hsts`, `headers.clickjacking`, `cors.policy`, `cookies.flags`, `redirects.open` и `csrf.tokens`: они делают один GET базовой страницы (CSRF — только по инвентарю), а open redirect проверяет `Location` без перехода на внешний хост. C2.3a добавляет активную `xss.reflected`: уникальный payload подставляется в query-параметры из инвентаря, запросы только `GET`, находка создаётся лишь при точном неэкранированном отражении в HTML. C2.3b добавляет `sqli.error` (сигнатуры SQL-ошибок, которых не было в baseline, с повтором) и `sqli.time` (`SLEEP`/`pg_sleep`/`WAITFOR` с подтверждением задержки); time-based может замедлить скан на несколько секунд. C2.3c добавляет `lfi.traversal` (traversal-payload'ы и сигнатуры `/etc/passwd`/`win.ini` с повтором) и `ssrf.oob` (локальный OOB-listener и подтверждение по фактическому callback); SSRF по умолчанию не выходит в интернет, но при `callbackBase`/`listenHost` на внешний адрес listener становится доступен из сети — это явный opt-in. C2.4 добавляет контроль доступа: `access.forced-browsing` (гостевой GET чувствительных путей), `access.idor` (сравнение ролей на object URL и роль-матрица), `access.methods` (только `OPTIONS`, без изменяющих запросов) и пассивный `access.mass-assignment`; для гостевых проверок нужен `guest`-профиль. C2.5 добавляет `auth.jwt` (alg:none/подпись/exp без сохранения токена), `auth.session` (токены в URL, широкий Domain cookie и ручной чек-лист по session fixation/logout/MFA), пассивную `auth.login-surface` (login/signin/auth/admin-пути 2xx из FFUF/inventory без запросов) и opt-in `auth.default-creds` (только POST, отдельный клиент, `maxAttempts`/`delayMs`, без сохранения пароля). C2.6 добавляет `upload.surface` (file-формы, multipart и upload-endpoint'ы), opt-in `upload.probe` (безвредный `.txt` с маркером и предупреждением об очистке) и `race.surface` (купон/перевод/оплата/голос — только ручная проверка, без параллельных изменяющих запросов). C2.7 добавляет `cve.inventory` (пассивные CVE из офлайн-кэша OSV/NVD и `npm audit`, только точные версии/диапазоны, версия и источник в evidence) и opt-in `cve.nuclei` (только CVE-шаблоны, без interactsh и intrusive/bruteforce/fuzz/dos, результат — кандидат на ручное подтверждение). Каждая проверка ограничена `checks.maxRequestsPerCheck` и общим rate limit, evidence обрезается по размеру тела и не содержит секретных заголовков или значений cookie.
* Инвентарь технологий не выдумывает CVE: `cve.inventory` создаёт находки только при точном совпадении имени и версии/диапазона с офлайн-кэшем OSV/CVE, который передаётся через `--advisories`. `npm audit` выполняется только для явно указанного локального проекта (`--project`) и требует доступа к npm registry или кэшу. `cve.nuclei` — отдельная opt-in проверка; без установленного nuclei она только пишет заметку и не делает запросов.
* Версии клиентских JS-библиотек (`extractClientLibraryComponents`) берутся только из явного имени и версии `x.y[.z]` в имени файла script/preload URL или в соседнем сегменте CDN-пути; query-параметр `?v=...`, `.js.map`, чанки без версии и содержимое скриптов не используются. Внешние CDN-URL распознаются как источник данных без сетевых запросов. При дублях с одинаковой confidence остаётся первая встреченная версия; компоненты с `source: "script-url"` и `ecosystem: "npm"` участвуют в `matchAdvisories` только при точном совпадении офлайн-кэша.
* CMS-эвристика (`lib/cms.js`): `detectCms({ html, headers, cookies })` — не доказательство, а пассивная эвристика без сетевых запросов. Признаки: Next.js (`/_next/`, `__NEXT_DATA__`, `turbopack`), WordPress (`wp-content`/`wp-includes`, generator, `X-Powered-By: WordPress`, cookie `wordpress_*`), 1C-Bitrix (`/bitrix/`, generator), Drupal (`X-Drupal-Cache`, `sites/default/files`, generator), Joomla (`/media/jui/`, generator), Shopify (`cdn.shopify.com`, `X-Shopify-Stage`, cookie `_shopify_*`), Nuxt (`/_nuxt/`, `__NUXT__`), Tilda (`tildacdn.com`, `data-tilda-*`, generator). Заголовки читаются в любом регистре, значения-массивы объединяются; при отсутствии явных маркеров — `Custom / Static HTML` и пустой `cmsDetails`. Приоритет при нескольких CMS: Next.js → WordPress → 1C-Bitrix → Drupal → Joomla → Shopify → Nuxt → Tilda; `summary.cms` остаётся строкой, `summary.cmsDetails` содержит `{ name, source, confidence }` (`high`/`medium`), которые показываются в отчёте с экранированием.
* `openPorts` сохраняет прежние поля `ip/port/service/product/version` и добавляет `hostnames` (массив имён хоста из Nmap), `cpe` (массив CPE из сервиса) и `tunnel`; `summary.nmapHosts` содержит полную структуру `[{ ip, hostnames, ports: [{ port, state, service, product, version, extraInfo, tunnel, method, cpe }] }]` только по хостам с открытыми портами (лимиты 500 хостов/5000 портов). Один и тот же XML-парсер используется для отчёта, `summary.json` и генерации `.rc` Metasploit; при пустом/битом XML возвращаются пустые структуры без падения, поисковые строки санитизируются через `safeForRc`. В таблице портов отчёта колонки `HOSTNAMES`/`CPE` появляются только при наличии новых полей (с экранированием), старый формат рендерится как раньше.
* `nmap` по умолчанию сканирует топ-1000 портов; `--full-ports` включает диапазон 1-65535 (существенно дольше). Перед запуском nmap сканер проверяет маршрут до цели (`route -n get` на macOS, `ip route get` на Linux): если трафик идёт через туннельный интерфейс (`utun*`, `tun*`, `tap*`, `wg*`, `tailscale*` и т.п.), шаг nmap пропускается с предупреждением, а в `summary.json` пишется `nmap: { skipped: true, reason: "tunnel-route", interface, ip }` — TUN-прокси локально завершает TCP и даёт ложные `open`/таймауты. Осознанный запуск через VPN разрешает `--allow-proxied-nmap` (или `nmap.requireDirectRoute: false` в `config.json`).
* `ffuf.extensions` по умолчанию `[]` (поведение и число запросов как раньше). Непустой список нормализуется (`[a-z0-9]{1,10}`, без точек/пробелов, уникальные, до 20) и передаётся в `ffuf -e` (например, `.php,.bak`), что кратно увеличивает число запросов — согласуйте объём с `rate`/`threads`/`timeoutSeconds` и правилами цели. `ffuf.maxResults` (по умолчанию 500, максимум 5000) ограничивает число результатов после дедупликации по URL; в `summary.fuzzResults` сохраняются только безопасные поля из JSON (`url`, `status`, `length`, `redirectLocation`, `contentType`, `words`, `lines`, `durationMs`, `input`, `position`) без сырых тел и заголовков ответов; битый/пустой JSON даёт пустой список без падения.
* Встроенный словарь `wordlists/common.txt` — базовый; для полноценного аудита подключите свой список через `--wordlist`.
* Лимиты, таймауты и конкурентность настраиваются в `config.json`.
* Поддерживаются cookie, заголовки и профили ролей (`guest`, `user`, `admin`) для аутентифицированных сканов; WAF не обходится.
* Результаты являются сигналами для ручной проверки, а не подтверждёнными уязвимостями.

### Проверка staging-стенда

Базовый URL можно переопределить, не меняя домен для папки результатов:

```bash
SCAN_BASE_URL=https://staging.example.com node web_scanner.js example.com
```

### Docker-лаборатория

Для локальной отладки и E2E-сценариев в `lab/` есть Docker-стенд:
Juice Shop, DVWA + MariaDB, OWASP crAPI и HTTPS через Caddy с внутренним
сертификатом. Все образы закреплены по версиям; приложения находятся в
`internal`-сетях без выхода в интернет, а единственная опубликованная точка
входа — Caddy на `127.0.0.1`.

```bash
npm run lab:up            # core: Juice Shop, DVWA, HTTPS
npm run lab:smoke         # GET-health-check по lab/lab-manifest.json
npm run lab:e2e           # E2E: сканер + ожидаемые находки

npm run lab:up:full       # всё + crAPI и MailHog
npm run lab:smoke -- --profile full
npm run lab:down          # остановить core и crAPI
npm run lab:down -- -v    # остановить и удалить данные
```

`npm run lab:e2e` выполняет сценарии из `lab/e2e-scenarios.json`
(Juice Shop, HTTPS/HSTS, DVWA XSS/SQLi), сам логинится в DVWA и проверяет
находки в `checks.json`/`summary.findings`. Офлайн-вариант E2E без Docker
входит в `npm test`; live-runner поддерживает `--scenario`, `--json`,
`--keep` и `--list`. Сценарий `offline-recon` в `tests/lab/e2e.test.js`
прогоняет без Docker краулер, JS-endpoint'ы, OpenAPI/GraphQL discovery,
инвентарь технологий и единый `inventory.json` на loopback-фикстуре и
проверяет находки `api.openapi.*`/`api.graphql-introspection.*`; запуск —
`node --test tests/lab/e2e.test.js`.

После старта сканируйте стенд через `SCAN_BASE_URL`, не меняя домен в папке
результатов:

```bash
SCAN_BASE_URL=http://127.0.0.1:3000 node web_scanner.js juice.local \
  --max-hosts 1 --no-crawl --no-api --no-inventory
SCAN_BASE_URL=https://127.0.0.1:8443 node web_scanner.js juice.local \
  --max-hosts 1 --check headers.hsts
```

`--active` запускайте только против этой лаборатории. Полные инструкции,
учётные данные, первичная настройка DVWA/crAPI и troubleshooting —
в [`lab/README.md`](lab/README.md).

---

## 📁 Структура результатов сканирования

Все результаты автоматического сканирования сохраняются в изолированные папки внутри каталога `scans/`:

```text
scans/
└── example_com/
    └── run_20260928_143000/
        ├── summary.json                  # Сводные данные и находки
        ├── scan.log                      # Полный лог внешних утилит
        ├── scan_example_com_subdomains.txt # Найденные поддомены
        ├── scan_example_com_live.txt       # Живые HTTP-хосты
        ├── scan_example_com_ips.txt        # Разрешенные IP-адреса
        ├── scan_example_com_nmap_report.xml# XML-отчет Nmap
        ├── scan_example_com_metasploit.rc  # Готовый скрипт для Metasploit
        ├── ffuf_out.json                 # Результаты веб-фаззинга
        ├── inventory.json                # Единый инвентарь: URL, параметры, формы, JS-endpoint'ы, API, технологии
        ├── api.json                      # API discovery: OpenAPI/GraphQL, методы и endpoint'ы
        ├── tech.json                     # Технологии, JS-чанки, манифесты, advisories, npm audit
        ├── checks.json                   # Результаты проверок и evidence
        ├── diff.json                     # Новые/исчезнувшие/сохранившиеся находки
        ├── findings.json                 # Стабильный JSON-экспорт (--format json)
        ├── findings.sarif                # SARIF 2.1.0 для CI (--format sarif)
        ├── artifacts.json                # Манифест CI-артефактов: пути, размеры, SHA-256
        └── report.html                   # Автономный HTML-отчёт (без CDN и JS)
```

### Структура проекта

```text
.
├── scanner.js          # Инфраструктурный recon
├── web_scanner.js      # Веб-аудит и генерация отчёта
├── run.sh              # Полный пайплайн
├── config.json         # Лимиты, таймауты, словарь
├── lib/
│   ├── tools.js        # Общие утилиты: запуск процессов, экранирование, DNS-хелперы
│   ├── config.js       # Конфиг и CLI-флаги
│   ├── finding.js      # Модель Finding v2: normalizeFinding, validateFinding, severityRank
│   ├── scope.js        # Scope guard: allowlist доменов/IP и проверка URL
│   ├── http.js         # Безопасный HTTP-клиент: scope, auth, rate limit, лимиты, редиректы
│   ├── auth.js         # Auth-профили (cookie/header/token), роли и их сравнение
│   ├── findings.js     # Классификация находок по заголовкам и ffuf
│   ├── ffuf.js         # FFUF: нормализация расширений, сборка -e и безопасный разбор JSON
│   ├── crawl.js        # Same-origin краулер: robots/sitemap, ссылки, формы, скрипты, JS endpoints
│   ├── api.js          # API discovery: OpenAPI/Swagger (spec-URL из JS/краулера, requestBody), GraphQL (в т.ч. из JS/краулера), endpoint'ы
│   ├── cms.js          # Пассивная CMS-эвристика: HTML/заголовки/cookie/meta generator и cmsDetails
│   ├── inventory.js    # Технологии, JS-чанки (в т.ч. из содержимого скриптов)/манифесты, офлайн-CVE и npm audit; единый inventory.json
│   ├── evidence.js     # Evidence-артефакты и redaction: заголовки, URL, токены, cookie, PII
│   ├── checks/         # Фреймворк проверок: реестр, runner, evidence, лимиты; C2.1-C2.7
│   ├── nmap.js         # Структурированный разбор XML Nmap: hosts/hostnames/CPE/openPorts и RC-команды
│   ├── tls.js          # Сбор TLS-целей, проверка сертификатов, weak-протоколы и SAN
│   ├── js-osint.js     # Чистые функции JS-OSINT: форматы секретов и sourceMappingURL
│   ├── diff.js         # Сравнение находок между прогонами и с baseline
│   ├── notify.js       # Webhook/Telegram-уведомления: payload, policy, env, безопасная доставка
│   ├── export/         # JSON, SARIF 2.1.0, baseline/retest и artifacts.json для CI
│   └── report.js       # Рендер HTML-отчёта
├── scripts/
│   ├── ci-demo.js      # Демонстрационный CI-прогон: артефакты, baseline и webhook
│   └── lab-smoke.js    # Health-check Docker-лаборатории
├── lab/
│   ├── docker-compose.yml # Juice Shop, DVWA, crAPI, локальный HTTPS; версии закреплены
│   ├── Caddyfile       # HTTPS с внутренним CA и self-signed сертификатом
│   ├── lab-manifest.json # Endpoints, маркеры, версии и параметры скана
│   ├── e2e-scenarios.json # E2E-сценарии и ожидаемые находки
│   └── README.md       # Запуск лаборатории, настройка DVWA/crAPI, troubleshooting
├── wordlists/
│   └── common.txt      # Базовый словарь для ffuf
├── tests/              # Тесты node:test
│   └── lab/            # E2E-runner, офлайн-фикстура и live-сценарии
├── PROJECT_STATE.md    # Состояние проекта для продолжения работы
└── PENTEST_ROADMAP.md  # Долгосрочный план развития до пентест-платформы
```

---

## ⚖️ Дисклеймер (Legal Disclaimer)

> **ПРЕДУПРЕЖДЕНИЕ**: Данный инструмент предназначен исключительно для **авторизованного аудита безопасности** и целей тестов на проникновение (Penetration Testing) при наличии явного письменного разрешения владельца целевого ресурса. Сканирование чужих систем без предварительного согласия является нелегальным и может повлечь за собой уголовную или гражданскую ответственность. Автор не несет ответственности за любой возможный ущерб, причиненный использованием данного программного обеспечения.

---

## 📄 Лицензия

Распространяется под лицензией [MIT](LICENSE).