# 🧪 AutoSec Lab — Docker-лаборатория

Локальный стенд с **намеренно уязвимыми** приложениями для проверки сканера,
отладки находок и E2E-сценариев (L4.2). Всё работает офлайн:
приложения живут во внутренних Docker-сетях без egress, а единственная
опубликованная точка входа — Caddy, и только на `127.0.0.1`.

> ⚠️ **Опасность.** Juice Shop, DVWA и crAPI уязвимы by design. Не публикуйте
> их порты в локальную сеть или интернет, не переиспользуйте пароли из
> лаборатории и не запускайте против стенда разрушительные проверки.
> Лаборатория предназначена только для авторизованного обучения и разработки.

## Состав и версии

| Сервис | URL | Версия (зафиксирована) |
| --- | --- | --- |
| OWASP Juice Shop | <http://127.0.0.1:3000> | `bkimminich/juice-shop:v20.5.0` |
| Juice Shop по HTTPS | <https://127.0.0.1:8443> | `caddy:2.11.9-alpine`, self-signed |
| DVWA | <http://127.0.0.1:4280> | `ghcr.io/digininja/dvwa:1f36313` + digest |
| DVWA MariaDB | внутри сети | `mariadb:10.11.20` |
| OWASP crAPI | <http://127.0.0.1:8888> | `crapi/crapi-web:1.1.6-rc8` |
| crAPI MailHog | <http://127.0.0.1:8025> | `crapi/mailhog:1.1.6-rc8` |

Версии закреплены в `lab/docker-compose.yml`; тесты `tests/lab.test.js`
запрещают `:latest`, публикацию портов не на loopback и отсутствие
`internal`-сетей. Обновление версии — осознанное изменение compose +
`lab/lab-manifest.json`.

Архитектура: Juice Shop, DVWA, crAPI и их БД находятся в сетях `lab` /
`crapi-lab` с `internal: true` (нет выхода в интернет). Caddy — единственный
контейнер с опубликованными портами: он принимает запросы с loopback и
проксирует их приложениям. Поэтому прямой доступ к контейнерам с хоста
отсутствует, а сканер по-прежнему видит привычные URL.

crAPI использует образы `1.1.6-rc8` (последний общий тег всех компонентов).
Чат-бот и ChromaDB исключены: для проверки API они не нужны и заметно
увеличивают потребление памяти. Endpoint `/chatbot` отвечает `502`, остальной
UI работает. На Apple Silicon образы crAPI могут запускаться через эмуляцию
amd64 — это медленно.

## Быстрый старт

Требуется Docker Engine/Desktop с Compose v2. Для core-профиля достаточно
~1 ГБ RAM, для полного — ~4–5 ГБ.

```bash
# Core: Juice Shop, DVWA + MariaDB, локальный HTTPS
npm run lab:up          # docker compose -f lab/docker-compose.yml up -d

# Проверка готовности (GET-запросы, без сканера и без активных проверок)
npm run lab:smoke

# E2E-сценарии: сканер + проверка ожидаемых находок
npm run lab:e2e
```

Полный стенд вместе с crAPI:

```bash
npm run lab:up:full     # docker compose ... --profile crapi up -d
npm run lab:smoke -- --profile full
```

Остановка и сброс данных:

```bash
npm run lab:down        # остановить core и профиль crapi
npm run lab:down -- -v  # остановить и удалить БД, CA Caddy и прочие данные
```

Логи:

```bash
docker compose -f lab/docker-compose.yml logs -f juice-shop dvwa https
```

> `npm run lab:smoke` не поднимает контейнеры. Сначала `lab:up`, затем
> smoke. Скрипт ждёт готовности до 120 секунд (`--timeout`), проверяет
> HTTP-статус и маркер в теле. Для самоподписанного HTTPS сертификат
> принимается осознанно, потому что это локальный CA Caddy.

## Первичная настройка приложений

### DVWA

1. Откройте <http://127.0.0.1:4280/setup.php>.
2. Нажмите **Create / Reset Database** (БД уже создана MariaDB, DVWA создаёт
   таблицы).
3. Войдите на <http://127.0.0.1:4280/login.php>: `admin` / `password`.
4. Для большинства сценариев переключите **DVWA Security** на `low`
   (<http://127.0.0.1:4280/security.php>).

### crAPI

Откройте <http://127.0.0.1:8888>, зарегистрируйте пользователя через UI.
Администратор по умолчанию: `admin@example.com` / `Admin!123`. Письма
(подтверждение, восстановление пароля) видны в MailHog:
<http://127.0.0.1:8025>.

crAPI первому запуску может потребоваться 1–2 минуты: `crapi-web` ждёт
healthy-статуса identity/community/workshop.

## Запуск сканера по лаборатории

Домен в аргументе нужен только для имени папки результатов и scope. Реальный
адрес задаётся через `SCAN_BASE_URL`; сканер добавит его хост в allowlist.

```bash
# Juice Shop по HTTP: пассивные проверки
SCAN_BASE_URL=http://127.0.0.1:3000 \
  node web_scanner.js juice.local \
  --max-hosts 1 --no-crawl --no-api --no-inventory \
  --check headers.csp,headers.hsts,headers.clickjacking,cors.policy,cookies.flags

# Juice Shop по HTTPS с сертификатом внутреннего CA Caddy
SCAN_BASE_URL=https://127.0.0.1:8443 \
  node web_scanner.js juice.local --max-hosts 1 --check headers.hsts

# Активные проверки — только по локальному стенду
SCAN_BASE_URL=http://127.0.0.1:3000 \
  node web_scanner.js juice.local --active --check xss.reflected,sqli.error
```

DVWA отвечает после логина; чтобы проверять аутентифицированные страницы,
передайте cookie из браузера:

```bash
SCAN_BASE_URL=http://127.0.0.1:4280 \
  node web_scanner.js dvwa.local \
  --cookie "PHPSESSID=<из браузера>; security=low" \
  --insecure-auth-http \
  --active --check xss.reflected
```

Активные проверки (`--active`) выполняют реальные запросы и могут изменить
состояние уязвимого приложения. Запускайте их **только** против этой
лаборатории; для внешних целей нужен отдельный письменный scope.

## E2E-сценарии

`npm run lab:e2e` запускает `web_scanner.js` для сценариев из
`lab/e2e-scenarios.json` и сверяет ожидаемые находки. Runner сначала ждёт
готовность сервисов (как `lab:smoke`), затем для каждого сценария:

- создаёт отдельный временный каталог и запускает сканер с `SCAN_BASE_URL`;
- для DVWA сам выполняет вход `admin` / `password`, при необходимости
  предварительно Create/Reset Database, и выставляет `security=low`;
- проверяет `checks.json` и `summary.findings`: префикс id, severity и
  попадание находки в общий экспорт;
- пишет HTML/JSON/SARIF и `artifacts.json` в изолированный каталог прогона.

Сценарии (core-профиль):

| Сценарий | Цель | Ожидание |
| --- | --- | --- |
| `juice-shop-passive` | Juice Shop | `checks.csp.missing`, `checks.security-txt` |
| `https-hsts` | HTTPS Caddy | `checks.hsts.missing` |
| `dvwa-reflected-xss` | DVWA XSS (low) | `checks.xss.*` (high) |
| `dvwa-error-sqli` | DVWA SQLi (low) | `checks.sqli.error.*` (high) |

```bash
npm run lab:e2e                          # все core-сценарии
npm run lab:e2e -- --scenario dvwa-error-sqli
npm run lab:e2e -- --json                # машинный результат
npm run lab:e2e -- --keep                # сохранить каталоги прогонов
npm run lab:e2e -- --list                # список сценариев
```

Сценарии не выходят во внешнюю сеть: все URL — `127.0.0.1`, nmap отключён,
`--inventory`/`--api` выключены там, где они не нужны. Полный прогон
занимает несколько секунд на поднятом стенде.

Офлайн-версия E2E входит в `npm test`: `tests/lab/e2e.test.js` поднимает
локальную фикстуру и полным прогоном сканера проверяет CSP, cookie-флаги,
reflected XSS и error-based SQLi без Docker. Сценарий `offline-recon` там же
запускает полную разведку без Docker (`crawl`/JS/API/`inventory`) против
loopback-маршрутов `/openapi.json`, `/graphql`, `/assets/app.js` и
`/api/v1/users`: проверяются `summary.api.stats.specsFound`,
`graphqlIntrospection`, `summary.crawl.stats.pagesFetched`, компоненты
`summary.tech`, находки `api.openapi.*`/`api.graphql-introspection.*` и
созданные `api.json`/`inventory.json`. Запуск одного файла:

```bash
node --test tests/lab/e2e.test.js
```

Все запросы идут только на `127.0.0.1`; Docker и внешняя сеть не используются.

## Что проверяет smoke

`npm run lab:smoke` — это лёгкий health-check, а не E2E-тест:

- параллельно опрашивает endpoints из `lab/lab-manifest.json`;
- требует ожидаемый статус (`200`) и маркер приложения в HTML;
- делает только `GET`, не логинится, не отправляет формы и не запускает
  сканер;
- при `--profile full` дополнительно проверяет crAPI и MailHog;
- `--json` печатает машинный результат, exit code `1` — если что-то не
  поднялось.

Полные E2E-сценарии с проверкой находок — `npm run lab:e2e`
(`lab/e2e-scenarios.json`, `tests/lab/*`).

## Troubleshooting

| Симптом | Причина / решение |
| --- | --- |
| `port is already allocated` | Занят 3000/4280/8443/8888/8025. Остановите конфликтующий процесс или измените порт в compose **и** манифесте. |
| DVWA открывается, но логин не работает | Не выполнен `/setup.php` → **Create / Reset Database**; проверьте `docker compose logs dvwa-db`. |
| Браузер ругается на сертификат | Ожидаемо: Caddy использует внутренний CA. Для сканера это lenient TLS; для браузера можно принять исключение. |
| crAPI долго не стартует | Дождитесь healthy-статусов; на ARM возможна эмуляция amd64. `docker compose --profile crapi ps`. |
| `https` unhealthy | Проверьте `docker compose logs https`; Caddy выпускает сертификат в volume `caddy-data`. |
| `502` на `:8888` или `:8025` | crAPI не запущен: поднимите профиль `crapi` (`npm run lab:up:full`). Без профиля эти порты обслуживает Caddy и отвечает `502`. |
| `502` на `/chatbot` в crAPI | Ожидаемо: чат-бот и ChromaDB исключены из лаборатории. |
| После сброса данных нет | `down -v` удаляет MariaDB/Postgres/Mongo и CA Caddy; при следующем старте CA создаётся заново. |

## Файлы

- `lab/docker-compose.yml` — сервисы, фиксированные версии, loopback-порты.
- `lab/Caddyfile` — локальный HTTPS с внутренним CA.
- `lab/lab-manifest.json` — endpoints, маркеры, версии и параметры скана.
- `lab/e2e-scenarios.json` — сценарии, проверки и ожидаемые находки.
- `scripts/lab-smoke.js` — health-check (`npm run lab:smoke`).
- `tests/lab/e2e-runner.js` — live-runner E2E (`npm run lab:e2e`).
- `tests/lab/fixture-server.js` — офлайн-фикстура для тестов без Docker (страницы, формы, XSS/SQLi, OpenAPI/GraphQL, JS-скрипт и API-маршруты).
- `tests/lab.test.js` — статические проверки compose/манифеста и тесты smoke.
- `tests/lab/e2e.test.js` — офлайн-E2E и проверки сценариев.
