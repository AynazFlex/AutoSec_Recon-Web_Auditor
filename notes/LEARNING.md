# Учебные заметки

## 2026-12-27 — `dns.resolveTxt` отдаёт чанки одной записи, а нормализатор считал их разными записями

### Ручной сценарий

1. Просканировать домен с длинной TXT-записью SPF или DMARC, которая не помещается в один 255-байтовый чанк (например, несколько `include` или длинный `rua`).
2. Посмотреть `summary.json` (`dnsAudit.spf`/`dnsAudit.dmarc`) и DNS-секцию `report.html`.

### Наблюдаемый признак

Вложенные массивы `[[chunk1, chunk2], ...]` разворачивались в плоский список строк, поэтому `v=spf1 ` терялся как отдельная «запись», а остальные чанки становились отдельными TXT-записями. В итоге SPF/DMARC выглядели отсутствующими или разбирались по обрывку, а DMARC-теги `p`/`rua` могли не находиться.

### Почему это баг

`dns.resolveTxt` возвращает массив записей, где каждая запись — массив строковых чанков. Чанки одной записи нужно склеивать без разделителя в порядке следования; плоский массив строк — это совместимый вход для тестов/старых вызовов. Нестроковые и пустые значения следует отбрасывать, а итоговую запись обрезать по краям.

### Что делает сканер

- `flattenTxtRecords` в `lib/dns-audit.js` обрабатывает каждый элемент верхнего массива как одну запись: строку берёт как есть, массив склеивает из строковых чанков без разделителя, пустые/нестроковые значения игнорирует, результат обрезает по краям; не-массив на входе даёт `[]`.
- `evaluateSpf`/`evaluateDmarc`/`evaluateMtaSts`/`evaluateTlsRpt` уже используют этот нормализатор, поэтому chunked SPF с `include`/`-all`, DMARC с `p=reject; rua=...`, MTA-STS и TLS-RPT разбираются целиком, включая токены, разорванные между чанками.
- Сетевые вызовы `scanner.js` и публичные id находок не менялись.

### Чего не делает

- Не выполняет дополнительных DNS/HTTP-запросов и не меняет лимиты сканирования.
- Не пытается «починить» запись без ведущего `v=spf1`/`v=DMARC1` — она по-прежнему считается отсутствующей/неподходящей.
- Не склеивает между собой разные TXT-записи: каждый вложенный массив остаётся отдельной записью.

### Что осталось непонятным / на заметку

- CAA через `evaluateCaa` по-прежнему принимает объекты/строки `dns.resolveCaa` и не проходит через `flattenTxtRecords`.
- Плоский массив строк сохраняет прежнюю семантику «каждый элемент — отдельная запись»; если старый код передавал туда чанки одной записи, их нужно передавать вложенным массивом.

## 2026-12-26 — аудит после R1–R14: где разведка теряет уже полученные данные

### Ручной сценарий

1. Проверить реальные DNS-ответы с длинной TXT-записью, HTML с `<base href>`, JS-скрипт с source map и два скрипта с секретами одного типа.
2. Сравнить, что видит сканер, с тем, что реально есть в ответах.

### Наблюдаемый признак

- `flattenTxtRecords` разворачивает чанки одной TXT-записи в отдельные записи, поэтому длинный SPF/DMARC может потерять префикс `v=spf1`/`v=DMARC1`.
- `extractForms`/`extractScripts` игнорируют `<base href>`, хотя `extractLinks` его уже учитывает.
- Source map сканируется как сырой JSON: `sourcesContent` и JSON-экранирование не разбираются.
- Глобальный `seenMatches` скрывает секреты/API-пути из второго и последующих скриптов, хотя id находки привязан к URL скрипта.
- GraphQL ищется только по фиксированному списку путей; нестандартный endpoint из JS/краулера не проверяется.
- Динамические JS-чанки из содержимого скриптов не попадают в `tech.chunks`/`inventory.json`.

### Почему это баг

Это не новые атаки, а потеря или искажение уже собранных разведочных данных. Из-за этого отчёт может показать ложное отсутствие SPF/DMARC, пропустить секрет во втором скрипте, не увидеть GraphQL или неполный список чанков.

### Что планируется

- `AGENT_TASKS_DEEPENING_R2.md`: шесть небольших задач R15–R20 с тестами (положительные/отрицательные/граничные), без новых зависимостей, активных запросов и CLI-флагов.
- Для каждой задачи сохраняются публичные id находок, существующие поля summary и лимиты; новые поля только добавляются обратносовместимо.
- План и журнал обновлены в `PROJECT_STATE.md`; реализация начинается с R15 отдельной сессией.

### Чего не делает

- Планирование не меняет код, тесты и не выполняет сетевых запросов.
- Не пересматривает закрытые R1–R14 и не меняет `lab/e2e-scenarios.json`.

### Что осталось непонятным / на заметку

- Точные лимиты `parseSourceMap` (число исходников/объём) и лимит GraphQL-кандидатов зафиксированы в плане как ориентир и уточняются при реализации R17/R19 по существующим константам стиля.
- Если при R17/R18 интеграционные сценарии потребуют расширения офлайн-фикстуры, это делается без изменения прежних маршрутов `/search`, `/item`, `/robots.txt`.

## 2026-12-26 — офлайн E2E проверял только проверки, а не crawl/JS/API/inventory

### Ручной сценарий

1. Запустить `node web_scanner.js fixture.local` против локального стенда, где есть OpenAPI, GraphQL introspection, JS-скрипт с `fetch("/api/v1/users")` и заголовок `X-Powered-By: Express`.
2. До R14 офлайн-фикстура `tests/lab/fixture-server.js` не отдавала эти маршруты, а `tests/lab/e2e.test.js` запускал сканер с `api: false`, `inventory: false`, поэтому проверял только пассивные/активные проверки уязвимостей.

### Наблюдаемый признак

Не было офлайн-теста, который одним прогоном подтверждает этапы разведки: краулер не видел JS-скрипт и API-ссылку, `discoverApi` не находил OpenAPI/GraphQL, `summary.tech` оставался без компонентов, а `api.json` и `inventory.json` не проверялись в E2E.

### Почему это баг

Единичные unit-тесты покрывали парсеры, но не связку `web_scanner.js`: краулер → JS-endpoint'ы → API discovery → инвентарь технологий → `writeUnifiedInventory`. Без интеграционной фикстуры регрессия в оркестрации этапов или в проверке `runScenario` (`crawl`/`api`/`inventory: true`) могла пройти незамеченной, особенно без Docker.

### Что делает сканер

- `tests/lab/fixture-server.js`: добавляет на loopback-сервер `/openapi.json` (OpenAPI 3 с `paths`/`parameters`/`requestBody`), `/graphql` (JSON с `data.__schema` только для GET с `query`), `/assets/app.js` (с `fetch("/api/v1/users")` и `sourceMappingURL`) и `/assets/app.js.map`, `/api/v1/users` (JSON на GET, `Allow` на OPTIONS), `X-Powered-By: Express` и `<script src="/assets/app.js">` на `/`. Прежние `/search`, `/item`, `/robots.txt` сохранены.
- `tests/lab/e2e.test.js`: добавляет offline-тест `offline-recon`; запускает `runScenario` с runtime `baseUrl` на ephemeral-порт, `crawl/api/inventory: true`, `active: false` и `checks: ["http.security-txt"]`.
- Проверки теста: `summary.crawl.stats.pagesFetched >= 1`, `summary.api.stats.specsFound >= 1`, `graphqlFound/graphqlIntrospection >= 1`, Express в `summary.tech`, `api.openapi.*`/`api.graphql-introspection.*` в `summary.findings`, созданные `api.json`/`inventory.json`, а также источники и технологии в inventory.
- `tests/lab/e2e-runner.js`: изменений не потребовалось — `runScenario` уже принимает runtime `baseUrl` и не добавляет `--no-api`/`--no-inventory`/`--no-crawl` при `true`.

### Чего не делает

- Не поднимает Docker и не выполняет запросы во внешнюю сеть: сервер слушает только `127.0.0.1`, сканер идёт только на его ephemeral-порт.
- Не меняет `lab/e2e-scenarios.json`, CLI-флаги, активные проверки и существующие маршруты фикстуры.
- Не добавляет новых зависимостей или принудительных `--active` проверок: `http.security-txt` пассивная.

### Что осталось непонятным / на заметку

- `offline-recon` проверяет именно разведочный конвейер без Docker; live-сценарии DVWA/Juice Shop/crAPI по-прежнему запускаются через `npm run lab:e2e`.
- `runScenario.files` не перечисляет `api.json`/`inventory.json`; тест проверяет их наличие через `fs.existsSync` в `runDir`, не расширяя контракт runner'а.
- Чтобы новые технологии попадали в `summary.tech`, фикстура явно отдаёт `X-Powered-By: Express`, а не полагается на эвристический HTML-маркер.

## 2026-12-26 — FFUF не перебирал расширения, а его JSON разбирался inline с потерей полей

### Ручной сценарий

1. Запустить `node web_scanner.js example.com` на стенде, где есть `backup.bak`, `config.php~`, `admin.old` или другие файлы с расширениями, а не только пути из словаря.
2. Посмотреть `summary.json` (`fuzzResults`) и `ffuf_out.json` (поля `words`, `lines`, `duration`, `input`, `position`).

### Наблюдаемый признак

FFUF запускался без `-e`, поэтому файлы с расширениями не находились. JSON разбирался прямо в `web_scanner.js`: сохранялись только `url/status/length/redirectLocation/contentType`, остальные поля терялись, не было лимита/дедупликации и отдельного тестируемого парсера; невалидные URL могли попасть в `fuzzResults`.

### Почему это баг

Расширения — частая часть контент-разведки (резервные копии, старые версии, скрипты на других языках), а без явного списка `-e` они не перебираются. Inline-разбор сложно тестировать, он не ограничивал объём и не нормализовал значения; при этом нельзя менять поведение по умолчанию без opt-in, потому что каждый дополнительный список расширений кратно увеличивает число запросов.

### Что делает сканер

- `lib/ffuf.js`:
  - `normalizeFfufExtensions(value)` принимает массив или строку через запятую/пробелы, убирает ведущие/хвостовые точки, приводит к lower-case, оставляет только `[a-z0-9]{1,10}`, дедуплицирует и ограничивает 20 значениями (`[".PHP", "bak", "php", "bad/ext", ""]` → `["php", "bak"]`);
  - `formatExtensionArg(extensions)` собирает значение для `-e` в виде `.php,.bak` (пустой список → пустая строка);
  - `buildFfufArgs(options)` строит прежние аргументы ffuf (`-u/-w/-t/-rate/-timeout/-mc`, auth-аргументы, `-o/-of json/-s`) и добавляет `-e <список>` только если расширения непустые;
  - `parseFfufJson(text, { maxResults = 500 } = {})` безопасно разбирает JSON-вывод (`results` обязан быть массивом), возвращает `{ url, status, length, redirectLocation, contentType, words, lines, durationMs, input, position }`: числа нормализуются (status строкой/числом), `duration` из наносекунд переводится в `durationMs`, URL проверяется как http/https (опционально фильтруется по `baseUrl`/`domain`), дубли по URL схлопываются, результат ограничивается `maxResults`; пустой/битый JSON и не-массив `results` → `[]` без исключения; тела/заголовки ответов в результат не попадают.
- `lib/config.js`/`config.json`: `ffuf.extensions: []` по умолчанию (аргументы и число запросов как раньше), `ffuf.maxResults: 500`; при загрузке `extensions` нормализуется через `normalizeFfufExtensions`, `maxResults` ограничивается 1–5000; CLI-флагов не добавлялось — настройка только через `config.json`.
- `web_scanner.js`: `fuzzWebFiles` собирает аргументы через `buildFfufArgs`, при непустых расширениях передаёт `-e`, затем разбирает `ffuf_out.json` через `parseFfufJson` с `maxResults` из конфига; битый JSON логируется, `summary.fuzzResults` и `buildFuzzFindings` сохраняют прежний формат.

### Чего не делает

- Не включает расширения по умолчанию, не добавляет новых CLI-флагов и не меняет `rate/threads/timeout/wordlist/-mc`.
- Не сохраняет сырые тела, заголовки и cookie ответов FFUF в `summary.json`, не меняет `buildFuzzFindings` и находки.
- Не выполняет дополнительных сетевых запросов вне обычного запуска ffuf; непустой `extensions` лишь увеличивает перебор по словарю.

### Что осталось непонятным / на заметку

- `maxResults` ограничивает число записей после дедупликации, а не число HTTP-запросов FFUF; число запросов зависит от словаря, расширений и `-mc`.
- `durationMs` считается из `duration` FFUF (наносекунды) с точностью до 0.001 мс; при наличии готового `durationMs` берётся он.
- Если в `input` FFUF есть вложенные объекты/массивы, они отбрасываются: сохраняются только строковые/числовые/булевы/null значения.

## 2026-12-26 — определение CMS смотрело только на три HTML-подстроки

### Ручной сценарий

1. Запустить `node web_scanner.js example.com` по сайту на WordPress/Drupal/Joomla/Shopify/Nuxt/Tilda, где CMS видна по `meta generator`, cookie или заголовкам, а не по `/_next/`/`/wp-content/`/`/bitrix/` в HTML.
2. Открыть `summary.json` (`cms`, `cmsDetails`) и `report.html`.

### Наблюдаемый признак

`detectCMS` в `web_scanner.js` делал `html.includes` только для `/_next/`/`turbopack`, `/wp-content/`, `/bitrix/`; WordPress с `meta generator` или `X-Powered-By`, Drupal с `X-Drupal-Cache`, Joomla/Shopify/Nuxt/Tilda не определялись, а объяснения выбора и уверенности не сохранялось.

### Почему это баг

CMS-маркеры часто находятся в заголовках/cookie/meta, а не только в путях HTML. Потеря этих признаков искажает `summary.cms` и лишает отчёт контекста для ручной проверки; при этом нельзя угадывать CMS по общему HTML (React/ASP.NET и т.п.).

### Что делает сканер

- `lib/cms.js`, `detectCms({ html, headers, cookies })` → `{ primary, detected: [{ name, confidence, source }] }`:
  - HTML-маркеры: Next.js `/_next/`, `__NEXT_DATA__`, `turbopack`; WordPress `wp-content`/`wp-includes`; 1C-Bitrix `/bitrix/`; Drupal `sites/default/files`; Joomla `/media/jui/`; Shopify `cdn.shopify.com`; Nuxt `/_nuxt/`, `__NUXT__`; Tilda `tildacdn.com`/`data-tilda-*`/`tilda.ws`/`tilda.cc`/`tilda-form|open|module`/`t-records`;
  - заголовки в любом регистре: `X-Powered-By` (WordPress/1C-Bitrix), `X-Drupal-Cache`, `X-Shopify-Stage`; значения-массивы объединяются;
  - `meta generator` для WordPress/1C-Bitrix/Drupal/Joomla/Tilda;
  - cookie `wordpress_*` / `_shopify_*` (включая `Set-Cookie` из заголовков);
  - приоритет фиксирован: Next.js → WordPress → 1C-Bitrix → Drupal → Joomla → Shopify → Nuxt → Tilda; для каждой CMS выбирается лучший `confidence` (`high`/`medium`) и его `source` (`html`/`meta`/`header`/`cookie`); без явных маркеров — `Custom / Static HTML` и `detected: []`;
  - мусорные/нестроковые поля и битые HTML-сущности не бросают исключений.
- `web_scanner.js`: `detectCMS(baseUrl)` использует `detectCms`, сохраняет `summary.cms` строкой и добавляет `summary.cmsDetails`; `summary.server` по-прежнему берётся из `response.headers.server`; новых запросов и полей конфигурации нет.
- `lib/report.js`: при наличии `cmsDetails` в заголовке отчёта показывается строка `CMS-признаки` со списком `name (source, confidence)` через `escapeHtml`; без поля отчёт выглядит как раньше.

### Чего не делает

- Не делает сетевых запросов, не парсит JS-бандлы и не доказывает CMS — это пассивная эвристика для приоритизации ручной проверки.
- Не добавляет находки в `findings` и не меняет счётчики severity/экспорт/SARIF.
- Не детектирует CMS по общим признакам вроде React/ASP.NET/WordPress-подобных классов без явных маркеров.

### Что осталось непонятным / на заметку

- При нескольких CMS в `detected` попадают все найденные по приоритету, но `primary` — первая по фиксированному списку, даже если у другой CMS confidence выше; это осознанный детерминированный выбор.
- Для одной CMS сохраняется только лучший источник/confidence (например, HTML с `high` важнее `turbopack` с `medium`), а не список всех совпавших маркеров.

## 2026-12-26 — XML Nmap разбирался вручную и терял hostnames/CPE/сервисы

### Ручной сценарий

1. Запустить `node scanner.js example.com` с включённым nmap (без TUN/VPN).
2. Открыть `summary.json` (`openPorts`, `nmapHosts`) и `report.html` (таблица портов), а также `scan_*_metasploit.rc`.

### Наблюдаемый признак

`openPorts` содержал только `ip/port/service/product/version`: hostnames хоста, CPE, tunnel/method/extraInfo из XML терялись. В таблице отчёта не было видно имён хостов и CPE, а логика разбора XML была встроена в `scanner.js` и не покрывалась unit-тестами.

### Почему это баг

XML Nmap содержит несколько `<address>`, список `<hostname>`, несколько `<cpe>` и атрибуты сервиса `tunnel`/`method`/`extrainfo`. Ручной разбор выбирал один адрес и игнорировал остальные поля, поэтому корреляция портов с доменными именами и CVE-контекст по CPE были неполными; ошибки в разборе могли ломать генерацию `.rc` и `summary.json`.

### Что делает сканер

- `lib/nmap.js`, `parseNmapXml(xml, { maxHosts = 500, maxPorts = 5000 })`:
  - нормализует одиночные и массивные `host`/`port`/`hostname`/`cpe` (xml2js `explicitArray: false`);
  - выбирает IPv4-адрес хоста, если его нет — первый доступный адрес;
  - берёт только открытые порты (`state === "open"`), для сервиса сохраняет `name/product/version/extrainfo/tunnel/method` и массив CPE; хосты без открытых портов в `hosts` не попадают;
  - возвращает `{ hosts: [{ ip, hostnames, ports: [{ port, state, service, product, version, extraInfo, tunnel, method, cpe }] }], openPorts: [{ ip, port, service, product, version, hostnames, cpe, tunnel }] }`; на пустом/битом XML — пустые структуры без исключения; лимиты обрезают хосты и открытые порты.
- `buildMetasploitCommands(hosts, { xmlPath, targetDomain })` вынесен из scanner.js: сохраняет прежний формат `.rc` (`db_status`, `db_import`, `hosts`, `services`, `search name:... type:exploit`), `product/version` санитизируются через `safeForRc`, путь и домен очищаются от кавычек/переводов строк.
- `scanner.js` использует общий парсер, заполняет `scanSummary.nmapHosts` и `openPorts` с новыми полями `hostnames/cpe/tunnel`; TUN/VPN guard, `evaluateOpenPorts` и обработка отсутствующего/пустого XML сохранены.
- `lib/report.js` при наличии `hostnames`/`cpe` добавляет в таблицу портов колонки `HOSTNAMES`/`CPE` с экранированием; старые `openPorts` без новых полей рендерятся как раньше.

### Чего не делает

- Не меняет список портов/аргументы nmap и не добавляет сетевых запросов.
- Не меняет TUN/VPN guard (`lib/nmap-guard.js`) и `evaluateOpenPorts`.
- Не сохраняет сырой XML в `summary.json` и не добавляет новых полей в находки.

### Что осталось непонятным / на заметку

- `cpe` — массив строк (в XML `<cpe>` может повторяться); старая логика пропускала открытый порт без `<service>`, новая сохраняет его с `service: "unknown"`, `product: "Unknown"` (такие порты не дают `search`-команду в `.rc`).
- Если у хоста нет IPv4, берётся первый доступный адрес (например, IPv6); при отсутствии адресов хост пропускается.
- `maxHosts` считает только хосты с открытыми портами, а `maxPorts` — общее число открытых портов по всем хостам.

## 2026-12-26 — краулер видел только `<a>`/`<area>` и не учитывал `<base href>`

### Ручной сценарий

1. Открыть страницу цели, где навигация или встроенные документы заданы через `<iframe src>`, `<frame src>`, `<embed src>`, `<object data>` или `<meta http-equiv="refresh" content="0;URL=/next">`, а относительные ссылки разрешаются от `<base href="/sub/">`.
2. Запустить `node web_scanner.js` и посмотреть `inventory.json`/`summary.crawl` и `report.html`.

### Наблюдаемый признак

В инвентарь краулера попадали только ссылки из `<a href>` и `<area href>`, причём относительные URL разрешались от URL страницы, а не от `<base href>`. Страницы, на которые ведут iframe/frame/embed/object или meta refresh, не обходились; при `<base href="/sub/">` ссылки `page` резолвились в `/dir/page` вместо `/sub/page`.

### Почему это баг

Краулер задуман как сбор поверхностей для ручной проверки без выполнения JS и отправки форм. Встроенные документы и мета-редиректы — такие же same-origin поверхности, как обычные ссылки; потеря `<base href>` искажала все относительные URL на странице.

### Что делает сканер

- `lib/crawl.js`, `extractLinks(html, baseUrl)`:
  - находит первый валидный `<base href>` (непустой, разрешается в `http:`/`https:`) и использует его как базу для относительных URL; сама `<base>` ссылкой не считается, пустой/невалидный base игнорируется;
  - дополнительно разбирает `iframe[src]`, `frame[src]`, `embed[src]`, `object[data]` и `meta[http-equiv="refresh"][content]`; из content извлекается только значение после `url=` (кавычки/без кавычек, регистр `Refresh`/`URL`, пробелы), без выполнения редиректа; meta refresh без `url=` игнорируется;
  - сохраняет пропуск `#`, `javascript:`, `mailto:`, `tel:`, `data:`, `blob:`, `vbscript:`, удаление fragment, нормализацию и дедупликацию ссылок в порядке появления.
- `crawlSite` продолжает использовать `extractLinks` и прежние ограничения: same-origin, `robots.txt` (включая iframe-цели), `maxDepth`/`maxLinks`/`maxPages`, внешние ссылки считаются в `stats.externalLinks` и не запрашиваются; формы и JS не отправляются/не исполняются.

### Чего не делает

- Не исполняет meta refresh, JS, не загружает внешние origin и не отправляет формы.
- Не меняет парсинг форм/скриптов, формат `summary.crawl`/`inventory.json` и id находок.
- Не поддерживает сложные/нестандартные синтаксисы meta refresh с url в кавычках внутри других параметров сверх простого `url=` разбора.

### Что осталось непонятным / на заметку

- `extractLinks` (как и раньше) возвращает и внешние абсолютные URL для инвентаря/статистики; фильтр same-origin выполняется в `crawlSite` через `normalizeCrawlUrl`.
- `<base href>` влияет только на `extractLinks`; `extractForms`/`extractScripts` по-прежнему разрешают URL от `baseUrl` страницы — это осознанно ограниченное изменение в рамках задачи.

## 2026-12-26 — инвентарь не видел версий клиентских JS-библиотек из script URL

### Ручной сценарий

1. Открыть страницу цели, которая подключает `jquery-3.5.1.min.js`, `lodash-4.17.20.min.js`, `bootstrap-4.6.0.bundle.js` или библиотеки с CDN (`/jquery/3.5.1/jquery.min.js`, `lodash@4.17.21/lodash.min.js`).
2. Запустить `node web_scanner.js` и открыть `tech.json`/`inventory.json` и `report.html`.

### Наблюдаемый признак

`detectTechnologies` распознавал серверные компоненты, фреймворки и React/Angular без версии, но клиентские библиотеки из имён скриптов не попадали в `components` с версией. Поэтому `matchAdvisories` и `cve.inventory` не могли сопоставить их с офлайн-кэшем OSV/CVE, хотя точная версия прямо указана в URL.

### Почему это баг

Версия клиентской библиотеки — пассивно наблюдаемый факт из HTML; без её извлечения теряется CVE-контекст для сотен реальных приложений. При этом версию нельзя угадывать по содержимому чанка или принимать query-параметр `?v=...` за версию.

### Что делает сканер

- `lib/inventory.js`, `extractClientLibraryComponents(html, baseUrl = "")`:
  - разбирает `<script src>` и `<link rel="preload"/"modulepreload">` для скриптов (включая внешние CDN), нормализует путь относительно `baseUrl`, но не делает сетевых запросов;
  - распознаёт ограниченный список `jquery`, `lodash`, `bootstrap`, `moment`, `handlebars`, `vue`, `react`, `underscore` только при явной версии `x.y[.z]` в имени файла (`jquery-3.5.1.min.js`, `bootstrap-4.6.0.bundle.js`, `moment-2.29.4.min.js`) или в соседнем сегменте CDN-пути (`/jquery/3.5.1/jquery.min.js`, `lodash@4.17.21`, `react@17.0.2/umd/react.production.min.js`);
  - игнорирует query (`?v=1.2.3`), `.js.map`, `app.js`/`chunk-abc123.js`, файлы без версии (`jquery.min.js`, `bootstrap.bundle.min.js`) и `jquery-ui` (не приписывает версию `jquery` из пути);
  - создаёт компонент `{ name, version, source: "script-url", confidence: "medium", ecosystem: "npm" }`, дедуплицирует через существующий `addComponent`: при равной confidence остаётся первая встреченная версия, более надёжный источник может её заменить.
- `buildInventory`: добавляет клиентские компоненты к результату `detectTechnologies` до `matchAdvisories`, поэтому точные совпадения офлайн-кэша дают `inventory.advisories`/находки `cve.inventory` с `source: script-url`; без совпадения кэша CVE не создаются.
- `lib/report.js` не менялся: таблица компонентов уже показывает и экранирует `name`/`version`/`source`; добавлен тест на `script-url` и XSS-поля.

### Чего не делает

- Не запрашивает внешние CDN и не скачивает скрипты ради разбора версии.
- Не угадывает версии по содержимому JS-чанков, query-параметрам или имени без версии.
- Не расширяет список библиотек за пределы восьми явно перечисленных и не сопоставляет CVE без точного офлайн-кэша.

### Что осталось непонятным / на заметку

- При подключении двух разных версий одной библиотеки в одной странице хранится первая (при одинаковой confidence), а не список; конфликт не влияет на найденную строку, если нужен воспроизводимый результат.
- CDN-пути с кастомными переименованиями (`lib.min.js`) без имени библиотеки и версии не распознаются — это осознанно консервативная эвристика.

## 2026-12-26 — API discovery не видел spec-URL из JS/краулера и терял поля requestBody

### Ручной сценарий

1. Запустить `node web_scanner.js` по цели, где `/api/openapi.json` или `/swagger.json` указан только в JS/ссылке краулера, а схема описывает поля через `requestBody`/`$ref` или Swagger `in: body`.
2. Открыть `api.json`/`summary.api` и `report.html`.

### Наблюдаемый признак

`discoverApi` проверял только фиксированный `specPaths`, поэтому найденная в JS/краулере схема не парсилась; у найденных схем не было источника (`source`). `parseOpenApiSpec` собирал только `parameters` операции, а имена полей `requestBody`, `example`-ключи и Swagger `body` properties в `parameters` не попадали.

### Почему это баг

Реальные приложения часто отдают OpenAPI по нестандартному пути, который известен только из JS/ссылок; без него теряется схема API. А без имён полей тела запроса отчёт не показывает поверхность параметров.

### Что делает сканер

- `lib/api.js`:
  - `discoverApi` после `specPaths` собирает дополнительные same-origin spec-кандидаты из `jsEndpoints`, `crawl.links` и `crawl.forms`: путь похож на спецификацию, если имя содержит `openapi|swagger|api-docs` с `.json` или без расширения, либо это `.json` под API-путём; дедупликация с уже проверенными URL, лимит `maxExtraSpecPaths` (по умолчанию 10), проверка через тот же `request`/`robots`/`maxSpecBytes`/`maxSpecPaths`; `data`/YAML и невалидный JSON просто не парсятся (`parseOpenApiSpec` возвращает null) и не дают находок;
  - каждый найденный `openapi` получает `source`: `"path"` (фиксированный список), `"js"`, `"crawl-link"`, `"crawl-form"`; прежние поля и id находок `api.openapi.*` не меняются;
  - `collectParameters` дополнительно обходит `requestBody`/`content[*].schema` (через локальные `$ref`, с защитой от циклов, глубиной до 2 и лимитом 100 имён), `schema.example` (только ключи объектов, значения игнорируются), Swagger 2.0 `in: body` schema properties и `formData` names; в результат попадают только имена без значений/секретов.
- `lib/report.js`: в таблице OpenAPI добавлена колонка «ИСТОЧНИК» со значением `spec.source` (или `—` для старых summary), всё через `escapeHtml`.
- `web_scanner.js` уже передаёт `jsEndpoints`/`crawl` в `discoverApi`, поэтому `api.json` и `summary.api` получают `source` без изменений формата старых полей.

### Чего не делает

- Не парсит YAML-спецификации (нет YAML-зависимости; JSON-парсер вернёт null).
- Не запрашивает внешние spec-URL и не нарушает `robots.txt`; новые сетевые запросы только через существующий `fetchPage`/HTTP-клиент для дополнительных same-origin кандидатов.
- Не включает значения `example`, не строит тело запроса и не атакует найденные endpoint'ы.

### Что осталось непонятным / на заметку

- `.json`-пути под `/api/...` считаются spec-кандидатами даже без `openapi|swagger|api-docs` в имени; если файл не OpenAPI-схема, он отбрасывается парсером, но может быть запрошен (в пределах лимита 10).
- При совпадении URL из `specPaths` и JS/краулера побеждает фиксированный путь (`source: "path"`); среди дополнительных источников приоритет у JS, затем ссылки, затем формы.
- Глубина вложенных schema ограничена 2 переходами от корня (ключи корня, дочерних и внучатых объектов); более глубокие поля в `parameters` не попадают.

## 2026-12-25 — JS-OSINT пропускал известные форматы ключей и игнорировал sourceMappingURL

### Ручной сценарий

1. Запустить `node web_scanner.js` по цели, чей JS содержит AWS/GitHub/Slack/Google-ключ или приватный ключ, а также директиву `//# sourceMappingURL=...`.
2. Открыть `summary.json` (`jsSecrets`, `findings`, `jsEndpoints`) и `report.html`.

### Наблюдаемый признак

`scanJsContent` искал только обобщённый `secret|api_key|token` с энтропией и Telegram-токен; известные форматы ключей не давали находок. Source map искался только добавлением `.map` к URL `.js`, а директива `sourceMappingURL` (особенно с нестандартным путём/query) не учитывалась.

### Почему это баг

Известные форматы ключей (AWS/GitHub/Slack/Google/private key) имеют характерные префиксы и должны обнаруживаться даже без имени переменной `apiKey`/`token`. Source map может лежать не рядом со скриптом: директива `sourceMappingURL` указывает фактический URL, причём внешние карты запрашивать нельзя.

### Что делает сканер

- `lib/js-osint.js`:
  - `scanJsSecrets(content)` возвращает группы `{ type, kind, severity, matches }` для AWS `AKIA[0-9A-Z]{16}`, GitHub `gh[pousr]_[A-Za-z0-9]{20,}`, Slack `xox[baprs]-...`, Google `AIza[0-9A-Za-z_-]{35}`, приватного ключа только по заголовку `-----BEGIN ... PRIVATE KEY-----` (без тела), Telegram и прежнего `Potential Key` (имя похоже на secret/api_key/token/auth_key, значение ≥16 символов и энтропия ≥3.2). Совпадения заменяются маркерами `[redacted-aws]`, `[redacted-github]`, `[redacted-slack]`, `[redacted-google]`, `[redacted-private-key]`, `[redacted]`, `[redacted-telegram-token]`; сырые значения не возвращаются; пересечения с известными форматами не дублируются в `Potential Key`; лимит 50 на тип.
  - `extractSourceMapUrl(content, scriptUrl)` ищет последнюю директиву `//# sourceMappingURL=...` или `/*# sourceMappingURL=... */` (с кавычками/пробелами), разрешает относительный путь от URL скрипта, сохраняет query, принимает только `http(s)` и тот же origin; `data:`, внешние URL, пробелы в значении и невалидные URL отбрасывает.
- `web_scanner.js`: `scanJsContent` использует `scanJsSecrets`; формат `scanSummary.jsSecrets` (`{script,type,matches}`) и прежние находки `js.key.<script>`/`js.telegram.<script>` сохранены; новые форматы дают `js.secret.<kind>.<redacted-script-url>` severity `high` (приватный ключ — `critical`) с маскированным evidence. Для source maps URL берётся из директивы; при её отсутствии сохранён fallback `<script>.map` для `.js`; `loadedUrls` исключает повторную загрузку одного URL; `extractJsEndpoints` не менялся.
- `tests/js-osint.test.js`, `tests/report.test.js`, `tests/smoke.test.js`: проверки всех форматов, границ длины, нескольких ключей одного типа, отсутствия сырых секретов в summary/report/export, sourceMappingURL (относительный/корневой/query/блочный/внешний/`data:`), загрузки карты по директиве.

### Чего не делает

- Не проверяет валидность/живость найденных ключей сетевыми запросами и не разбирает source map как JSON (сканирует его текст как JS).
- Не загружает source maps с другого origin и не следует редиректам на внешний origin (это ограничивает HTTP-клиент/scope).
- Не меняет формат существующих находок `js.key.*`/`js.telegram.*` и не трогает `extractJsEndpoints`.

### Что осталось непонятным / на заметку

- Маскированные маркеры одного типа одинаковы, поэтому глобальный `seenMatches` в `scanJsContent` схлопывает несколько ключей одного типа в одном прогоне; `scanJsSecrets` при этом возвращает все совпадения (до 50).
- Валидные ключи с нестандартными префиксами (`ASIA...`, новые форматы GitHub/Slack) попадут только в `Potential Key`, если рядом есть подходящее имя переменной.
- Если в скрипте несколько директив `sourceMappingURL`, берётся последняя; относительные пути резолвятся от URL скрипта, а не от страницы.

## 2026-12-25 — SAN-имена из TLS-сертификатов терялись после проверки сертификата

### Ручной сценарий

1. Запустить `node web_scanner.js` по цели, чей TLS-сертификат содержит SAN с дополнительными поддоменами (`DNS:a.example.com, DNS:*.example.com, IP Address:...`).
2. Открыть `summary.json` (`tlsHosts`) и `report.html`.

### Наблюдаемый признак

`checkTlsHost` сохранял только issuer/subject/validity/protocol; SAN из `cert.subjectaltname` не разбирались, поля `san` и `summary.certSubdomains` отсутствовали, в отчёте кандидаты из сертификатов не показывались.

### Почему это баг

SAN — пассивный источник дополнительных поддоменов и признак охвата сертификата; без его разбора разведка теряла имена, которые уже известны целевому сертификату.

### Что делает сканер

- `lib/tls.js`:
  - `parseSubjectAltNames(value)` разбирает строку OpenSSL `subjectaltname`, берёт только `DNS:`-записи, приводит к lower-case, убирает завершающую точку/пробелы, оставляет wildcard `*.example.com` как есть, отбрасывает IP/email/URI и невалидные имена, дедуплицирует, обрезает имя до 253 символов и список до 50;
  - `certificateDetails` добавляет `san: [...]` в результат `checkTlsHost`, не меняя прежние поля;
  - `collectCertSubdomains(results, scope, { max = 100 })` собирает из `san` конкретные DNS-имена (без wildcard и IP), фильтрует по scope через `scope.allowsUrl("https://<name>/")`/`allows`; без scope — по домену результатов (эвристика последних двух меток); при бросающем/невалидном scope или невалидных именах возвращает пусто; сортирует, дедуплицирует и ограничивает `max`.
- `web_scanner.js`: в `checkAllTls` после сбора результатов записывается `scanSummary.certSubdomains = collectCertSubdomains(resultsWithWeak, scope)`. SAN-хосты не добавляются в `liveHosts`, HTTP-проверки, TLS-пробы, краулер или фаззинг.
- `lib/report.js`: при непустом `certSubdomains` выводится секция «SAN-кандидаты» с нумерованным/маркированным списком через `escapeHtml` и пометкой, что автоматически они не проверяются; старые summary без поля и `tlsHosts` без `san` рендерятся как раньше.

### Чего не делает

- Не разворачивает wildcard `*.` в конкретные имена и не проверяет SAN-кандидатов сетевыми запросами в этом прогоне.
- Не расширяет scope и не изменяет `liveHosts`/`tlsHosts`.
- Не сохраняет SAN-имена вне scope и не разбирает IP/email/URI-записи SAN.

### Что осталось непонятным / на заметку

- При отсутствии scope доменный фильтр использует эвристику последних двух меток хоста (для публичных суффиксов вроде `co.uk` возможна избыточная широта); в штатном запуске `web_scanner.js` scope всегда передаётся явно (`createScope`).
- `scope` с `allowsUrl`, возвращающим `true` даже для невалидного URL, считается доверенной функцией; валидность самих SAN-имён дополнительно проверяется regex и `isIP`.
- Имена длиннее 253 символов при разборе обрезаются; при сборе такие значения, не прошедшие проверку длины, пропускаются.

## 2026-12-25 — TLS-аудит не видел поддержку устаревших TLS 1.0/1.1

### Ручной сценарий

1. Запустить `node web_scanner.js` по цели, HTTPS-сервер которой принимает одновременно TLS 1.2/1.3 и TLS 1.0/1.1.
2. Открыть `summary.json` (`tlsHosts`) и `report.html`.

### Наблюдаемый признак

`checkTlsHost` фиксировал только согласованный протокол (обычно TLS 1.3) и срок сертификата; поддержка устаревших TLS 1.0/1.1 не проверялась, поля `weakProtocols` и находки `tls.weak-protocol:<host>` не было, в таблице TLS отображался только `issuer · protocol`.

### Почему это баг

Сервер может успешно согласовывать TLS 1.3 с современным клиентом и при этом принимать TLS 1.0/1.1 для старых клиентов; такой сервер уязвим к downgrade-атакам, но отчёт этого не показывал.

### Что делает сканер

- `lib/tls.js`:
  - `probeWeakProtocols(target, { connect, timeout = 2500 })` делает два отдельных handshake с `minVersion`/`maxVersion` `TLSv1` и `TLSv1.1`, `servername = hostname`, порт из URL/host/поля `port` или 443, `rejectUnauthorized: false` только для определения поддержки протокола; HTTP-данные/auth не отправляются; принимает строку или объект (`url`, `host`, `hostname`, `port`), IPv6 в скобках и нестандартные порты;
  - успешный `secureConnect` для протокола → он в `supported`; ошибка/таймаут/закрытие/синхронное исключение `connect` → пустой список, без ложной находки; `connect` инжектируется для тестов;
  - `buildTlsFindings` при непустом `weakProtocols` добавляет находку `tls.weak-protocol:<host>` severity/confidence `medium`, category `tls`, evidence с хостом и протоколами, рекомендацию отключить TLS 1.0/1.1; протоколы нормализуются и дедуплицируются, `TLSv1.2`/`TLSv1.3` не считаются weak.
- `web_scanner.js`: `checkAllTls` после `checkTlsHost` запускает probe только для валидных хостов (`valid`) с ограничением конкурентности `httpConcurrency`, пишет `weakProtocols` в `summary.tlsHosts`; ошибки probe перехватываются и не роняют этап/не меняют валидность.
- `lib/report.js`: в таблице TLS рядом с issuer/protocol выводится `Weak: ...` через `escapeHtml`; старые `tlsHosts` без `weakProtocols` рендерятся как раньше.

### Чего не делает

- Не гарантирует отключение устаревших протоколов: определение зависит от OpenSSL/Node (сборка может не поддерживать TLSv1) и сетевой доступности, поэтому пустой `weakProtocols` — эвристика.
- Не отправляет HTTP-запросы/auth в probe; не меняет прежние id находок `tls.*`/`web.https.unavailable:*`.
- Не проверяет наборы шифров, ALPN или другие устаревшие параметры.

### Что осталось непонятным / на заметку

- В Node 18+ `tls.TLSv1`/`TLSv1.1` могут быть отключены политикой OpenSSL; тогда handshake завершается ошибкой и протокол считается неподдерживаемым.
- Таймаут применяется к каждому протоколу отдельно; при медленном сервере оба handshake выполняются параллельно.
- Probe выполняется только для хостов с валидным сертификатом; при ошибке `checkTlsHost` weak-протоколы не проверяются.

## 2026-12-25 — сырые строки httpx теряли статус, title, tech, CDN и IP

### Ручной сценарий

1. Запустить `node scanner.js example.com` на цели с несколькими живыми хостами; httpx возвращает JSON-строки с `status_code`, `title`, `tech`, `webserver`, `cdn`, `host`, `ip`.
2. Открыть `summary.json` (`liveHosts`/`hosts`) и `report.html`.

### Наблюдаемый признак

`summary.liveHosts` содержал только сырые строки вывода httpx (`https://host [200] [Nginx]`), а структурированных полей статуса/title/tech/CDN/сервера/IP не было и в отчёте они не отображались.

### Почему это баг

`scanner.js` запускал `httpx` без `-json`, а файл читался построчно в `liveHosts`; данные о технологиях и статусах терялись для отчёта и дальнейшего анализа.

### Что делает сканер

- `lib/httpx.js`: `parseHttpxOutput(text, { domain = "", maxHosts = 500 })`:
  - основной формат — JSON Lines httpx: требует валидный `http(s)` URL и `status_code` (100–599), извлекает `title`, `tech` (уникальные, до 50, строки до 80 символов), `webserver`, `cdn`/`cdn_name`, `host`, `ip`; строки обрезаются (title 300, webserver/cdn 120, host 255, ip 64, URL 2048);
  - URL очищается от `username/password`, query и fragment; дедупликация по очищенному URL; фильтр по `domain` (`example.com` и `*.example.com`, суффикс-обман `evil.example.com.other`/`notexample.com` отбрасывается); лимит `maxHosts`;
  - fallback старого текстового формата `url [status] [tech,tech]` (`webserver/cdn/title/ip` пустые, `host` из URL).
- `scanner.js`: `httpx` запускается с `-json` (флаги `-status-code -tech-detect -no-color`, таймаут/ретраи/лимиты сохранены); `summary.hosts` — структурированный массив, `summary.liveHosts` — прежний список URL (берётся из `hosts`, чтобы TLS/заголовки продолжали работать). Если парсер не дал результатов — fallback на старые строки файла, скан не падает.
- `lib/report.js`: при непустом `hosts` рисуется таблица «Живые хосты» (URL, STATUS, TITLE, TECH, WEBSERVER, CDN) с `escapeHtml`; при отсутствии `hosts` разметка не меняется.

### Чего не делает

- Не сохраняет сырые заголовки/тела ответов и query-значения; не делает новых HTTP-запросов.
- Не добавляет новых зависимостей и CLI-флагов; `liveHosts` остаётся массивом строк для обратной совместимости.
- Не парсит вложенные структуры httpx сверх указанных полей; нестроковые объекты в полях превращаются в пустую строку.

### Что осталось непонятным / на заметку

- JSON-строка без `status_code`/`status` считается невалидной и пропускается (httpx обычно всегда отдаёт статус для живого хоста).
- При дедупликации остаётся первая встреченная запись; если URL отличаются только query/fragment, они схлопываются в один.
- `host` из JSON сохраняется как пришёл; если его нет — подставляется hostname из URL.

## 2026-12-25 — takeover ложно срабатывал на временных ошибках DNS и не видел CNAME-цепочки

### Ручной сценарий

1. Запустить `node scanner.js example.com` на домене с поддоменом, у которого CNAME ведёт на GitHub Pages/облако через промежуточные CNAME, либо DNS на секунду отвечает `SERVFAIL`/`ETIMEDOUT`.
2. Открыть `summary.json` (`dnsAudit.cnames`), `findings` и CNAME-секцию `report.html`.

### Наблюдаемый признак

Старый `auditSubdomainTakeover` смотрел только один прямой CNAME и считал подтверждённым takeover любой отказ `resolve4`/`resolve6`: `SERVFAIL`, таймаут или `ECONNREFUSED` тоже давали `takeoverRisk: true` и critical-находку. Цепочки CNAME и циклы не разбирались, список провайдеров был зашит в `scanner.js`.

### Почему это баг

Временная ошибка DNS не означает, что цель провайдера свободна: это ложный critical и шум. А цепочка CNAME (например, `sub → mid → target.github.io`) могла привести к реально висячей цели, которую старый код не видел.

### Что делает сканер

- `lib/takeover.js`:
  - `CLOUD_FINGERPRINTS` вынесен из `scanner.js`, сохранены прежние провайдеры и добавлены консервативные паттерны Amazon S3 Website, Fastly, Pantheon, Ghost, Readme.io, Statuspage (список требует сопровождения);
  - `resolveTakeover(subdomain, { resolveCname, resolve4, resolve6, maxDepth = 5 })` идёт по цепочке до 5 шагов, нормализует имена (регистр/точка), находит цикл (`reason: "cycle"`), провайдера определяет по конечному или совпавшему CNAME;
  - постоянные ошибки разрешения (`NXDOMAIN`, `ENOTFOUND`, `ENODATA`) без A/AAAA → `takeoverRisk: true`, `reason: "unresolved"`; успешные A/AAAA → false, `reason: "resolved"`; временные/прочие ошибки (`SERVFAIL`, `ETIMEOUT`, `ETIMEDOUT`, `ECONNREFUSED`, `EAI_AGAIN` и т.п.) → false, `reason: "unresolved-transient"`;
  - `buildTakeoverFinding` возвращает finding с прежним id `takeover.<subdomain>` (critical, category `takeover`), evidence содержит цепочку `CNAME a → b → terminal (provider); цель не резолвится`.
- `scanner.js`: `auditSubdomainTakeover` использует `resolveTakeover` с `dns.resolveCname/resolve4/resolve6`, пишет в `dnsAudit.cnames` прежние поля (`subdomain`, `cname`, `provider`, `takeoverRisk`) + `chain` и `reason`, finding добавляет только для подтверждённого risk.
- `lib/report.js`: CNAME-таблица показывает `chain` и `reason` с экранированием; старые записи без этих полей рендерятся как раньше.

### Чего не делает

- Не проверяет HTTP-ответ провайдера и не занимает домены; оценка только по DNS-ошибкам и fingerprint'ам.
- Не меняет прежний id находки, severity critical и рекомендацию.
- Временные ошибки не дают takeover-находки (консервативно), даже если цель потенциально висячая.

### Что осталось непонятным / на заметку

- Несколько CNAME-записей у одного имени обрабатываются как несколько независимых цепочек; берётся первый CNAME на каждом шаге цепочки.
- Ошибка `resolveCname` на первом шаге трактуется как отсутствие CNAME (пустой результат); ошибка на промежуточном/конечном шаге просто завершает цепочку, после чего цель проверяется через A/AAAA.
- При достижении `maxDepth` дальнейшие CNAME не запрашиваются: провайдер за пределами лимита не будет обнаружен (консервативно).

## 2026-12-25 — отсутствие CAA, MTA-STS и TLS-RPT не попадало в DNS-аудит

### Ручной сценарий

1. Запустить `node scanner.js example.com` для домена без CAA-записи, без TXT `_mta-sts.example.com` (`v=STSv1`) и без TXT `_smtp._tls.example.com` (`v=TLSRPTv1`).
2. Открыть `summary.json` (`dnsAudit`) и DNS-секцию `report.html`.

### Наблюдаемый признак

`auditMailDns` проверял только SPF и DMARC; CAA, MTA-STS и TLS-RPT не запрашивались и не отображались, соответствующих находок не было.

### Почему это баг

Транспортная защита почты (какие CA могут выпускать сертификаты, MTA-STS и отчёты TLS-RPT) — пассивный DNS-контекст, который можно собрать без HTTP-запросов и активных действий, но он не был подключён к разведке.

### Что делает сканер

- `lib/dns-audit.js`: `evaluateCaa` принимает объекты `dns.resolveCaa` (`issue`/`issuewild`/`iodef`/`critical`) и строки; пустые/`null`/мусорные значения дают `dns.caa.missing` (low, evidence — домен), записи без `issue` (например только `issuewild`/`iodef`) считаются наличием; `evaluateMtaSts` ищет TXT с `v=STSv1` (регистр/пробелы, плоские и вложенные массивы; `v=spf1` не путается), при отсутствии — `dns.mta-sts.missing` (low), при наличии detail явно говорит «DNS-запись есть, HTTPS-политика не проверялась»; `evaluateTlsRpt` ищет `v=TLSRPTv1`, иначе `dns.tls-rpt.missing` (info). `resolveCaaSafe` возвращает `[]`, если `dns.resolveCaa` отсутствует, бросает ошибку или вернул не массив.
- `scanner.js`: `auditTransportDns(domain)` вызывается после `auditMailDns`, делает только `resolveCaaSafe(dns, domain)` и `dns.resolveTxt("_mta-sts." + domain)` / `dns.resolveTxt("_smtp._tls." + domain)` с `.catch(() => [])`, пишет `dnsAudit.caa/mtaSts/tlsRpt` (`status`, `detail`) и findings через `add`.
- `lib/report.js`: в DNS-секции условно (только если поле есть) выводятся записи `CAA Record`, `MTA-STS Record`, `TLS-RPT Record` со статусом и экранированным detail.

### Чего не делает

- Не запрашивает `https://mta-sts.<domain>/.well-known/mta-sts.txt` и не делает никаких HTTP-запросов; проверяется только наличие DNS-записи, политика MTA-STS проверяется вручную.
- Не валидирует синтаксис CAA сверх извлечения тегов и не проверяет, соответствует ли реальный сертификат CAA.
- Не меняет прежние поля/находки SPF/DMARC, Finding v2 и CLI-флаги.

### Что осталось непонятным / на заметку

- `evaluateCaa` принимает строки CAA как есть (например `0 issue "pki.goog"`), не разбирая их на поля; объекты нормализуются в `issue=...; issuewild=...; iodef=...` с добавлением `critical=N` при `critical > 0`.
- Записи CAA без тегов `issue`/`issuewild`/`iodef` (даже с `critical`) считаются мусором и дают `dns.caa.missing`; это сознательное решение, чтобы не считать пустой объект валидной записью.
- В report записи CAA/MTA-STS/TLS-RPT не выводятся для старых summary, где этих полей нет (в отличие от SPF/DMARC, которые рендерятся всегда).

## 2026-12-25 — SPF-лимит 10 lookup и неполный DMARC не были видны в DNS-аудите

### Ручной сценарий

1. Запустить `node scanner.js example.com` для домена с длинной SPF-записью (больше 10 механизмов `include`/`a`/`mx`/`ptr`/`exists`/`redirect`) и DMARC вида `v=DMARC1; p=quarantine; pct=50` без `rua`.
2. Открыть `summary.json` (`dnsAudit`) и DNS-секцию `report.html`.

### Наблюдаемый признак

В `dnsAudit.spf` была только строка записи и статус, `dnsAudit.dmarc` — только `status/detail`. Превышение лимита 10 DNS-lookup, частичное применение `pct<100` и отсутствие адреса отчётов `rua` не обнаруживались; в отчёте эти параметры не отображались.

### Почему это баг

Вся логика SPF/DMARC была встроена в `auditMailDns` в `scanner.js` и проверяла только наличие/дубли SPF, квалификатор `all` и `p`. Отдельных чистых функций и unit-тестов не было, поэтому расширять и проверять разбор без сети было неудобно.

### Что делает сканер

- `lib/dns-audit.js` (без сетевых вызовов):
  - `flattenTxtRecords` разворачивает плоский массив строк или результат `dns.resolveTxt` и отбрасывает пустые элементы;
  - `evaluateSpf` сохраняет статусы `missing/critical/warning/ok` и прежние id (`dns.spf.missing/multiple/plus-all/softfail/no-all`), считает lookup-механизмы (`include`, `a`, `mx`, `ptr`, `exists`, `redirect=`; не `ip4`/`ip6`/`all`/`exp=`) и при `lookups > 10` добавляет `dns.spf.lookup-limit` (medium) с числом lookup и записью в evidence;
  - `evaluateDmarc` сохраняет `dns.dmarc.missing` и `dns.dmarc.none` (включая запись с `pct` без `p`), парсит теги `p`/`pct`/`rua` без учёта регистра и пробелов; при `pct < 100` добавляет `dns.dmarc.pct` (low), при отсутствии/пустом `rua` — `dns.dmarc.no-rua` (info).
- `scanner.js`: `auditMailDns` по-прежнему делает только `dns.resolveTxt` и вызывает чистые функции; в `summary.dnsAudit` добавлены `spf.lookups` и `dmarc.policy/pct/rua`.
- `lib/report.js`: в DNS-секции выводятся `DNS-lookup`, `policy`, `pct`, `rua` через `escapeHtml`; старые summary без новых полей рендерятся как раньше.

### Чего не делает

- Не делает новых DNS/HTTP-запросов и не проверяет реальную доставку почты или эффективность политики.
- Не меняет существующие id находок, Finding v2, CLI-флаги, а также поведение статусов SPF/DMARC (новые находки не меняют `status`).
- Не разворачивает сложные макросы SPF: учитывает только имена механизмов в записи; `include` и прочие считаются по одному вхождению токена.

### Что осталось непонятным / на заметку

- `flattenTxtRecords` разворачивает массив массивов как плоский список, а не склеивает 255-байтовые чанки одной TXT-записи; при очень длинной SPF-записи, разбитой на несколько чанков, разбор первой строки может её не увидеть. Это соответствует прежнему `flat()` и вынесено за рамки R1.
- `rua` может содержать несколько адресов через запятую и e-mail; в `summary.json` значение хранится целиком, в HTML экранируется, а в findings evidence проходит общую redaction.

## 2026-12-16 — login-формы, найденные FFUF, не попадали в проверки

### Ручной сценарий

1. Запустить `node web_scanner.js example.com` на цели, где FFUF нашёл `/login` или `/admin/login` со статусом 200 (например, по словарю `wordlists/common.txt`).
2. Открыть `summary.json`, `checks.json` и `report.html`, поискать находки про login-интерфейсы и сравнить с `summary.fuzzResults`.

### Наблюдаемый признак

В `summary.fuzzResults` путь `/login` со статусом 200 есть, но проверки аутентификации о нём молчат: `auth.session` строит чек-лист только по формам из `inventory.forms`, а результатов FFUF в `runChecks` вообще не передавали. В итоге страница входа, известная сканеру, не получала даже info-подсказки проверить rate limit, lockout, MFA и CAPTCHA.

### Почему это баг

`runChecks` и `createContext` не знали о `fuzzResults`: `web_scanner.js` сохранял их только в `summary.fuzzResults` для отчёта и `buildFuzzFindings`. Поэтому пассивная проверка не могла увидеть путь, найденный FFUF, если он не попал в `inventory.urls` (например, краулер не дошёл или `crawl` отключён).

### Что делает сканер

- `runChecks` получил опциональный параметр `fuzzResults = []`; `createContext` кладёт его в `context.fuzzResults` (не-массив нормализуется в `[]`). `web_scanner.js` передаёт `fuzzResults: scanSummary.fuzzResults` из этапа FFUF.
- В `AUTH_CHECKS` добавлена пассивная проверка `auth.login-surface`. Она собирает кандидатов из `context.fuzzResults` и `context.inventory.urls` (у каждого берутся `url` и `status`), парсит URL относительно `baseUrl` и сохраняет только pathname, статус и источник.
- Условия находки: в pathname есть сегмент `login`, `signin`, `auth` или `admin` строго по границам сегмента (регулярка `(?:^|/)(?:login|signin|auth|admin)(?:/|$)`), статус 2xx (200 по DoD; 2xx выбрано, чтобы не терять 204/206-подобные ответы, при этом 3xx/4xx/5xx игнорируются), путь не начинается с `/_next/`, `/static/`, `/assets/`, `/public/` и не оканчивается статическим расширением (`.js`, `.css`, `.png`, `.svg`, `.json` и т.п.). Пути дедуплицируются по нормализованному pathname (хвостовые `/` отбрасываются), поэтому `/login`, `/login?tab=1` из FFUF и `/login` из inventory дают одну находку.
- Находка: id `stableId("checks.auth.login-surface", pathname)` (префикс `checks.auth.login-surface.`), severity `info`, `confidence: "low"`, evidence вида `<path> → HTTP <status> (source: fuzz|inventory:...)` — без query, токенов, redirectLocation и внешних URL; request — `GET <path>`, в response указано, что данные из FFUF/inventory и запрос не отправлялся. Remediation просит вручную проверить rate limit, lockout/блокировку, MFA, CAPTCHA и устойчивость к перебору.
- `context.request` не вызывается: проверка не делает ни одного запроса (`requests === 0`), лимиты и rate limit не расходуются.
- Тесты в `tests/checks-auth.test.js`: положительный (`/login?token=...` и `/signin` 200 из `fuzzResults` → две находки, секрет не в evidence, запросов 0), источник `inventory.urls` + дедупликация, отрицательные (404, `/products`, `/administrator`, статика `login.js`/`static/auth/logo.png`), граничные (пустые источники и `inventory: null`), FFUF-подобный fixture с дубликатом пути и статусом 2xx.

### Чего не делает

- Не делает активных запросов, не проверяет реальную доступность login-формы, не подбирает пароли и не запускает `auth.default-creds`.
- Не подтверждает отсутствие rate limit/lockout/MFA/CAPTCHA — это info-находка для ручной проверки, а не уязвимость.
- Не меняет `auth.jwt`, `auth.session`, `auth.default-creds`, id существующих находок, safe mode, scope guard и redaction.
- Не расширяет inventory данными FFUF: FFUF-результаты доступны проверкам только через `context.fuzzResults`; попадание их в `inventory.json` не добавлялось.

### Что осталось непонятным / на заметку

- Если один и тот же путь встретился в `fuzzResults` со статусом 404 и в `inventory.urls` со статусом 200 (или наоборот), побеждает первый кандидат по порядку (сначала FFUF, затем inventory): дедупликация идёт по pathname, а не по паре pathname+статус. Для обычного скана источники согласованы, но при смешанных данных это стоит учитывать.
- Путь вроде `/login.php` не считается статикой (`.php` нет в списке статических расширений) и может дать info-находку; путь `/administrator` не матчится, потому что `admin` не отдельный сегмент.

## 2026-12-16 — дубли HSTS/CSP/XFO: две находки на одну проблему и противоречивый retest

### Ручной сценарий

1. Просканировать HTTPS-цель без HSTS, CSP и X-Frame-Options (или с ними, но без валидной защиты): `node web_scanner.js example.com`.
2. Открыть `summary.json`/`report.html` и посмотреть секцию находок и статусы ретеста.

### Наблюдаемый признак

На одну проблему приходились две находки: из старого этапа `headers` (`header.strict-transport-security`, `header.content-security-policy`, `header.x-frame-options`) и из пассивных проверок C2.2 (`checks.hsts.missing`, `checks.csp.missing`, `checks.clickjacking.missing`). В отчёте и счётчиках executive summary проблема учитывалась дважды, а при переходе между версиями (или при сравнении с baseline, где был только `header.*`) возникали противоречивые статусы ретеста: якобы одновременно новая и исправленная находка.

### Почему это баг

`buildHeaderFindings` и `runSecurityChecks` независимо проверяли одни и те же заголовки. У них разные id и разный объём evidence: старый этап собирал заголовки по apex и живым поддоменам («Нет на N из M хостов: …»), новые проверки — по базовому URL. Без сведения отчёт показывал дубли, счётчики severity завышались, а diff/baseline не понимали, что `header.*` и `checks.*` — одна и та же находка.

### Что делает сканер

- Канонические id — `checks.hsts.missing`, `checks.csp.missing`, `checks.clickjacking.missing`. После `runSecurityChecks` и добавления находок проверок в `summary.findings` вызывается `mergeHeaderCheckFindings` (`lib/findings.js`):
  - старая `header.*` находка удаляется из `summary.findings`;
  - её evidence (включая список хостов из `header.*`) дописывается к evidence соответствующей `checks.*` находки (без дублей, поля/теги/references объединяются, redaction сохраняется);
  - та же объединённая находка записывается в результат проверки, поэтому `checks.json` и `summary.checks` согласованы;
  - сведение выполняется до записи `checks.json` и до `compareWithPreviousRun()`/baseline, а `summary.checks.stats.findings` остаётся согласованным с результатами.
- Если соответствующая проверка не запускалась (`--check`), отключена (`checks.enabled=false`) или не дала каноническую находку (например, HSTS на HTTP), старая `header.*` находка остаётся без изменений.
- В `lib/diff.js` добавлены `FINDING_ID_ALIASES`/`canonicalFindingId`: `findingKey` считает `header.strict-transport-security` ↔ `checks.hsts.missing`, `header.content-security-policy` ↔ `checks.csp.missing`, `header.x-frame-options` ↔ `checks.clickjacking.missing` одной логической находкой. ID в выводе не переименовываются.
- В `lib/export/baseline.js` ключ baseline (`<id>|<severity>`) канонизируется при `filterKnownFindings`; `compareWithBaseline`/`compareBaseline` уже используют `findingKey`. Поэтому старые baseline-файлы с `header.*` (в том числе с явным строковым `key`) дают `open`, а не `new`/`fixed`, а старые записи без новых полей (`title`, `category`, `key`) нормализуются без ошибок.
- Тесты: `tests/findings.test.js` (merge + сохранение хостов + passthrough без канонической находки), `tests/checks-passive.test.js` (конвейер `headers.*` + `checks.*` даёт по одной находке; без `headers.hsts` старая остаётся), `tests/report.test.js` (честные счётчики и 3 карточки после сведения), `tests/diff.test.js` (алиасы в `findingKey`/`compareFindings`/baseline, старые находки без полей), `tests/export.test.js` (старый baseline с `header.*` → `open`/known, `writeExports` не блокирует), `tests/smoke.test.js` (полный прогон: `checks.csp.missing` с хостами, `checks.json` согласован, HTTP-HSTS остаётся старой находкой).

### Чего не делает

- Не переименовывает id существующих находок в `findings.json`, SARIF, отчёте и baseline: канонические `checks.*` остаются `checks.*`, оставшиеся `header.*` — `header.*`.
- Не меняет `lib/checks/headers.js` и `lib/findings.js`-генератор `buildHeaderFindings`: старые находки по-прежнему создаются, если проверки не дали каноническую.
- Не подставляет «базовые» CVSS/severity и не меняет активность проверок; сетевых запросов не добавляет.
- Не переименовывает ключи в уже сохранённых старой версией baseline-файлах на диске — канонизация выполняется при чтении/сравнении.

### Что осталось непонятным / на заметку

- Если CSP есть только в `Content-Security-Policy-Report-Only`, проверка даёт `checks.csp.report-only`, а старая `header.content-security-policy` (заголовка CSP нет) остаётся — это осознанное поведение «проверка не дала каноническую находку → старую не трогаем»; при необходимости можно расширить алиас отдельной задачей.
- `checks.hsts.missing` создаётся только для HTTPS; на HTTP-цели HSTS-находка остаётся старой `header.strict-transport-security` (host-информация по поддоменам сохраняется).

## 2026-12-16 — robots.txt Disallow не был виден в отчёте

### Ручной сценарий

1. Просканировать сайт, где `robots.txt` содержит несколько правил `Disallow: /admin/`, `/private`, `/backup.zip` и т.п. (`node web_scanner.js example.com`).
2. Открыть `report.html`, найти секцию «Краулер: страницы, формы и параметры».

### Наблюдаемый признак

В отчёте было только `robots.txt: 200, запретов: 5`. Сами пути не выводились, поэтому читатель отчёта не видел, какие разделы владелец считает чувствительными, и не мог проверить их вручную, не открывая исходный `robots.txt` или `summary.json`.

### Почему это проблема

`parseRobotsTxt` и краулер уже собирали `crawl.robots.disallow` (список путей после снятия комментариев и trim), и это поле попадало в `summary.json`/`inventory.json`. Но рендер HTML использовал только `(robots.disallow || []).length`. Упущенная возможность для ручной проверки: `Disallow` — подсказка о чувствительных разделах (админка, бэкапы, внутренние API), при этом сам `robots.txt` защитой не является.

### Что делает сканер

- В секции краулера HTML-отчёта после query-параметров выводится блок «robots.txt: запрещённые пути (Disallow)» со списком путей и пояснением: владелец считает эти пути чувствительными, `robots.txt` не защищает от прямого доступа — проверьте пути вручную.
- Каждый путь проходит через `escapeHtml` перед вставкой в разметку; пустые значения отбрасываются, список ограничен 50 путями.
- Если `robots.txt` не найден, `disallow` пуст или секции `crawl` нет — блок не рендерится, ошибок нет.
- Это только информационный контекст отчёта: новых находок не создаётся, `severity`-счётчики executive summary, `findings.json`, `diff`, baseline и SARIF не меняются.
- Тесты в `tests/report.test.js`: 5 Disallow-путей выводятся все и с пояснением, счётчики остаются нулевыми, «Находок не обнаружено»; HTML-инъекция в пути экранируется; пустой/отсутствующий `robots` и пустой `disallow` не рисуют секцию.

### Чего не делает

- Не создаёт находки для `Disallow`-путей (в том числе info) и не меняет `checks.json`, `findings.json`, diff/baseline/SARIF.
- Не делает запросов к перечисленным путям: активная проверка чувствительных путей — отдельная проверка `access.forced-browsing` по `robots.txt`/inventory.
- Не меняет парсер `robots.txt` и формат `summary.crawl.robots` — нормализация уже была корректной.

### Что осталось непонятным / на заметку

- В блоке выводится до 50 путей, как и другие списки отчёта; число в строке `запретов: N` по-прежнему отражает полное количество правил из `summary.json`.

## 2026-12-16 — `/_next/image` попадал в upload-endpoint'ы как ложная находка

### Ручной сценарий

1. Просканировать сайт на Next.js, где в inventory (`inventory.json` → `urls`) есть `/_next/image?url=...&w=640` со статусом 200 (и обычно `/_next/static/...`, `/_next/data/...`).
2. Запустить `node web_scanner.js example.com` (или `./run.sh example.com`).
3. Открыть `checks.json` / `report.html` и посмотреть находки проверки `upload.surface`.

### Наблюдаемый признак

Для `/_next/image` создавалась info-находка `checks.upload.endpoint.<hash>` с заголовком «Upload-endpoint в inventory: /_next/image» и рекомендацией проверять загрузку файлов. На реальных целях (`msc-invest.ru`, `hrreshenie.ru`) это регулярно давало ложное срабатывание: image optimizer Next.js не принимает файлы на загрузку, он проксирует и оптимизирует картинки по параметру `url`.

### Почему это баг

`UPLOAD_PATH` в `lib/checks/upload.js` матчил любой сегмент пути из списка, включая `image`/`images`. Путь `/_next/image` содержит сегмент `image`, а у crawl-записей `methods: []`, поэтому фильтр методов (нужен `POST/PUT/PATCH`) не отбрасывал кандидата. В итоге пассивная эвристика выдавала framework-внутренний путь за upload-endpoint и подсказывала защиту, которая к нему не относится.

### Что делает сканер

- Пути `/_next/*` (`/_next/image`, `/_next/static`, `/_next/data` и любые вложенные, включая `/_next/static/image/...`) исключаются из upload-поверхности до проверки `UPLOAD_PATH`; обычные upload-endpoint'ы (`/upload`, `/api/avatar` и т.п.) и формы сохраняются.
- Если в `inventory.urls` есть `/_next/image` со статусом 2xx (по задаче — 200), добавляется ровно одна info-находка `next.image-optimizer` с заголовком про image optimizer Next.js. В evidence и request попадает только pathname и статус из inventory — query-параметры (в том числе внешний URL в `url=`) и внешние ссылки не сохраняются.
- В рекомендации прямо сказано: это не upload-endpoint, SSRF не подтверждён, нужно вручную проверить `images.remotePatterns`/`images.domains` в `next.config.js`; при пустом или отсутствующем конфиге внешние URL отклоняются, а широкий allowlist/wildcard может допустить SSRF.
- Тесты в `tests/checks-upload-race.test.js`: положительный (inventory с `/_next/image` 200 и `/upload` → есть `next.image-optimizer`, нет `checks.upload.endpoint` для `/_next/image`, обычный upload на месте), отрицательный (`/_next/static/image/...` и `/_next/data/image/...` не дают upload-endpoint), граничные (404 и `status: null` → info нет; внешний URL в query не утекает в evidence/request; пустой inventory и `inventory: null`).

### Чего не делает

- Не отправляет запросов, не меняет `upload.probe` и safe mode; проверка остаётся полностью пассивной.
- Не подтверждает SSRF автоматически и не проверяет `next.config.js` — это info-подсказка для ручной проверки.
- Не расширяет источник данных FFUF: если `/_next/image` найден только FFUF и не попал в `inventory.urls` (crawl/JS/API), info-находки не будет; расширение источников inventory — отдельная задача, требует согласования.
- Не меняет id существующих находок и формат inventory.

### Что осталось непонятным / на заметку

- У `next.image-optimizer` фиксированный id (не hash `stableId`), поэтому при сравнении прогонов/diff это одна стабильная логическая находка, а не набор по каждому URL с разными query.

## 2026-12-16 — находка High без CVSS показывала «CVSS 0.0 (None)»

### Ручной сценарий

1. Сделать скан цели, где часть находок не имеет оценки CVSS (например, `checks.csp.missing` или заголовки): `node web_scanner.js example.com`.
2. Открыть `report.html` и посмотреть карточку High-находки, у которой в `summary.json`/`findings.json` поле `cvss` равно `null`, отсутствует или пустое.

### Наблюдаемый признак

Рядом с бейджем `High` появляется бейдж `CVSS 0.0 (None)`. В executive summary в списке «Главные риски» — то же самое: строка High-риска подписана как CVSS 0.0. Читатель отчёта видит противоречие: критичность High, а оценка «None», как будто уязвимость без риска.

### Почему это баг

В `lib/report.js` функция `cvssInfo` делала `Number(finding?.cvss)`. В JavaScript `Number(null) === 0` и `Number("") === 0`, поэтому «оценки нет» превращалось в валидную оценку 0.0 и рендерилось как `CVSS 0.0 (None)`. Отчёт фактически придумывал числовую оценку там, где её не задавали: это искажает восприятие риска и не соответствует данным в JSON/SARIF.

### Что делает сканер

- `cvssInfo` до числового преобразования возвращает `null`, если `cvss` равен `null`/`undefined` или строке только из пробелов; бейдж тогда не рендерится ни в карточке находки, ни в блоке главных рисков.
- Явно заданный `0` остаётся валидной оценкой и показывается как `CVSS 0.0 (None)` — это осознанное значение, а не отсутствие данных.
- Значения вне диапазона 0–10 и нечисловые по-прежнему отбрасываются.
- `lib/finding.js` не менялся: нормализация `null` в `null` уже была корректной.
- Тесты в `tests/report.test.js`: положительный (7.5 → `CVSS 7.5 (High)`), отрицательный (`null` → нет бейджа), граничные (`undefined`, `""`, `"   "`, отсутствующее поле), явный `0` и смешанный отчёт с главными рисками.

### Чего не делает

- Не подставляет «базовые» CVSS по категориям (`dns`/`headers`/`checks`): оценка без вектора была бы выдуманной.
- Не меняет модель Finding v2, экспорт JSON/SARIF, diff, baseline и счётчики severity — правка только в рендере HTML-отчёта.
- Не пересчитывает CVSS из severity и не добавляет CVSS-вектор.

### Что осталось непонятным / на заметку

- Находки без CVSS теперь визуально отличаются от находок с явным нулём; если для отчёта заказчику нужна оценка у каждой находки, её должен проставлять генератор находки (с вектором), а не рендер.

## 2026-12-15 — повторный standalone-запуск `web_scanner.js` перезаписывал прошлый прогон

### Ручной сценарий

1. Запустить полный скан, например `./run.sh example.com` (или ранее `node web_scanner.js example.com`): появляется каталог `scans/example_com/run_<timestamp>/` с `summary.json`, `report.html` и находками.
2. Запустить веб-аудит отдельно: `node web_scanner.js example.com`.
3. Посмотреть содержимое `scans/example_com/` и сравнить `summary.json`/`report.html` прошлого прогона.

### Наблюдаемый признак

После второго запуска не появляется новый каталог `run_*`: `web_scanner.js` берёт самый свежий существующий `run_*`, читает из него `summary.json` и пишет туда же новые `summary.json`, `diff.json`, `report.html`, `inventory.json` и остальные артефакты. Прошлый прогон теряется/смешивается с новым, а его `summary.json` перезаписывается. При этом `scanner.js` при каждом запуске создавал новый каталог.

### Почему это баг

Каталоги `run_*` задуманы как изолированные снимки прогонов: на них держатся `diff` между запусками, baseline/retest, CI-артефакты и ручной разбор. Перезапись последнего каталога уничтожает историю и делает сравнение с предыдущим запуском некорректным (сравнивать новый результат фактически не с чем, старые находки могут «протечь» в текущий отчёт). Повторный запуск должен быть безопасным и не менять уже сохранённые результаты.

### Что делает сканер

- `run.sh` генерирует один идентификатор `AUTOSEC_RUN_ID` (UTC `YYYYMMDDHHMMSS`) и экспортирует его обоим этапам.
- `scanner.js` и `web_scanner.js` через `resolveRunDir` используют общий каталог `run_<AUTOSEC_RUN_ID>`, если переменная валидна (ровно 14 цифр). Так `web_scanner.js` в пайплайне дополняет `summary.json` результатами recon-этапа.
- При standalone-запуске (без валидного `AUTOSEC_RUN_ID`) `web_scanner.js` создаёт новый `run_<timestamp>` и при необходимости сдвигает метку на секунду, чтобы не занять существующий каталог. Прошлые `run_*` не изменяются.
- `findPreviousRunDir` по-прежнему находит ближайший предыдущий `run_*` с `summary.json` для блока `diff`.
- Тесты проверяют создание нового каталога, переиспользование общего каталога по `AUTOSEC_RUN_ID`, сохранность данных предыдущего/текущего прогона и игнорирование некорректных значений переменной.

### Чего не делает

- Не добавляет новых CLI-флагов и не меняет публичный контракт находок/отчётов.
- Не удаляет и не мигрирует старые каталоги `run_*`.
- Не гарантирует общий каталог для ручного последовательного запуска `node scanner.js`, а затем `node web_scanner.js`: без `AUTOSEC_RUN_ID` это будут два независимых прогона. Общий каталог обеспечивает `run.sh`.
- Не решает проблему отмены уже запущенных проверок по таймауту (отдельный пункт бэклога).

### Что осталось непонятным / на заметку

- Значение `AUTOSEC_RUN_ID` намеренно не является CLI-флагом; если пользователю понадобится вручную объединить этапы, придётся либо использовать `run.sh`, либо явно выставить переменную окружения.
- При ручном запуске `scanner.js` и `web_scanner.js` отдельно отчёт `web_scanner.js` не содержит recon-данных (`liveHosts`, `openPorts` и т.п.) из каталога `scanner.js` — это ожидаемое следствие изоляции, но может удивить пользователей старого поведения.

## 2026-12-17 — nmap через TUN/VPN давал 0 портов или ложные open

### Ручной сценарий

1. Включить VPN в TUN-режиме (Hiddify с sing-box) на macOS.
2. Запустить `./run.sh msc-invest.ru` или `nmap -sT -Pn 111.88.118.220`.
3. Сравнить `scan_*_nmap_report.gnmap` с прогоном без VPN.

### Наблюдаемый признак

В прогоне с включённым TUN-прокси nmap либо завершается по `host-timeout` 300s без единого порта (`<host timedout="true">`), либо показывает все 1000 портов `open`. Латентность nmap при этом 0.0005s вместо реальных ~0.03s; `route get 111.88.118.220` указывает на `utun6`.

### Почему это баг окружения

TUN-прокси перехватывает TCP локально: `connect()` возвращает успех мгновенно, а дальше соединение либо тянется до таймаута (`-sV`), либо прокси отвечает как «open» на любой порт. Сервер и сканер исправны: без VPN nmap честно показывает `80/443 open, 998 filtered`.

### Что делает сканер

- `lib/nmap-guard.js`: `isTunnelInterface`, `parseRouteInterface` (macOS `interface: utun6`, Linux `dev wg0`), `detectTunnelRoute` (команды `route -n get` / `ip route get`, ошибки не блокируют скан).
- `scanner.js` перед nmap проверяет маршрут до первого IP из `ips.txt` при `config.nmap.requireDirectRoute` (по умолчанию `true`). При туннельном интерфейсе nmap пропускается, в `scan.log`/консоль пишется предупреждение, в `summary.json` — `nmap: { skipped: true, reason: "tunnel-route", interface, ip }`.
- Обход: `--allow-proxied-nmap` или `nmap.requireDirectRoute: false` в `config.json`.
- Тесты: `tests/nmap-guard.test.js` (парсинг macOS/Linux, распознавание интерфейсов, ошибки/пустой IP) и `tests/config.test.js` (дефолт и CLI-флаг).

### Чего не делает

- Не отключает VPN и не настраивает split-routing; не проверяет SOCKS/HTTP-прокси (nmap их не использует без proxychains); не блокирует остальные этапы сканирования.
