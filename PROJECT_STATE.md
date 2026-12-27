# Состояние проекта (handoff)

> Обновляй этот файл после каждого значимого шага. Новый агент/разработчик должен
> начать с него, а не с чтения всего репозитория.
>
> Долгосрочный план и очередь задач: `PENTEST_ROADMAP.md`.
> Текущая очередь углубления разведки: `AGENT_TASKS_DEEPENING_R2.md` (R15–R20);
> предыдущая очередь R1–R14 закрыта (`AGENT_TASKS_DEEPENING.md`).
> Работать короткими сессиями: одна задача — один коммит.

## Версия

- `package.json`: `autosec-recon@1.1.0`
- Node.js: `>=18.13`
- Статус: рабочий прототип, P0 закрыт, F0.1 (Finding v2), F0.2 (scope + HTTP), F0.3 (JSON/SARIF + baseline), F0.4 (`npm run check` + CI), D1.1 (auth-профили и роли), D1.2a (краулер: ссылки и формы), D1.2b (краулер: JS/параметры), D1.3 (API discovery), D1.4 (инвентарь технологий), D1.5 (единое хранилище инвентаря), C2.1 (фреймворк проверок), C2.2 (пассивные клиентские проверки), C2.3a (reflected XSS), C2.3b (error/time-based SQLi), C2.3c (path traversal/LFI + SSRF), C2.4 (контроль доступа), C2.5 (аутентификация и сессии), C2.6 (загрузка файлов и race conditions), C2.7 (зависимости и CVE), R3.1 (evidence и redaction), R3.2 (Report v2), R3.3 (retest и baseline), R3.4 (CI-артефакты и уведомления), L4.1 (Docker-лаборатория) и L4.2 (E2E-сценарии) закрыты, финальный аудит выполнен, документация актуализирована, тесты и CI зелёные, отчёт работает офлайн.
- Последний коммит: см. `git log -1` (рабочее дерево должно быть чистым).
- Текущий фокус: очередь `PENTEST_ROADMAP.md` и `AGENT_TASKS.md` (T1b–T7) закрыты, финальный аудит завершён. Спланирована recon-only очередь `AGENT_TASKS_DEEPENING.md` (R1–R14, одна сессия = одна задача = один атомарный коммит); R1 (SPF/DMARC), R2 (CAA, MTA-STS, TLS-RPT), R3 (subdomain takeover), R4 (структурированный инвентарь live-хостов из httpx), R5 (устаревшие версии TLS: TLS 1.0/1.1), R6 (SAN и детали TLS-сертификатов в разведке), R7 (JS-OSINT: форматы секретов и `sourceMappingURL`), R8 (API discovery: spec-URL из JS/краулера и поля `requestBody`) и R9 (версии клиентских JS-библиотек в инвентаре), R10 (краулер: iframe/frame/embed/object/meta refresh/base href), R11 (структурированный разбор Nmap: hostnames/CPE/сервисы), R12 (CMS-детект по заголовкам/cookie/HTML/meta), R13 (FFUF: расширения и разбор JSON-результатов) и R14 (офлайн E2E разведки) закрыты; очередь recon R1–R14 завершена. Спланирована вторая recon-очередь `AGENT_TASKS_DEEPENING_R2.md` (R15–R20: склейка TXT-чанков, `<base href>` для форм/скриптов, разбор source maps, дедупликация JS-секретов по скриптам, GraphQL из JS/краулера, JS-чанки из скриптов); R15 (склейка TXT-чанков DNS-записей), R16 (`<base href>` для форм и скриптов краулера), R17 (структурированный разбор source maps), R18 (дедупликация JS-находок в пределах источника), R19 (GraphQL-endpoint'ы из JS и краулера) и R20 (JS-чанки из содержимого скриптов) закрыты; очередь R15–R20 завершена. Открытые пункты бэклога — в «Ближайших задачах» ниже.

## Что уже сделано

- Экранирование всех данных в HTML-отчёте (`lib/report.js`) — закрыт stored XSS.
- Таймауты внешних утилит и корректные коды возврата (`lib/tools.js`).
- Preflight-проверка `subfinder/httpx/dnsx/nmap/ffuf`.
- Subdomain takeover по всем поддоменам, детект «висячих» CNAME.
- Проверка TLS с валидацией сертификата; контентные запросы используют lenient TLS только без auth или при явном opt-in.
- TLS-аудит apex и поддоменов в пределах `maxLiveHosts` (по умолчанию 25 целей всего, то есть apex + до 24 поддоменов; `lib/tls.js`): статус, издатель, срок действия, предупреждение об истечении за 30 дней.
- Логика находок вынесена в `lib/findings.js`: заголовки, critical/medium/info для ffuf.
- Интеграционный smoke (`tests/smoke.test.js`): локальный HTTP-стенд, полный прогон `web_scanner.js`, проверка summary, auth-заголовков и отчёта.
- Аутентифицированные сканы: `auth.cookie` / `auth.headers`, флаги `--cookie` и `--header` (lib/auth.js). Заголовки уходят только на target/поддомены, не на внешние JS/CDN; при auth используется strict TLS, lenient — только через `--insecure-auth-tls`. По plain HTTP (включая HTTP-hop редиректа) auth по умолчанию не передаётся, включая ffuf; для локальных стендов нужен явный opt-in `--insecure-auth-http` / `auth.allowInsecureHttp` (или профильный `allowInsecureHttp`), иначе сканер завершается с ошибкой до сетевых запросов.
- Полный диапазон портов: `nmap.fullPorts` + флаг `--full-ports` (1-65535).
- Guard против TUN/VPN перед nmap (`lib/nmap-guard.js`): проверка маршрута до цели (`route -n get` на macOS, `ip route get` на Linux); если интерфейс туннельный (`utun*`/`tun*`/`tap*`/`wg*`/`tailscale*` и т.п.), nmap пропускается с предупреждением и записью `summary.nmap = { skipped: true, reason: "tunnel-route", interface, ip }` (TUN-прокси локально завершает TCP → ложные `open`/таймауты). Осознанный запуск через VPN — `--allow-proxied-nmap` / `nmap.requireDirectRoute: false`. Тесты `tests/nmap-guard.test.js` и `tests/config.test.js`.

- R1 (`lib/dns-audit.js`, `scanner.js`, `lib/report.js`): чистые функции `flattenTxtRecords`, `evaluateSpf`, `evaluateDmarc` без сетевых вызовов. SPF считает DNS-lookup (`include`/`a`/`mx`/`ptr`/`exists`/`redirect`; `ip4`/`ip6`/`all`/`exp=` не считаются), при >10 добавляет `dns.spf.lookup-limit` (medium) и пишет `dnsAudit.spf.lookups`; прежние статусы и id (`dns.spf.missing/multiple/plus-all/softfail/no-all`) сохранены. DMARC парсит теги `p`/`pct`/`rua` с пробелами и в любом регистре, добавляет `dns.dmarc.pct` (low при `pct < 100`) и `dns.dmarc.no-rua` (info при отсутствии/пустом `rua`), сохраняет `dns.dmarc.missing/none`; `scanSummary.dnsAudit.dmarc` содержит `policy/pct/rua`. В DNS-секции отчёта показаны `DNS-lookup`, `policy`, `pct`, `rua` через `escapeHtml`; сетевые вызовы `dns.resolveTxt` не менялись. Тесты `tests/dns-audit.test.js` и `tests/report.test.js`.
- R2 (`lib/dns-audit.js`, `scanner.js`, `lib/report.js`): чистые функции `evaluateCaa` (объекты `issue`/`issuewild`/`iodef`/`critical` и строки; пустые/мусорные → `dns.caa.missing` low), `evaluateMtaSts` (`v=STSv1` с учётом регистра/пробелов/вложенных TXT → ok с пометкой «DNS-запись есть, HTTPS-политика не проверялась»; иначе `dns.mta-sts.missing` low) и `evaluateTlsRpt` (`v=TLSRPTv1` → ok; иначе `dns.tls-rpt.missing` info); `resolveCaaSafe` не падает при отсутствии `dns.resolveCaa`/ошибке. `scanner.js` добавил `auditTransportDns` (только `resolveCaa`/`resolveTxt`, без HTTP), пишет `dnsAudit.caa/mtaSts/tlsRpt` и находки через `add`. В DNS-секции отчёта условно показываются CAA/MTA-STS/TLS-RPT через `escapeHtml`, старые summary без полей безопасны. Тесты `tests/dns-audit.test.js` и `tests/report.test.js`.
- R3 (`lib/takeover.js`, `scanner.js`, `lib/report.js`): `CLOUD_FINGERPRINTS` вынесены из `scanner.js` в `lib/takeover.js` и расширены консервативными паттернами (Amazon S3 Website, Fastly, Pantheon, Ghost, Readme.io, Statuspage); `resolveTakeover` обходит CNAME-цепочку до 5 шагов, детектит циклы, нормализует имена и определяет провайдера по конечному/совпавшему CNAME; `takeoverRisk: true` только при постоянных ошибках разрешения (`NXDOMAIN`/`ENOTFOUND`/`ENODATA` и отсутствии A/AAAA), временные ошибки (`SERVFAIL`/`ETIMEOUT`/`ETIMEDOUT`/`ECONNREFUSED` и др.) дают `unresolved-transient` и false, успешное разрешение — `resolved`. `buildTakeoverFinding` сохраняет id `takeover.<subdomain>` (critical) и добавляет цепочку в evidence. `scanner.js` использует `resolveTakeover` с `dns.resolveCname/resolve4/resolve6`, пишет `chain`/`reason` в `dnsAudit.cnames`; отчёт показывает и экранирует `chain`/`reason`, старый формат cnames совместим. Тесты `tests/takeover.test.js` и `tests/report.test.js`.
- R4 (`lib/httpx.js`, `scanner.js`, `lib/report.js`): чистый `parseHttpxOutput(text, { domain, maxHosts = 500 })` разбирает JSON Lines httpx (`url`, `status_code`, `title`, `tech`, `webserver`, `cdn`, `host`, `ip`) и fallback старого формата `url [status] [tech]`; обрезает строки/массивы, дедуплицирует по очищенному URL, фильтрует по домену (включая защиту от суффикс-обмана), удаляет query/fragment/userinfo из URL и ограничивает число хостов. `scanner.js` запускает `httpx` с `-json` (сохраняя `-status-code -tech-detect -no-color` и лимиты), пишет структурированный `summary.hosts` и обратносовместимый `summary.liveHosts` из URL; при отсутствии результатов парсера сохранён fallback на старые строки. `lib/report.js` показывает таблицу «Живые хосты» только при наличии `hosts` и экранирует все поля; старый summary без `hosts` не меняется. Тесты `tests/httpx.test.js` и `tests/report.test.js`.
- R5 (`lib/tls.js`, `web_scanner.js`, `lib/report.js`): `probeWeakProtocols(target, { connect, timeout = 2500 })` выполняет отдельные TLS-handshake для TLSv1 и TLSv1.1 (`minVersion`/`maxVersion`, `servername`, порт из target/URL/443, `rejectUnauthorized: false` без HTTP-данных/auth, инжектируемый `connect`), ошибки/таймауты/отказ дают пустой `supported`; `web_scanner.js` в `checkAllTls` после `checkTlsHost` прогоняет probe только по валидным хостам с ограничением конкурентности, пишет `weakProtocols` в `tlsHosts`, ошибки probe не роняют этап; `buildTlsFindings` добавляет `tls.weak-protocol:<host>` (medium/medium, evidence с хостом и протоколами, рекомендация отключить TLS < 1.2), прежние id не меняются; `lib/report.js` показывает `Weak: ...` в таблице TLS с экранированием, старые `tlsHosts` без поля совместимы. Тесты `tests/tls.test.js` и `tests/report.test.js`.
- R6 (`lib/tls.js`, `web_scanner.js`, `lib/report.js`): `parseSubjectAltNames` разбирает `subjectaltname` сертификата (`DNS:...`), оставляет только валидные DNS-имена в lower-case с сохранением wildcard `*.`, дедуплицирует и обрезает до 50; `certificateDetails`/`checkTlsHost` добавляют `san` в `tlsHosts`; `collectCertSubdomains(results, scope, { max = 100 })` собирает конкретные same-scope DNS-имена (исключает wildcard, IP, внешние домены; использует `scope.allowsUrl`/`allows`, при отсутствии scope фильтрует по домену результатов, ошибки/бросающий scope безопасны), сортирует/дедуплицирует и ограничивает `max`. `web_scanner.js` пишет `scanSummary.certSubdomains` в `checkAllTls` и не добавляет SAN-хосты в `liveHosts`/HTTP/TLS-проверки. `lib/report.js` показывает условную секцию «SAN-кандидаты» с экранированием, старые summary/tlsHosts без `san` не меняются. Тесты `tests/tls.test.js` и `tests/report.test.js`.
- R7 (`lib/js-osint.js`, `web_scanner.js`, `tests/js-osint.test.js`, `tests/report.test.js`, `tests/smoke.test.js`): чистые `scanJsSecrets` (AWS `AKIA...`, GitHub `gh[pousr]_...`, Slack `xox[baprs]-...`, Google `AIza...` ровно 35 символов, приватный ключ только по заголовку без тела, Telegram и прежний `Potential Key` с энтропией ≥3.2; пересечения известных форматов исключаются из обобщённого матчера; возвращает `{ type, kind, severity, matches }` только с маскированными маркерами, лимит 50 на тип) и `extractSourceMapUrl` (последняя `//#`/`/*# sourceMappingURL=... */`, относительный путь/абсолютный same-origin/query, отбрасывает `data:`, внешние и невалидные значения, поддерживает кавычки). `web_scanner.js`: `scanJsContent` использует `scanJsSecrets`, сохраняет формат `jsSecrets` и id `js.key.<script>`/`js.telegram.<script>`, новые форматы дают `js.secret.<kind>.<redacted-script-url>` (high, private-key critical) с маскированным evidence; source maps берутся из директивы, fallback `<script>.map` сохранён, `loadedUrls` не даёт загрузить URL дважды; `extractJsEndpoints` не изменён. Тесты `tests/js-osint.test.js` (новый), `tests/report.test.js`, интеграционный smoke (новые форматы и sourceMappingURL, отсутствие сырых секретов в summary/report/export).
- R8 (`lib/api.js`, `lib/report.js`): `discoverApi` собирает дополнительные spec-кандидаты из `jsEndpoints` и `crawl.links`/`crawl.forms` (`isSpecLikePath`: `openapi|swagger|api-docs` с `.json`/без расширения или `.json` под API-путём), только same-origin, дедуплицирует с `specPaths` и дополнительными (лимит `maxExtraSpecPaths = 10`), проверяет через тот же `request`/robots/`maxSpecBytes`/`maxSpecPaths`; YAML-ответы не парсятся; у найденных `openapi` есть `source` (`path`/`js`/`crawl-link`/`crawl-form`) без изменения прежних полей. `collectParameters`/`parseOpenApiSpec` добавляют имена полей `requestBody.content[*].schema` через локальные `$ref` (глубина до 2, лимит 100), ключи `example` (только имена, значения не попадают), Swagger 2.0 `in: body` schema properties и `formData` names; циклы `$ref` и глубокая вложенность безопасны. `lib/report.js` показывает `source` в таблице OpenAPI с экранированием. `web_scanner.js` уже передаёт `jsEndpoints`/`crawl`, `api.json`/`summary.api` получают `source` автоматически. Тесты `tests/api.test.js` и `tests/report.test.js`.
- R9 (`lib/inventory.js`): новый экспорт `extractClientLibraryComponents(html, baseUrl)` разбирает `<script src>` и preload/modulepreload script-ссылки (включая внешние CDN, без сетевых запросов) и распознаёт `jquery`, `lodash`, `bootstrap`, `moment`, `handlebars`, `vue`, `react`, `underscore` только при явной версии `x.y[.z]` в имени файла или в сегменте CDN-пути (`/jquery/3.5.1/jquery.min.js`, `lodash@4.17.21`); query не считается версией, `.js.map`/чанки/`jquery.min.js` без версии игнорируются, `jquery-ui` не путается с `jquery`. Компонент имеет `{ name, version, source: "script-url", confidence: "medium", ecosystem: "npm" }`; дедупликация и слияние идут через `addComponent` (более высокий confidence заменяет версию, при равном остаётся первая встреченная). `buildInventory` добавляет клиентские библиотеки к `detectTechnologies` до `matchAdvisories`, поэтому точные версии участвуют в офлайн-CVE без новых запросов и без угадывания по чанкам. В отчёте source/version компонентов уже рендерились с `escapeHtml`; добавлен тест на клиентские `script-url` компоненты. Тесты `tests/inventory.test.js` и `tests/report.test.js`.
- R10 (`lib/crawl.js`): `extractLinks(html, baseUrl)` теперь дополнительно разбирает `<base href>` (первый валидный http/https адрес, пустой/невалидный игнорируется; сама `<base>` ссылкой не становится), `<iframe src>`, `<frame src>`, `<embed src>`, `<object data>` и `<meta http-equiv="refresh" content="...url=...">` (без выполнения, поддержаны кавычки/без кавычек/регистр). Как раньше пропускаются `#`, `javascript:`, `mailto:`, `tel:`, `data:`, `blob:`, fragment удаляется, дубли схлопываются. `crawlSite` автоматически обходит новые same-origin ссылки с прежними `robots.txt`, глубиной/лимитами; формы и JS не исполняются. Тесты в `tests/crawl.test.js`.
- Сравнение прогонов (`lib/diff.js`): diff.json + секция в отчёте — новые, исчезнувшие и сохранившиеся находки.
- Санитизация Metasploit RC.
- Единая модель находок: `critical/high/medium/low/info` + рекомендации.
- Finding v2 (`lib/finding.js`): `normalizeFinding`, `validateFinding`, `severityRank`; поля `id/title/severity/category/confidence/cvss/evidence/request/response/poc/screenshots/remediation/references/tags/source/firstSeen/lastSeen`; старое `recommendation` → `remediation`; evidence/request/response/poc проходят redaction, отчёт и diff работают со старыми находками.
- Scope guard (`lib/scope.js`): allowlist доменов/IP, поддомены цели, запрет внешних хостов, только http/https, защита от userinfo- и суффикс-обходов (IP без суффикс-матчинга).
- Безопасный HTTP-клиент (`lib/http.js`): проверка scope на каждый запрос и каждый hop редиректа, учётные данные только в scope и только по strict TLS (lenient auth — явный opt-in), rate limit (token bucket), timeout, лимит тела ответа (5 МБ по умолчанию) и редиректов, safe mode (GET/HEAD/OPTIONS). Все HTTP-запросы `web_scanner.js` переведены на него; TLS-аудит фильтрует цели по scope.
- FFUF: `-mc`, rate/threads/timeout, словарь `wordlists/common.txt`.
- Заголовки на apex + до 25 живых поддоменов.
- JS-OSINT: inline, source maps, энтропия ключей.
- Логи `scan.log`, Linux `xdg-open`, нормализация домена.
- Конфиг `config.json` + CLI-флаги (`lib/config.js`, `--no-nmap`, `--max-hosts`, `--rate`, `--threads`, `--timeout`, `--wordlist`, `--config`).
- Офлайн-отчёт: убраны CDN Tailwind/Chart.js, CSS и SVG-диаграммы встроены в HTML.
- Экспорт F0.3 (`lib/export/`): стабильный `findings.json` (`schemaVersion`, counts, отсортированные Finding v2), SARIF 2.1.0 (`findings.sarif`), baseline с фильтрацией известных находок; флаги `--format html,json,sarif` и `--baseline <path>`; новые critical/high роняют CI только при наличии baseline.
- R3.3 (`lib/diff.js`, `lib/export/baseline.js`, `lib/export/index.js`, `lib/report.js`): `compareWithBaseline` сравнивает текущий прогон со статическим baseline по id с учётом `count`; статусы `new`/`open`/`regressed`/`fixed`, рост критичности — регрессия; `retest` возвращается экспортом и попадает в `summary.json`/JSON/SARIF; в HTML-отчёте — раздел «Ретест по baseline», бейджи и счётчики в executive summary; CI блокируется на новых и регрессировавших critical/high.
- R3.4 (`lib/export/artifacts.js`, `lib/notify.js`, `web_scanner.js`, `scanner.js`, `.github/workflows/ci.yml`, `scripts/ci-demo.js`): `artifacts.json` перечисляет HTML/JSON/SARIF/summary с относительным путём, размером и SHA-256 (файлы вне `run_*` отбрасываются); `blocking` (новые/регрессировавшие critical/high) возвращает exit 1 и в веб-сканере, и в recon; уведомления webhook/Telegram опциональны (`notify.enabled`, policy `blocking`/`always`, env `AUTOSEC_*`), payload содержит только сводку/retest и верхние находки без evidence, request/response и секретов, webhook-редиректы запрещены, ошибки доставки не роняют скан; CI job `artifacts` запускает `npm run demo:ci` (локальный стенд, чистый прогон exit 0 → CORS high exit 1 → webhook) и публикует `ci-artifacts/`.
- L4.1 (`lab/docker-compose.yml`, `lab/Caddyfile`, `lab/lab-manifest.json`, `lab/README.md`, `scripts/lab-smoke.js`, `tests/lab.test.js`, `package.json`): Docker-лаборатория с Juice Shop `v20.5.0`, DVWA (digest-pinned) + MariaDB `10.11.20`, локальным HTTPS через Caddy `2.11.9` с внутренним CA и профилем `crapi` для OWASP crAPI `1.1.6-rc8` + MailHog; все версии закреплены; приложения живут в `internal`-сетях без egress, а Caddy — единственная опубликованная точка входа на `127.0.0.1` (3000/4280/8443/8888/8025) и проксирует Juice Shop/DVWA/crAPI/MailHog; `default_sni 127.0.0.1` чинит TLS-handshake для клиентов без SNI, healthcheck Juice Shop использует `/nodejs/bin/node`, crAPI получает обязательные `SMTP_*` и `CHATBOT_SERVICE`; `npm run lab:up`/`lab:up:full`/`lab:down`; `npm run lab:smoke` параллельно проверяет статус и маркер endpoints из манифеста, принимает только self-signed HTTPS лаборатории; статические тесты compose/манифеста и поведенческие тесты smoke не требуют Docker; `lab/README.md` описывает первичную настройку DVWA/crAPI, запуск сканера через `SCAN_BASE_URL`, `--active` только по локальному стенду, сброс данных и troubleshooting.
- L4.2 (`lab/e2e-scenarios.json`, `tests/lab/e2e-runner.js`, `tests/lab/fixture-server.js`, `tests/lab/e2e.test.js`, `package.json`): E2E-сценарии на Docker-лаборатории — пассивные проверки Juice Shop (`checks.csp.missing`), HSTS на self-signed HTTPS Caddy (`checks.hsts.missing`), reflected XSS (`checks.xss.*`) и error-based SQLi (`checks.sqli.error.*`) в DVWA на `low`. Runner ждёт готовность через `lab-smoke`, сам логинится в DVWA (`Create/Reset Database` при необходимости, `admin/password`, `security=low`) и запускает `web_scanner.js` в изолированном временном каталоге, сверяя `checks.json` и `summary.findings`. Офлайн-фикстура без Docker проверяет CSP, cookie-флаги, XSS и SQLi полным прогоном сканера, включая `summary.json`, `checks.json`, `findings.json`, SARIF, HTML-отчёт и `artifacts.json`; все URL — loopback, внешняя сеть не используется.
- F0.4: единая проверка `npm run check` (тесты + синтаксис + `bash -n` + `npm audit`), GitHub Actions использует её же.
- Аудит F0.1/F0.2: строгая валидация CVSS, TLS-цели фильтруются по scope, глобальный лимит тела ответа, auth только по strict TLS (lenient — явный `--insecure-auth-tls`).
- D1.1 (`lib/auth.js`): профили `guest`/`user`/`admin` (и любые именованные) с cookie/headers/token; `token` — сокращение для `Authorization: Bearer`; активный профиль `auth.profile` / `--auth-profile`; изоляция профилей в HTTP-клиенте (`authProfiles`, `profile` на запрос); сравнение ответов по ролям (`compareRoleResponses`) и info-находки при различии статусов; сохранён backward-compatible профиль `default`.
- D1.2a (`lib/crawl.js`): same-origin краулер с `robots.txt` (группы User-agent, Allow/Disallow, wildcard/`$`), `sitemap.xml` (включая индекс), ограничением глубины/страниц/форм/ссылок; инвентарь страниц, ссылок, форм и query-параметров в `inventory.json` и `summary.crawl`; формы не отправляются, значения полей не сохраняются; пассивные находки `crawl` для пароля в GET-форме (medium) и HTTP-action со страницы HTTPS (high); флаги `--no-crawl`, `--crawl-depth`, `--crawl-pages`.
- D1.2b (`lib/crawl.js`, `web_scanner.js`): внешние JS всех crawled-страниц в `inventory.scripts`, inline-скрипты через callback (не сохраняются в инвентарь), JS-OSINT сканирует скрипты/инлайн-блоки со всех страниц; `extractJsEndpoints` находит same-origin пути из fetch/axios/jQuery/XHR, url-свойств и шаблонов (`:id`, `${id}`), дедуплицирует их и сохраняет в `summary.jsEndpoints`; секция «JS endpoints» в отчёте; лимит `crawl.maxScripts`.
- D1.3 (`lib/api.js`): поиск OpenAPI/Swagger JSON-схем (метаданные, серверы, security-схемы, пути/методы/параметры с раскрытием локальных `$ref`), GraphQL introspection read-only GET-запросом (query/mutation-поля и типы), проверка типовых API-путей и same-origin endpoint'ов из JS/краулера через `OPTIONS` (заголовок `Allow`) и `GET`; соблюдение `robots.txt`, лимиты кандидатов/размера схемы; `summary.api` + `api.json`; пассивные находки `api` (публичная OpenAPI-схема, включённый introspection); флаги `--no-api`, `--api-candidates`, конфиг `api`.
- D1.4 (`lib/inventory.js`): компоненты и версии из `Server`/`X-Powered-By`/`X-Generator`/cookie/meta generator/HTML (nginx, Apache, Node.js, PHP, WordPress, Next.js, Angular и др.); `__NEXT_DATA__` без runtimeConfig/props; JS-чанки из script/preload/краулера и Next.js/asset/PWA-манифестов; офлайн-кэш OSV/CVE с точным сопоставлением версий и псевдонимов пакетов (без выдуманных CVE); опциональный `npm audit` локального проекта (`--project`); `summary.tech` + `tech.json`; находки `inventory`; флаги `--no-inventory`, `--project`, `--advisories`, `--no-npm-audit`, конфиг `inventory`.
- D1.5 (`lib/inventory.js`, `web_scanner.js`): единый `inventory.json` (`buildUnifiedInventory`) с URL-индексом (`urls`), параметрами, формами, ссылками, страницами, скриптами, JS-endpoint'ами, секцией `api` (OpenAPI/GraphQL/endpoint'ы) и `technologies` (компоненты/чанки/манифесты/advisories/npm); JSON Schema `INVENTORY_SCHEMA` и структурный `validateInventory`; запись после всех этапов discovery, старые ключи краулера сохранены для совместимости.
- C2.1 (`lib/checks/index.js`, `web_scanner.js`, `lib/config.js`): реестр проверок (`createCheckRegistry`), runner (`runChecks`) с выбором `--check`, `--dry-run`, `--active`, evidence capture с редактированием `Authorization`/`Cookie`/`Set-Cookie` и обрезкой тела, лимит `maxRequestsPerCheck`, общий rate limit и таймаут на проверку; встроенная пассивная проверка `http.security-txt`; `summary.checks` + `checks.json`; категория `checks`; конфиг `checks` и флаги `--check`, `--dry-run`, `--active`.
- C2.2 (`lib/checks/headers.js`, `cors.js`, `cookies.js`, `redirects.js`, `csrf.js`, `helpers.js`): пассивные клиентские проверки — CSP (unsafe-inline/unsafe-eval/wildcard, object-src, base-uri), HSTS (max-age, includeSubDomains), clickjacking (XFO/CSP frame-ancestors), CORS (отражение Origin, credentials, wildcard, null), cookie-флаги (Secure/HttpOnly/SameSite/`__Host-`/`__Secure-`), open redirect по redirect-параметрам из инвентаря с проверкой `Location` без перехода, CSRF-токены в state-changing формах (без отправки форм); `http.followRedirects:false` для безопасного чтения редиректа; значения cookie не попадают в находки/evidence.
- T2 (`lib/findings.js`, `web_scanner.js`, `lib/diff.js`, `lib/export/baseline.js`): дубли `header.*`/`checks.*` для HSTS/CSP/XFO сведены в канонические `checks.hsts.missing`/`checks.csp.missing`/`checks.clickjacking.missing`; evidence старой `header.*` (включая хосты) объединяется в `checks.*`, `checks.json` согласован, без соответствующей находки проверки старая `header.*` остаётся; карта алиасов в `findingKey` и канонизация ключей baseline дают корректные `open`/`persisting` для старых baseline/прогонов, id в выводе не переименовываются.
- C2.3a (`lib/checks/xss.js`): активная проверка reflected XSS (`xss.reflected`), требует `--active`; берёт query-параметры из `inventory.json`, подставляет уникальный payload с `</script><svg/onload=…>`, делает только GET и создаёт high-находку лишь при точном неэкранированном отражении в HTML; JSON/не-HTML ответы пропускаются, лимит кандидатов и `checks.maxRequestsPerCheck` соблюдаются; evidence содержит request/response и фрагмент отражения.
- C2.3b (`lib/checks/sqli.js`): активные `sqli.error` и `sqli.time`, требуют `--active`; берут query-параметры из inventory, делают только GET. Error-based ищет специфичные сигнатуры SQL-ошибок (MySQL/PostgreSQL/MSSQL/Oracle/SQLite/JDBC/ODBC) и подтверждает повторным запросом; baseline с уже имеющейся SQL-ошибкой пропускается. Time-based подставляет `SLEEP(2)`/`pg_sleep(2)`/`WAITFOR DELAY` и подтверждает задержку ≥1 с относительно baseline повторным запросом. Ограничения кандидатов и `checks.maxRequestsPerCheck` соблюдаются; evidence содержит request/response и фрагмент ошибки/тайминги.
- C2.3c (`lib/checks/lfi.js`, `lib/checks/ssrf.js`): активные `lfi.traversal` и `ssrf.oob`, требуют `--active`, только GET. LFI подставляет относительные/абсолютные traversal-payload'ы в query-параметры из inventory (приоритет файловым именам), ищет сигнатуры `/etc/passwd`/`win.ini`/`boot.ini`, пропускает baseline с уже имеющейся сигнатурой и подтверждает находку повтором. SSRF поднимает локальный HTTP-listener (`127.0.0.1`, случайный порт), подставляет его URL с уникальным токеном в URL-подобные параметры и создаёт находку только по фактическому входящему callback; listener отвечает `204`, наружу по умолчанию не ходит. `checks.ssrf` (`listenHost`, `callbackBase`, `port`, `waitMs`) позволяет явно направить callback на доступный цели адрес.
- C2.4 (`lib/checks/access-control.js`): `access.forced-browsing` (гостевой GET чувствительных путей из robots/inventory, пропуск login-страниц), `access.idor` (сравнение профилей на URL с ID объекта, инверсия доступа + info-находки роль-матрицы, только статусы/длины тел в evidence), `access.methods` (только `OPTIONS`: TRACE/TRACK и неожиданные PUT/PATCH/DELETE относительно inventory), `access.mass-assignment` (пассивно: привилегированные поля `role`/`isAdmin`/`ownerId`/`balance` и т.п. в write-формах и endpoint'ах). `runChecks` пробрасывает `profiles` (`{name, authenticated}`) из `web_scanner.js`; для гостевых проверок нужен профиль `guest: {}`.
- C2.5 (`lib/checks/auth.js`): `auth.jwt` (пассивно собирает JWT из Set-Cookie, тела базовой страницы и URL-параметров inventory; `alg:none`, отсутствие подписи, missing/expired `exp`, будущие `nbf`/`iat`; значения токенов не сохраняются), `auth.session` (токены сессии в query-параметрах, широкий `Domain` у session-cookie, info-чек-лист ручной проверки session fixation/logout/MFA; cookie-флаги остаются в `cookies.flags`), `auth.login-surface` (T6: пассивно ищет в `context.fuzzResults`/`inventory.urls` пути с сегментом login/signin/auth/admin и статусом 2xx, исключает статику и дедуплицирует pathname, info-находка `checks.auth.login-surface.<hash>` без запросов и query в evidence), `auth.default-creds` (двойной opt-in: `--active` + `checks.auth.defaultCreds=true`, ручной список пар, отдельный HTTP-клиент только с `POST`, `maxAttempts`/`delayMs`, пароли не попадают в evidence). `runChecks` получил опциональные `writeClient`/`context.requestWrite`, `fuzzResults`/`context.fuzzResults` (из `summary.fuzzResults` FFUF) и `profiles`; `createDefaultCheckRegistry` принимает `options.auth`.
- C2.6 (`lib/checks/upload.js`, `lib/checks/race.js`): `upload.surface` (пассивно: file-формы, multipart-enctype, HTTP-action и upload-endpoint'ы из inventory; внутренние пути Next.js `/_next/*` исключены, а `/_next/image` со статусом 2xx из inventory даёт одну info-находку `next.image-optimizer` без query/внешних URL и с пометкой о неподтверждённом SSRF), `upload.probe` (двойной opt-in: `--active` + `checks.upload.probe=true`; один безвредный `text/plain` `.txt` с маркером на POST-форму, `maxForms`/`maxBytes`, исполняемые форматы не отправляются, файл не удаляется и в находке есть предупреждение об очистке), `race.surface` (пассивно: state-changing endpoint'ы купонов/переводов/оплаты/голосований/приглашений; активные параллельные запросы не отправляются, info-находка с ручным чек-листом). `writeClient` теперь создаётся при `auth.defaultCreds` **или** `upload.probe`; `createDefaultCheckRegistry` принимает `options.upload`/`options.race`.
- C2.7 (`lib/checks/cve.js`): `cve.inventory` (пассивно превращает точные совпадения офлайн-кэша OSV/NVD и `npm audit` из единого inventory в находки; в evidence есть версия и источник, без кэша CVE не выдумываются), `cve.nuclei` (двойной opt-in: `--active` + `checks.cve.nuclei=true`; запускает nuclei только с `-tags cve`, `-exclude-tags intrusive,bruteforce,fuzz,dos`, `-no-interactsh`, ограниченными rate/concurrency/timeout; результат — кандидат на ручное подтверждение). `runChecks` поддерживает per-check `timeoutMs`; `createDefaultCheckRegistry` принимает `options.cve`. При включённых проверках CVE-находки создаёт `cve.inventory`, а не этап инвентаря (без дублей).
- R3.1 (`lib/evidence.js`, `lib/finding.js`, `lib/report.js`, `lib/checks/index.js`): единый redaction для evidence — секретные заголовки, значения query/hash (`token`, `password`, `api_key` и т.п.), Bearer/Basic, JWT, `key=value`-секреты, приватные ключи, AWS-ключи, e-mail и телефоны; `redactText`/`redactUrl`/`redactFinding` идемпотентны. Evidence-коллектор поддерживает request/response body, PoC и скриншоты (только PNG/JPEG/WebP/GIF, лимиты числа и размера); Finding v2 получил `poc` и `screenshots`; HTML-отчёт показывает раскрывающийся блок «Доказательства» и повторно маскирует данные.
- R3.2 (`lib/report.js`): executive summary с итоговой оценкой риска, счётчиками, охватом, главными рисками и первоочередными действиями; у находки — бизнес-влияние по severity/категории, CVSS с качественной оценкой (бейдж только при явной оценке, `null`/пустые значения не дают `CVSS 0.0 (None)`), блок «Воспроизведение» из `reproduction`/PoC/request/наблюдаемого признака, рекомендация и безопасные ссылки; retest-статусы `Новая`/`Открыта`/`Исправлена`/`Нет сравнения` на основе `diff` (сводка в executive summary и бейджи в карточках); `javascript:`-ссылки и данные target экранируются; секция краулера показывает экранированный список Disallow-путей `robots.txt` с пояснением (информационный контекст, не находка — счётчики и экспорт не меняются).
- R11 (`lib/nmap.js`, `scanner.js`, `lib/report.js`): новый `parseNmapXml(xml, { maxHosts = 500, maxPorts = 5000 })` нормализует одиночные/массивные `host`/`port`/`hostname`/`cpe`, выбирает IPv4-адрес хоста с fallback на доступный адрес, фильтрует `state === "open"`, сохраняет `hosts: [{ ip, hostnames, ports: [{ port, state, service, product, version, extraInfo, tunnel, method, cpe }] }]` и `openPorts` с прежними полями + `hostnames/cpe/tunnel`; пустой/битый XML и закрытые порты возвращают пустые структуры без исключения; лимиты 500 хостов/5000 портов. `buildMetasploitCommands(hosts, { xmlPath, targetDomain })` сохраняет формат `.rc` и санитизирует продукт/версию через `safeForRc`, путь/домен от переводов строк и кавычек. `scanner.js` заменил ручной разбор XML на общий парсер, пишет `scanSummary.nmapHosts` и заполняет `openPorts`; TUN/VPN guard и `evaluateOpenPorts` не изменены. `lib/report.js` условно добавляет в таблицу портов колонки `HOSTNAMES`/`CPE` при наличии новых полей с экранированием, старый формат рендерится как раньше. Тесты `tests/nmap.test.js` и `tests/report.test.js`.
- R13 (`lib/ffuf.js`, `web_scanner.js`, `lib/config.js`, `config.json`): новый чистый `parseFfufJson(text, { maxResults = 500 })` возвращает только безопасные поля `url/status/length/redirectLocation/contentType/words/lines/durationMs/input/position` (без сырых тел/заголовков), нормализует числа/строки, отбрасывает пустые/невалидные/не-http(s) URL (опционально фильтрует по `baseUrl`/`domain`), дедуплицирует по URL и ограничивает `maxResults` (по умолчанию 500); пустой/битый JSON и не-массив `results` дают `[]` без исключения. `normalizeFfufExtensions` приводит расширения к `[a-z0-9]{1,10}` без точек/пробелов, уникально и до 20; `formatExtensionArg`/`buildFfufArgs` добавляют `-e .php,.bak` только при непустом списке, сохраняя прежние аргументы ffuf. `DEFAULT_CONFIG.ffuf`/`config.json` получили `extensions: []` и `maxResults: 500`; `validateConfig` нормализует расширения и ограничивает `maxResults` (1–5000), CLI-флаги не добавлялись. `web_scanner.js` использует `buildFfufArgs` и `parseFfufJson`, логирует битый JSON, сохраняет прежний формат `fuzzResults` и `buildFuzzFindings`; при пустых расширениях поведение/аргументы не меняются. Тесты `tests/ffuf.test.js` (новый) и `tests/config.test.js`.
- R15 (`lib/dns-audit.js`): `flattenTxtRecords` трактует каждый вложенный массив `dns.resolveTxt` как одну TXT-запись и склеивает её строковые чанки без разделителя (с обрезкой по краям), плоский массив строк поддерживается, пустые/нестроковые значения отбрасываются. Chunked SPF (`include`/`-all`), DMARC (`p=reject`/`rua`), MTA-STS и TLS-RPT теперь разбираются целиком; сетевые вызовы не менялись. Тесты `tests/dns-audit.test.js`.
- R16 (`lib/crawl.js`): `extractForms` (`action`) и `extractScripts` (внешние `src`) использует тот же первый валидный http/https `<base href>`, что и `extractLinks`; без `<base>`, при пустом/невалидном/`javascript:` base и для абсолютных URL поведение прежнее, inline-скрипты не меняются. `crawlSite` по-прежнему фильтрует чужие origin для страниц и скриптов и не запрашивает внешние URL. Тесты `tests/crawl.test.js`.
- R17 (`lib/js-osint.js`, `web_scanner.js`, `tests/lab/fixture-server.js`, `tests/lab/e2e.test.js`): чистый `parseSourceMap(text, { maxSources = 100, maxBytes = 2 МБ })` безопасно парсит source map v3, возвращает `{ sources: [{ source, content }], totalBytes, truncated }`, декодирует JSON/Unicode-escape, игнорирует нестроковые/пустые элементы, ограничивает число исходников и объём, маскирует имена исходников через `redactText`, никогда не бросает. `web_scanner.js` после загрузки map сканирует каждый исходник из `sourcesContent` через `scanJsContent` с меткой `<redacted map URL>#source-<index>` и не сохраняет исходники; при отсутствии `sourcesContent`/невалидном JSON сохранён fallback сырого текста. Офлайн-фикстура отдаёт map с секретом и endpoint в разных исходниках; E2E проверяет маскирование в summary/report. Тесты `tests/js-osint.test.js` и `tests/lab/e2e.test.js`.
- R18 (`web_scanner.js`): `scanJsContent` создаёт локальный `seenMatches` на каждый вызов (скрипт, inline-блок или исходник из `sourcesContent`), а не получает общий Set на прогон; повторы `type:match` и лимиты (3 совпадения на тип, 5 API-путей) считаются в пределах одного источника. Одинаковые секреты/API-пути из разных скриптов дают отдельные записи `summary.jsSecrets` и находки с разными script-URL в id; формат `jsSecrets`, id находок и маскирование не менялись, `seenEndpoints` по-прежнему дедуплицируется глобально по URL. Тесты `tests/smoke.test.js` (второй скрипт `/app2.js` с тем же типом секрета/API-пути и повторами внутри скрипта; две записи и две находки, отсутствие сырых значений в summary/отчёте/экспорте, дедупликация внутри источника).
- R19 (`lib/api.js`, `lib/report.js`): `discoverApi` после фиксированных `graphqlPaths` собирает дополнительные same-origin GraphQL-кандидаты из `jsEndpoints`, `crawl.links` и `crawl.forms` по точному сегменту пути `graphql|gql` (без `mygraphql`), дедуплицирует с уже проверенными URL, ограничивает `maxExtraGraphqlPaths` (по умолчанию 10, без CLI-флага), соблюдает robots, ходит только read-only `GET` с `query=` и лимитом `maxSpecBytes`; у записей `graphql` добавлено обратносовместимое `source` (`path`/`js`/`crawl-link`/`crawl-form`), прежние поля и id находок `api.graphql-introspection.*` сохранены; в `settings` добавлен `maxExtraGraphqlPaths`. `lib/report.js` показывает колонку `ИСТОЧНИК` в таблице GraphQL только при наличии `source` у записей (с экранированием), старые summary без поля рендерятся как раньше. Тесты `tests/api.test.js` (кастомные GraphQL из JS/ссылки/формы, source, read-only GET/`maxSpecBytes`; отрицательные: внешний origin, `mygraphql`, robots disallow, не-JSON/не GraphQL; граничные: дубли с `graphqlPaths`, лимит 10, `maxExtraGraphqlPaths: 0`, отсутствие источников) и `tests/report.test.js` (source и экранирование, старый формат).
- R20 (`lib/inventory.js`, `web_scanner.js`): чистый экспорт `extractScriptChunks(content, scriptUrl, { maxChunks = 50 })` извлекает полные литеральные `.js`/`.mjs`-ссылки из строк и dynamic import в уже загруженном скрипте по типовым путям `static/chunks`, `static/js`, `assets/chunks`, `_next/static`; относительные URL разрешаются от URL скрипта, чужие origin, `.css`/`.js.map`, не-js, обычный текст и шаблоны с `${}` отбрасываются, дубли схлопываются, действует `DEFAULT_SCRIPT_CHUNK_LIMIT = 50` (опция `maxChunks`, `0` отключает). `buildInventory` принимает обратносовместимый `jsChunks` (строки или `{ url }`, same-origin), добавляет их в `chunks` с `source: "script-content"` и соблюдает общий `maxChunks`/`truncated.chunks`, не делая сетевых запросов; `buildUnifiedInventory` сохраняет чанки через `technologies.chunks` без изменений схемы. `web_scanner.js` собирает чанки из скриптов, inline-блоков и исходников source maps в `scanSummary.jsChunks` (дедупликация по прогону, общий предел `inventory.maxChunks`) и передаёт в `buildInventory`; `summary.tech.chunks`, `tech.json` и `inventory.json` получают записи `script-content`. Тесты `tests/inventory.test.js` (positive/negative/boundary, `buildInventory` без сетевых запросов и `maxChunks`, `buildUnifiedInventory`), `tests/smoke.test.js` и `tests/lab/e2e.test.js`+фикстура (чанк из скрипта в `summary.jsChunks`/`tech.chunks`/`inventory.json`).
- R14 (`tests/lab/fixture-server.js`, `tests/lab/e2e.test.js`): офлайн-фикстура на loopback получила `/openapi.json` (OpenAPI 3 с paths/parameters/requestBody), `/graphql` (read-only introspection JSON для GET с query), `/assets/app.js` и `/assets/app.js.map` (`fetch("/api/v1/users")` и sourceMappingURL), `/api/v1/users` (JSON GET и OPTIONS с Allow), а также `X-Powered-By: Express` и script на `/`; прежние `/search`, `/item`, `/robots.txt` не изменены. Новый offline-тест `offline-recon` в `tests/lab/e2e.test.js` запускает `runScenario` с runtime `baseUrl` (ephemeral-порт `127.0.0.1`), `crawl/api/inventory: true`, `active: false`, `checks: ["http.security-txt"]`; проверяет `summary.crawl.stats.pagesFetched >= 1`, `summary.api.stats.specsFound >= 1`, `graphqlFound/graphqlIntrospection >= 1`, компонент Express в `summary.tech`, находки `api.openapi.*`/`api.graphql-introspection.*` в `summary.findings`, созданные `api.json`/`inventory.json` и компоненты/источники в inventory. Внешней сети, Docker и новых зависимостей нет; `lab/e2e-scenarios.json` и CLI не менялись.
- R12 (`lib/cms.js`, `web_scanner.js`, `lib/report.js`): новый чистый `detectCms({ html, headers, cookies })` → `{ primary, detected: [{ name, confidence, source }] }`; маркеры Next.js (`/_next/`, `__NEXT_DATA__`, `turbopack`), WordPress (`wp-content`/`wp-includes`, meta generator, `X-Powered-By: WordPress`, cookie `wordpress_*`), 1C-Bitrix (`/bitrix/`, generator), Drupal (`X-Drupal-Cache`, `sites/default/files`, generator), Joomla (`/media/jui/`, generator), Shopify (`cdn.shopify.com`, `X-Shopify-Stage`, cookie `_shopify_*`), Nuxt (`/_nuxt/`, `__NUXT__`), Tilda (`tildacdn.com`, `data-tilda-*`, generator). Заголовки в любом регистре и массивы объединяются; приоритет фиксирован (Next.js → WordPress → 1C-Bitrix → Drupal → Joomla → Shopify → Nuxt → Tilda), fallback `Custom / Static HTML` с пустым `detected`; мусорные поля не роняют. `web_scanner.js` использует `detectCms` в `detectCMS(baseUrl)`, сохраняет строку `summary.cms`, добавляет `summary.cmsDetails = detected`, `server` по-прежнему из `response.headers.server`, новых запросов нет. `lib/report.js` показывает `cmsDetails` с source/confidence и экранированием; старый summary без поля безопасен. Тесты `tests/cms.test.js` (новый) и `tests/report.test.js`.
- Тесты `node:test` (435 шт.), включая интеграционный прогон auth-ролей, краулера, JS-endpoint'ов, API discovery, инвентаря технологий (в т.ч. JS-чанков из содержимого скриптов), единого `inventory.json`, офлайн E2E разведки `offline-recon`, фреймворка проверок, пассивных клиентских проверок, reflected XSS, SQLi, path traversal/LFI, SSRF с реальным OOB-callback, контроля доступа, JWT/сессий, upload-поверхности, race-эвристики, CVE/inventory+nuclei, redaction evidence, Report v2, манифест артефактов, webhook/Telegram-уведомления, дедупликации headers/checks и Docker-лабораторию (compose/манифест/smoke); CI, LICENSE MIT, `npm audit` — 0 уязвимостей.

## Проверка

```bash
npm run check   # test + syntax + bash -n + audit
npm test
npm run demo:ci # локальный CI-прогон: артефакты, baseline, blocking, webhook
npm run lab:up && npm run lab:smoke  # Docker-лаборатория (нужен запущенный Docker)
npm run lab:e2e                      # live E2E на Docker-лаборатории
node --check scanner.js
node --check web_scanner.js
node --check scripts/lab-smoke.js
node --check tests/lab/e2e-runner.js
bash -n run.sh
npm audit --omit=dev
```

End-to-end smoke (без внешних целей): локальный HTTP/HTTPS-сервер +
`SCAN_BASE_URL=http://127.0.0.1:<port> node web_scanner.js test.local`.

## Карта файлов

- `scanner.js` — recon: subfinder, DNS/SPF/DMARC, takeover, httpx, dnsx, nmap.
- `web_scanner.js` — TLS, заголовки, ffuf, CMS, JS-OSINT, отчёт.
- `lib/tools.js` — `which`, `runTool`, `mapLimit`, `escapeHtml`, `safeForRc`, `shannonEntropy`, `normalizeDomain`.
- `lib/report.js` — рендер HTML-отчёта: executive summary, бизнес-влияние, CVSS, reproduction, retest-статусы.
- `lib/tls.js` — сбор TLS-целей, проверка сертификатов, TLS-находки.
- `lib/finding.js` — модель Finding v2: normalizeFinding, validateFinding, severityRank.
- `lib/scope.js` — createScope: allowlist доменов/IP и проверка URL.
- `lib/http.js` — createHttpClient: scope, auth только по strict TLS, rate limit, timeout, лимит тела, редиректы, safe mode; createRateLimiter.
- `lib/findings.js` — buildHeaderFindings, buildFuzzFindings.
- `lib/js-osint.js` — scanJsSecrets (известные форматы, Telegram, Potential Key, только маскированные маркеры) и extractSourceMapUrl.
- `lib/tls.js` — buildTlsTargets, checkTlsHost (с `san`), probeWeakProtocols, collectCertSubdomains, buildTlsFindings.\n- `lib/httpx.js` — parseHttpxOutput: JSONL/legacy-парсер live-хостов httpx с domain-фильтром, дедупликацией, лимитами и очисткой URL.
- `lib/takeover.js` — CLOUD_FINGERPRINTS, resolveTakeover (CNAME-цепочки/циклы/transient-ошибки) и buildTakeoverFinding.
- `lib/dns-audit.js` — чистые функции DNS-аудита: flattenTxtRecords, evaluateSpf (лимит 10 lookup), evaluateDmarc (policy/pct/rua), evaluateCaa/evaluateMtaSts/evaluateTlsRpt, resolveCaaSafe и находки DNS/почты.
- `lib/crawl.js` — crawlSite, extractLinks/extractForms/extractScripts/extractJsEndpoints, robots/sitemap, buildCrawlFindings.
- `lib/nmap.js` — parseNmapXml (hosts/hostnames/CPE/openPorts, только открытые порты, лимиты) и buildMetasploitCommands (RC с safeForRc).
- `lib/cms.js` — detectCms: пассивные признаки CMS по HTML/заголовкам/cookie/meta и приоритет.
- `lib/ffuf.js` — parseFfufJson (безопасные поля, дедупликация, лимит), normalizeFfufExtensions, formatExtensionArg и buildFfufArgs.
- `lib/api.js` — discoverApi (spec-URL и GraphQL-URL из path/JS/краулера с `source`), parseOpenApiSpec (requestBody/example/body/formData имена), buildApiCandidates, buildApiFindings (OpenAPI/GraphQL/endpoint'ы).
- `lib/inventory.js` — detectTechnologies, extractNextData/extractChunkPaths/extractScriptChunks (JS-чанки из содержимого скриптов), extractClientLibraryComponents, matchAdvisories, parseNpmAuditOutput, buildInventory/buildInventoryFindings (принимает `jsChunks`); buildUnifiedInventory/validateInventory и INVENTORY_SCHEMA (единый inventory.json).
- `lib/evidence.js` — redaction (заголовки, URL, токены, cookie, PII) и evidence-артефакты: коллектор, request/response, PoC, скриншоты.
- `lib/checks/index.js` — createCheckRegistry, runChecks, evidence capture, лимиты и встроенная проверка `http.security-txt`.
- `lib/checks/headers.js` — проверки CSP, HSTS и clickjacking.
- `lib/checks/cors.js` — CORS-политика (Origin, credentials, wildcard).
- `lib/checks/cookies.js` — cookie-флаги Secure/HttpOnly/SameSite и префиксы.
- `lib/checks/redirects.js` — open redirect по параметрам инвентаря.
- `lib/checks/csrf.js` — эвристика CSRF-токенов в формах.
- `lib/checks/xss.js` — активная проверка reflected XSS (требует `--active`).
- `lib/checks/sqli.js` — активные error/time-based SQLi-проверки (требуют `--active`).
- `lib/checks/lfi.js` — активная path traversal/LFI-проверка (требует `--active`).
- `lib/checks/ssrf.js` — активная SSRF-проверка с локальным OOB-listener'ом (требует `--active`).
- `lib/checks/access-control.js` — forced browsing, IDOR/BOLA + роль-матрица, method surface и mass assignment.
- `lib/checks/auth.js` — JWT (alg/exp/подпись), сессии/токены в URL, широкий Domain cookie, пассивная login-surface по FFUF/inventory и opt-in default-creds.
- `lib/checks/upload.js` — surface загрузки файлов и opt-in безопасный upload-probe.
- `lib/checks/race.js` — пассивная поверхность race-prone endpoint'ов и ручной чек-лист.
- `lib/checks/cve.js` — пассивные CVE из inventory (OSV/NVD + npm audit) и opt-in safe nuclei.
- `lib/checks/helpers.js` — разбор заголовков/cookie/CSP, сбор query-кандидатов и стабильные id.
- `lib/auth.js` — auth-профили: normalizeAuth/profile, token→Bearer, getAuthProfiles, resolveAuthProfile, сравнение ролей.
- `lib/diff.js` — compareFindings, findPreviousRunDir.
- `lib/notify.js` — webhook/Telegram-уведомления: безопасный payload, policy, env-настройки, доставка без падения скана.
- `lib/export/json.js` — стабильный JSON-экспорт находок.
- `lib/export/sarif.js` — SARIF 2.1.0 для CI.
- `lib/export/baseline.js` — baseline-снимок, сравнение для retest, фильтрация известных находок, blocking-проверка.
- `lib/export/artifacts.js` — `artifacts.json`: пути, размеры и SHA-256 HTML/JSON/SARIF для CI.
- `lib/export/index.js` — запись `findings.json`/`findings.sarif`, bootstrap baseline и возврат retest-статусов.
- `scripts/ci-demo.js` — локальный демонстрационный CI-прогон с baseline, блокировкой и webhook.
- `scripts/lab-smoke.js` — health-check Docker-лаборатории: профили `core`/`full`, статус и маркер, self-signed HTTPS.
- `lab/docker-compose.yml` — стенд Juice Shop/DVWA/crAPI, закреплённые версии, loopback-порты, профиль `crapi`.
- `lab/Caddyfile` — локальный HTTPS с внутренним CA Caddy.
- `lab/lab-manifest.json` — endpoints, маркеры, версии и параметры скана для лаборатории.
- `lab/e2e-scenarios.json` — E2E-сценарии: URL, проверки, auth и ожидаемые находки.
- `lab/README.md` — запуск стенда, настройка DVWA/crAPI, примеры сканирования и troubleshooting.
- `tests/lab/e2e-runner.js` — live-runner `npm run lab:e2e`: smoke, DVWA-auth, изолированные прогоны и проверка находок.
- `tests/lab/fixture-server.js` — локальная уязвимая фикстура для E2E без Docker (XSS/SQLi, OpenAPI/GraphQL, JS-скрипт и API-маршруты).
- `tests/lab/e2e.test.js` — офлайн-E2E полным прогоном сканера и статические проверки сценариев.
- `lib/config.js` — конфиг + CLI.
- `wordlists/common.txt` — базовый словарь.
- `tests/` — unit-тесты (`tests/fixtures/export/` — golden-фикстуры).
- `config.json` — параметры сканирования.
- `AGENT_TASKS_DEEPENING_R2.md` — план второй очереди углубления разведки R15–R20.

## Ближайшие задачи (по приоритету)

Полная очередь — в `PENTEST_ROADMAP.md`; очередь углубления разведки R15–R20 —
в `AGENT_TASKS_DEEPENING_R2.md` (приоритет, файлы, тесты и порядок выполнения
там же). Предыдущая очередь R1–R14 закрыта (`AGENT_TASKS_DEEPENING.md`).

1. Очередь `AGENT_TASKS_DEEPENING_R2.md` (R15–R20) закрыта; новых задач в ней нет.

## Журнал сессий

### 2026-12-27 (R20: JS-чанки из содержимого скриптов в инвентаре)

- Задача: R20 — инвентарь: JS-чанки из содержимого скриптов.
- Статус: done.
- Изменено: `lib/inventory.js` (`extractScriptChunks` и `DEFAULT_SCRIPT_CHUNK_LIMIT = 50`, фильтр same-origin `.js`/`.mjs` по маркерам `static/chunks`/`static/js`/`assets/chunks`/`_next/static`, дедупликация, опция `maxChunks`; `buildInventory` принимает `jsChunks` и добавляет `source: "script-content"` с учётом общего `maxChunks`), `web_scanner.js` (`scanSummary.jsChunks`, сбор из скриптов/inline/исходников source maps с дедупликацией и пределом `inventory.maxChunks`, передача в `buildInventory`), `tests/inventory.test.js` (3 новых теста + тесты `buildInventory`/`buildUnifiedInventory`), `tests/smoke.test.js`, `tests/lab/fixture-server.js`, `tests/lab/e2e.test.js`, `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: до фикса `node --test tests/inventory.test.js` красный (нет экспорта `DEFAULT_SCRIPT_CHUNK_LIMIT`/`extractScriptChunks`); после — 26/26; `node --test tests/smoke.test.js` — 2/2; `node --test tests/lab/e2e.test.js` — 6/6; `npm test` — 435/435; `npm run check` — 435/435, синтаксис, `bash -n`, `npm audit` 0 уязвимостей.
- Следующий шаг: очередь R15–R20 завершена; планировать следующую задачу/очередь.
- Блокеры: нет.
- Примечание: новых CLI-флагов, зависимостей, сетевых запросов и изменений JSON Schema нет; `jsChunks` — обратносовместимое поле `summary`, `buildInventory` работает и без него; `source: "script-content"` отличает новые чанки от `script-tag`/`crawl`/`build-manifest`.

### 2026-12-27 (R19: GraphQL-endpoint'ы из JS и краулера)

- Задача: R19 — API discovery: GraphQL-endpoint'ы из JS и краулера.
- Статус: done.
- Изменено: `lib/api.js` (`isGraphqlLikePath` по точному сегменту `graphql|gql`, общий сбор входов из `jsEndpoints`/`crawl.links`/`crawl.forms` для spec- и GraphQL-кандидатов, `collectExtraGraphqlCandidates`, дедупликация с `graphqlPaths`, лимит `maxExtraGraphqlPaths` по умолчанию 10, robots и read-only GET с `query=`/`maxSpecBytes`, поле `source` у всех записей `graphql`, `settings.maxExtraGraphqlPaths`), `lib/report.js` (условная колонка `ИСТОЧНИК` в таблице GraphQL при наличии `source` с экранированием), `tests/api.test.js` (3 новых теста), `tests/report.test.js` (2 новых теста), `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: до фикса `node --test tests/api.test.js tests/report.test.js` красный (4 целевых теста: 3 в api, 1 в report); после — 62/62; `npm test` — 430/430; `npm run check` — 430/430, синтаксис, `bash -n`, `npm audit` 0 уязвимостей.
- Следующий шаг: R20 — инвентарь: JS-чанки из содержимого скриптов.
- Блокеры: нет.
- Примечание: новых CLI-флагов и зависимостей нет; `maxExtraGraphqlPaths` — внутренняя опция `discoverApi`/поле `settings`, в `config.json` не выводилась; внешние origin и `mygraphql` не запрашиваются; id находок и старые поля summary сохранены.

### 2026-12-27 (R18: дедупликация JS-находок в пределах источника)

- Задача: R18 — JS-OSINT: дедупликация находок в пределах скрипта.
- Статус: done.
- Изменено: `web_scanner.js` (`scanJsContent` создаёт локальный `seenMatches` на каждый источник и больше не принимает общий Set; вызовы для скриптов/inline/исходников `sourcesContent` обновлены; `seenEndpoints` остаётся общим по прогону), `tests/smoke.test.js` (стенд со вторым скриптом `/app2.js`: одинаковый тип GitHub-секрета и API-путь с разными значениями, повторы внутри одного скрипта; проверяются две записи `jsSecrets`, две находки `js.secret.github.*` с разными script-URL, дедупликация внутри источника и отсутствие сырых значений в summary/отчёте/экспорте), `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: до фикса `node --test --test-name-pattern "интеграционный smoke" tests/smoke.test.js` красный (`/app2.js` не дал отдельную запись GitHub Token); после — 1/1; `npm test` — 425/425; `npm run check` — 425/425, синтаксис, `bash -n`, `npm audit` 0 уязвимостей.
- Следующий шаг: R19 — API discovery: GraphQL-endpoint'ы из JS и краулера.
- Блокеры: нет.
- Примечание: новых сетевых запросов, CLI-флагов и полей формата нет; лимиты совпадений/скриптов не менялись, одинаковые кандидаты (дубли URL или идентичного inline-содержимого) по-прежнему отбрасываются до сканирования.

### 2026-12-27 (R17: структурированный разбор source maps)

- Задача: R17 — JS-OSINT: структурированный разбор source maps.
- Статус: done.
- Изменено: `lib/js-osint.js` (новый экспорт `parseSourceMap`: безопасный JSON-разбор v3, `sourcesContent` → `{ source, content }`, лимиты 100 исходников/2 МБ, маскирование имён через `redactText`, без исключений), `web_scanner.js` (сканирование каждого исходника через `scanJsContent` с меткой `<redacted map URL>#source-<index>`, fallback сырого текста map при отсутствии `sourcesContent`/невалидном JSON, лимиты не ослаблены), `tests/js-osint.test.js` (положительный, отрицательные и граничные случаи `parseSourceMap`), `tests/lab/fixture-server.js` и `tests/lab/e2e.test.js` (интеграционный source map с секретом и endpoint в разных исходниках, маскирование в summary/report), `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: до фикса `tests/js-osint.test.js` красный (нет экспорта), `tests/lab/e2e.test.js` — `offline-recon` красный; после — 10/10 и 6/6; `npm test`, `npm run check` — зелёные.
- Следующий шаг: R18 — JS-OSINT: дедупликация находок в пределах скрипта.
- Блокеры: нет.
- Примечание: новых сетевых запросов и CLI-флагов нет; исходники в summary/отчёт не пишутся.

### 2026-12-27 (R16: `<base href>` для форм и скриптов краулера)

- Задача: R16 — краулер: `<base href>` для форм и скриптов.
- Статус: done.
- Изменено: `lib/crawl.js` (`extractForms` разрешает `action` относительно `resolveDocumentBase(html, baseUrl)`, `extractScripts` — внешние `src`; inline-скрипты, абсолютные URL и поведение без base сохранены, чужие origin в `crawlSite` по-прежнему отбрасываются без запросов), `tests/crawl.test.js` (положительные: относительные форма/скрипт с `<base href="/app/">`; отрицательные: без base, невалидный/`javascript:` base, абсолютные URL; граничные: несколько `<base>`, base без `/`, вложенные страницы `crawlSite`), `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/crawl.test.js` — 20/20 (до фикса 3 целевых теста красных), `npm test`, `npm run check` — зелёные.
- Следующий шаг: R17 — JS-OSINT: структурированный разбор source maps.
- Блокеры: нет.
- Примечание: новых сетевых запросов нет; `resolveDocumentBase` переиспользован внутри модуля.

### 2026-12-27 (R15: склейка TXT-чанков DNS-записей)

- Задача: R15 — DNS TXT: склейка чанков одной записи.
- Статус: done.
- Изменено: `lib/dns-audit.js` (`flattenTxtRecords` склеивает строковые чанки каждого вложенного массива без разделителя, сохраняет плоский массив строк, отбрасывает пустые/нестроковые значения и обрезает запись по краям; экспорт сохранён), `tests/dns-audit.test.js` (положительные: chunked SPF/DMARC; отрицательные: пустые чанки, не-SPF; граничные: разрыв токена, плоский/пустой массив, запись без `v=spf1`), `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/dns-audit.test.js` — 24/24 (до фикса 3 целевых теста красных), `npm test`, `npm run check` — зелёные.
- Следующий шаг: R16 — краулер: `<base href>` для форм и скриптов.
- Блокеры: нет.
- Примечание: сетевые вызовы `scanner.js` не менялись; `evaluateSpf`/`evaluateDmarc`/`evaluateMtaSts`/`evaluateTlsRpt` используют общий нормализатор.

### 2026-12-26 (планирование R15–R20: вторая очередь углубления разведки)

- Задача: по выбору пользователя провести аудит и спланировать новый раунд улучшений после закрытия R1–R14.
- Статус: planned.
- Изменено: новый `AGENT_TASKS_DEEPENING_R2.md` (R15–R20: склейка DNS TXT-чанков, `<base href>` для форм/скриптов, разбор `sourcesContent` source maps, дедупликация JS-секретов по источникам, GraphQL-endpoint'ы из JS/краулера, JS-чанки из скриптов; для каждой задачи причина, изменение, тесты, документация и коммит), этот файл (ссылки, ближайшие задачи), `notes/LEARNING.md`.
- Проверки: только чтение кода и документации; изменения кода/тестов и сетевые запросы в сессии планирования не выполнялись.
- Следующий шаг: R15 — DNS TXT: склейка чанков одной записи.
- Блокеры: нет.
- Примечание: все шесть задач работают с уже получаемыми DNS/HTTP/JS-данными, не добавляют зависимостей, активных запросов и CLI-флагов; публичные id находок и старые поля summary сохраняются.

### 2026-12-26 (R14: офлайн E2E разведки)

- Задача: R14 — офлайн E2E разведки (crawl/JS/API/inventory).
- Статус: done.
- Изменено: `tests/lab/fixture-server.js` (маршруты `/openapi.json`, `/graphql`, `/assets/app.js` и `.map`, `/api/v1/users`, script и `X-Powered-By` на `/` без изменения прежних маршрутов), `tests/lab/e2e.test.js` (offline-тест `offline-recon`), `README.md`, `lab/README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/lab/e2e.test.js` — 6/6; `node --test tests/lab.test.js` — 6/6; `npm run check` — 414/414, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --check tests/lab/fixture-server.js tests/lab/e2e.test.js` — без ошибок.
- Следующий шаг: очередь recon R1–R14 закрыта; новые задачи — по согласованию.
- Блокеры: нет.
- Примечание: все запросы идут только на loopback (`127.0.0.1`); Docker и внешняя сеть не используются; `tests/lab/e2e-runner.js` уже принимает runtime `baseUrl` и `crawl/api/inventory: true` (флаги `--no-*` не добавляются), `lab/e2e-scenarios.json` не менялся; фикстура сохраняет `/search`, `/item`, `/robots.txt` совместимыми.

### 2026-12-26 (R13: FFUF — расширения и разбор JSON-результатов)

- Задача: R13 — FFUF: расширения и разбор JSON-результатов.
- Статус: done.
- Изменено: новый `lib/ffuf.js` (`parseFfufJson`, `normalizeFfufExtensions`, `formatExtensionArg`, `buildFfufArgs`), `web_scanner.js` (сборка `-e` и безопасный разбор JSON), `lib/config.js` (`ffuf.extensions`/`maxResults` и нормализация), `config.json`, `tests/ffuf.test.js` (новый), `tests/config.test.js`, `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/ffuf.test.js tests/config.test.js` — 28/28; `npm run check` — 413/413, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --check lib/ffuf.js web_scanner.js` — без ошибок.
- Следующий шаг: R14 — офлайн E2E разведки (crawl/JS/API/inventory).
- Блокеры: нет.
- Примечание: по умолчанию `ffuf.extensions: []` — аргументы и число запросов не меняются; непустой список увеличивает запросы и нормализуется до 20 расширений `[a-z0-9]{1,10}`; `maxResults` по умолчанию 500; новые CLI-флаги не добавлялись; тела/заголовки ответов ffuf в summary не попадают.

### 2026-12-26 (R12: CMS-детект по заголовкам/cookie/HTML/meta)

- Задача: R12 — CMS-детект по заголовкам/cookie/HTML/meta.
- Статус: done.
- Изменено: новый `lib/cms.js` (`detectCms`), `web_scanner.js` (использование `detectCms`, `summary.cmsDetails`, строка `summary.cms` сохранена), `lib/report.js` (блок `CMS-признаки` с экранированием при наличии `cmsDetails`), `tests/cms.test.js` (новый), `tests/report.test.js`, `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/cms.test.js tests/report.test.js` — 50/50; `npm run check` — 406/406, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --check lib/cms.js web_scanner.js` — без ошибок.
- Следующий шаг: R13 — FFUF: расширения и разбор JSON-результатов.
- Блокеры: нет.
- Примечание: новых зависимостей и запросов нет; детект эвристический (не доказательство), при нескольких CMS выбирается по фиксированному приоритету, `detected` содержит один лучший источник/confidence на CMS; старые поля summary и отчёт без `cmsDetails` совместимы.

### 2026-12-26 (R11: структурированный разбор Nmap — hostnames/CPE/сервисы)

- Задача: R11 — структурированный разбор Nmap (hostnames/CPE/сервисы).
- Статус: done.
- Изменено: новый `lib/nmap.js` (`parseNmapXml`, `buildMetasploitCommands`), `scanner.js` (общий парсер вместо ручного XML-разбора, `scanSummary.nmapHosts`, `openPorts` с `hostnames/cpe/tunnel`), `lib/report.js` (условные колонки `HOSTNAMES`/`CPE`), `tests/nmap.test.js` (новый), `tests/report.test.js`, `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/nmap.test.js tests/report.test.js` — 49/49; `npm run check` — 400/400, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --check scanner.js lib/nmap.js` — без ошибок.
- Следующий шаг: R12 — CMS-детект по заголовкам/cookie/HTML/meta.
- Блокеры: нет.
- Примечание: новых зависимостей и сетевых запросов нет; контракт при ошибке парсинга — пустые `{ hosts: [], openPorts: [] }`; TUN/VPN guard и `evaluateOpenPorts` не менялись; путь `db_import` очищается от кавычек/переводов строк, а поисковые термины — через `safeForRc`.

### 2026-12-26 (R10: краулер — iframe/frame/embed/object/meta refresh/base href)

- Задача: R10 — краулер: iframe/frame/embed/object/meta refresh/base href.
- Статус: done.
- Изменено: `lib/crawl.js` (`extractLinks` разбирает `<base href>`, `iframe/frame/embed src`, `object data`, `meta refresh` с `url=`; прежние фильтры схем/fragment/дедупликации сохранены), `tests/crawl.test.js` (положительные, отрицательные и граничные случаи, обход вложенных страниц и robots Disallow для iframe), `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/crawl.test.js` — 16/16; `npm run check` — 393/393, синтаксис, `bash -n`, `npm audit` 0 уязвимостей.
- Следующий шаг: R11 — структурированный разбор Nmap (hostnames/CPE/сервисы).
- Блокеры: нет.
- Примечание: новых зависимостей, сетевых запросов и изменений в других модулях нет; `extractLinks` по-прежнему возвращает внешние абсолютные URL, а `crawlSite` отбрасывает чужие origin и проверяет robots перед запросом.

### 2026-12-26 (R9: версии клиентских JS-библиотек в инвентаре)

- Задача: R9 — версии клиентских JS-библиотек в инвентаре.
- Статус: done.
- Изменено: `lib/inventory.js` (новый экспорт `extractClientLibraryComponents(html, baseUrl)` для script/preload URL и CDN-путей с точной версией; ограниченный список npm-библиотек, дедупликация через `addComponent`, слияние в `buildInventory` до `matchAdvisories`), `tests/inventory.test.js`, `tests/report.test.js`, `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/inventory.test.js tests/report.test.js` — 63/63; `npm run check` — 388/388, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --check lib/inventory.js` — без ошибок.
- Следующий шаг: R10 — краулер: iframe/frame/embed/object/meta refresh/base href.
- Блокеры: нет.
- Примечание: новых зависимостей и сетевых запросов нет; внешние CDN-скрипты только разбираются из HTML; версии берутся только из имени файла/пути, не из query и не из содержимого чанков; `lib/report.js` не менялся — поля source/version уже экранировались, добавлен тест.

### 2026-12-26 (R8: API discovery — spec-URL из JS/краулера и requestBody)

- Задача: R8 — API discovery: spec-URL из JS/краулера и поля `requestBody`.
- Статус: done.
- Изменено: `lib/api.js` (spec-кандидаты из JS/ссылок/форм с same-origin, `isSpecLikePath`, лимит 10, дедупликация, `source` `path/js/crawl-link/crawl-form`; `collectParameters`/`parseOpenApiSpec` собирают requestBody content schemas через локальные `$ref`, ключи `example` без значений, Swagger body/formData, глубина 2 и лимит 100), `lib/report.js` (колонка «ИСТОЧНИК» в таблице OpenAPI с экранированием), `tests/api.test.js`, `tests/report.test.js`, `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/api.test.js tests/report.test.js` — 52/52; `npm run check` — 381/381, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --check lib/api.js` — без ошибок.
- Следующий шаг: R9 — версии клиентских JS-библиотек в инвентаре.
- Блокеры: нет.
- Примечание: новых зависимостей и YAML-парсера нет; внешние spec-URL и robots-disallow не запрашиваются; значения примеров/секреты не попадают в parameters/parsed; старые поля openapi и id находок `api.openapi.*` сохранены.

### 2026-12-25 (R7: JS-OSINT — форматы секретов и sourceMappingURL)

- Задача: R7 — JS-OSINT: форматы секретов и `sourceMappingURL`.
- Статус: done.
- Изменено: `lib/js-osint.js` (новый: `scanJsSecrets` с AWS/GitHub/Slack/Google/private-key/Telegram/Potential Key, маскирование всех совпадений, дедупликация пересечений, лимиты; `extractSourceMapUrl` с same-origin/валидацией/последней директивой), `web_scanner.js` (использование `scanJsSecrets`, сохранение `jsSecrets`-формата и прежних id, новые `js.secret.<kind>.<script>`; source maps из директивы с fallback `<script>.map` и защитой от повторной загрузки), `tests/js-osint.test.js` (новый), `tests/report.test.js`, `tests/smoke.test.js` (новые форматы + source map, отсутствие сырых значений), `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/js-osint.test.js tests/report.test.js` — 46/46; `node --test tests/smoke.test.js` — 2/2; `npm run check` — 376/376, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --check web_scanner.js` — без ошибок.
- Следующий шаг: R8 — API discovery: spec-URL из JS/краулера и поля `requestBody`.
- Блокеры: нет.
- Примечание: новых зависимостей/HTTP-запросов сверх существующего fetchText нет; source map загружается только same-origin и один раз; сырые секреты не возвращаются из `scanJsSecrets` и не попадают в summary/evidence/report/export; `extractJsEndpoints` не изменялся.

### 2026-12-25 (R6: SAN и детали TLS-сертификатов в разведке)

- Задача: R6 — SAN и детали TLS-сертификатов в разведке.
- Статус: done.
- Изменено: `lib/tls.js` (`parseSubjectAltNames`, `san` в `certificateDetails`, `collectCertSubdomains` с scope/доменным фильтром и лимитом), `web_scanner.js` (запись `scanSummary.certSubdomains` в `checkAllTls` без расширения сетевой поверхности), `lib/report.js` (секция «SAN-кандидаты» с экранированием, обратная совместимость), `tests/tls.test.js`, `tests/report.test.js`, `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/tls.test.js tests/report.test.js` — 55/55; `npm run check` — 369/369, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --check web_scanner.js` — без ошибок.
- Следующий шаг: R7 — JS-OSINT: форматы секретов и `sourceMappingURL`.
- Блокеры: нет.
- Примечание: новых сетевых запросов/зависимостей нет; SAN-имена остаются пассивными кандидатами и не добавляются в `liveHosts`/HTTP/TLS-пробы; wildcard `*.` не разворачивается; внешние домены отбрасываются scope-фильтром.

### 2026-12-25 (R5: устаревшие версии TLS — TLS 1.0/1.1)

- Задача: R5 — устаревшие версии TLS (TLS 1.0/1.1).
- Статус: done.
- Изменено: `lib/tls.js` (`probeWeakProtocols` с независимыми handshake TLSv1/TLSv1.1, инжектируемым `connect`, коротким таймаутом, без HTTP/auth, нормализацией IPv6/порта; `buildTlsFindings` добавляет `tls.weak-protocol:<host>` medium/medium), `web_scanner.js` (`checkAllTls` запускает probe для валидных хостов с ограничением конкурентности, пишет `weakProtocols`, ошибки probe изолированы), `lib/report.js` (weak-протоколы в таблице TLS с экранированием, обратная совместимость), `tests/tls.test.js`, `tests/report.test.js`, `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/tls.test.js tests/report.test.js` — 48/48; `npm run check` — 362/362, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --check web_scanner.js` — без ошибок.
- Следующий шаг: R6 — SAN и детали TLS-сертификатов в разведке.
- Блокеры: нет.
- Примечание: новых зависимостей/HTTP-запросов нет; probe выполняется только для валидных TLS-хостов и только отдельными TLS-handshake без отправки данных; отказ/ошибка/таймаут не дают ложной находки. Пустой результат — эвристика, зависящая от OpenSSL/Node.

### 2026-12-25 (R4: структурированный инвентарь live-хостов из httpx)

- Задача: R4 — структурированный инвентарь live-хостов из httpx.
- Статус: done.
- Изменено: `lib/httpx.js` (новый: `parseHttpxOutput` для JSON Lines и legacy-строк, очистка URL от query/fragment/userinfo, domain-фильтр, дедупликация, `maxHosts`, обрезка строк/tech-массивов), `scanner.js` (`httpx -json`, разбор через `parseHttpxOutput`, `scanSummary.hosts` + обратносовместимый `liveHosts`, fallback на старые строки), `lib/report.js` (условная таблица «Живые хосты» с экранированием URL/status/title/tech/webserver/CDN), `tests/httpx.test.js` (новый), `tests/report.test.js`, `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/httpx.test.js tests/report.test.js` — 43/43; `npm run check` — 354/354, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --check scanner.js` — без ошибок.
- Следующий шаг: R5 — устаревшие версии TLS (TLS 1.0/1.1).
- Блокеры: нет.
- Примечание: новых сетевых запросов/зависимостей нет; query-значения и userinfo не попадают в `hosts`/`liveHosts`; сырые заголовки/тела httpx не сохраняются. При отсутствии `hosts` отчёт выглядит как раньше.

### 2026-12-25 (R3: takeover — CNAME-цепочки, transient-ошибки, fingerprint'ы)

- Задача: R3 — takeover: CNAME-цепочки, transient-ошибки, fingerprint'ы.
- Статус: done.
- Изменено: `lib/takeover.js` (новый: `CLOUD_FINGERPRINTS` с прежними и новыми SaaS-паттернами, `resolveTakeover` с цепочками до 5 шагов/циклом/различением постоянных и временных DNS-ошибок, `buildTakeoverFinding` с прежним id `takeover.<subdomain>` и цепочкой в evidence), `scanner.js` (удалён локальный список и логика, используется `resolveTakeover` с `dns.resolveCname/resolve4/resolve6`, в `dnsAudit.cnames` пишутся `chain`/`reason`), `lib/report.js` (CNAME-таблица показывает и экранирует `chain`/`reason`, старый формат совместим), `tests/takeover.test.js` (новый), `tests/report.test.js`, `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/takeover.test.js tests/report.test.js` — 44/44; `npm run check` — 344/344, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --check scanner.js` — без ошибок.
- Следующий шаг: R4 — структурированный инвентарь live-хостов из httpx.
- Блокеры: нет.
- Примечание: новые DNS-запросы не добавлены (только существующие resolveCname/resolve4/resolve6 в рамках обхода цепочки); takeover-находка по-прежнему требует реального отсутствия цели у провайдера, временные ошибки DNS больше не дают critical.

### 2026-12-25 (R2: CAA, MTA-STS, TLS-RPT в DNS-аудите)

- Задача: R2 — CAA, MTA-STS, TLS-RPT в DNS-аудите.
- Статус: done.
- Изменено: `lib/dns-audit.js` (`evaluateCaa`, `evaluateMtaSts`, `evaluateTlsRpt`, `resolveCaaSafe`; находки `dns.caa.missing`, `dns.mta-sts.missing`, `dns.tls-rpt.missing`), `scanner.js` (`auditTransportDns` после `auditMailDns`: `resolveCaaSafe`, `resolveTxt("_mta-sts.")`/`resolveTxt("_smtp._tls.")`, запись `dnsAudit.caa/mtaSts/tlsRpt`, graceful fallback для `resolveCaa`), `lib/report.js` (условные записи CAA/MTA-STS/TLS-RPT с экранированием), `tests/dns-audit.test.js` (положительные/отрицательные/граничные CAA/MTA-STS/TLS-RPT и `resolveCaaSafe`), `tests/report.test.js` (экранирование и совместимость), `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/dns-audit.test.js tests/report.test.js` — 52/52; `npm run check` — 331/331, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --check scanner.js` — без ошибок.
- Следующий шаг: R3 — takeover: CNAME-цепочки, transient-ошибки, fingerprint'ы.
- Блокеры: нет.
- Примечание: HTTP-запросов к `/.well-known/mta-sts.txt` нет; проверяется только наличие DNS-записей, политика MTA-STS — вручную. Новые поля попадают в summary только при наличии, старые summary рендерятся без изменений.

### 2026-12-25 (R1: SPF/DMARC — лимит DNS-lookup, pct, rua)

- Задача: R1 — SPF/DMARC: лимит DNS-lookup, `pct`, `rua`.
- Статус: done.
- Изменено: `lib/dns-audit.js` (новый: `flattenTxtRecords`, `evaluateSpf`, `evaluateDmarc`, находки `dns.spf.lookup-limit`, `dns.dmarc.pct`, `dns.dmarc.no-rua`, прежние id сохранены), `scanner.js` (`auditMailDns` использует чистые функции, пишет `lookups`/`policy`/`pct`/`rua` в `dnsAudit`, сетевые вызовы `dns.resolveTxt` не менялись), `lib/report.js` (DNS-секция показывает `DNS-lookup`/`policy`/`pct`/`rua` через `escapeHtml`, старые summary совместимы), `tests/dns-audit.test.js` (новый: положительные/отрицательные/граничные случаи SPF/DMARC), `tests/report.test.js` (экранирование и обратная совместимость новых DNS-полей), `README.md`, этот файл, `notes/LEARNING.md`.
- Проверки: `node --test tests/dns-audit.test.js tests/report.test.js` — 42/42; `npm test` — 321/321; `npm run check` — 321/321, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --check scanner.js` — без ошибок.
- Следующий шаг: R2 — CAA, MTA-STS, TLS-RPT в DNS-аудите.
- Блокеры: нет.
- Примечание: DNS-проверки остаются пассивными (только чтение TXT), новых сетевых запросов/зависимостей/CLI-флагов нет; `rua` сохраняется в `summary.json` и экранируется в HTML. `evaluateDmarc` для отсутствующей записи возвращает `policy/pct/rua = null`.

### 2026-12-25 (перепланирование: только разведка R1–R14)

- Задача: пересобрать `AGENT_TASKS_DEEPENING.md` под recon-only очередь по выбору пользователя.
- Статус: done (только документация, код не менялся).
- Изменено: `AGENT_TASKS_DEEPENING.md` (план заменён на R1–R14 только по разведке: DNS/почта, takeover, httpx, TLS/weak-протоколы/SAN, JS-OSINT, API discovery, версии клиентских JS-библиотек, краулер, Nmap, CMS, FFUF, офлайн E2E; исключены проверки, отчёт, фреймворк и Docker-лаборатория; для каждой задачи файлы, причина, изменение, тесты, проверки, документация, коммит, шаблон запуска и DoD); этот файл (ссылка на recon-only план, текущий фокус, ближайшие задачи, запись журнала).
- Проверки: документация; `npm test` и `npm run check` не требовались (код не менялся), `git status` чистый после коммита.
- Следующий шаг: R1 — SPF/DMARC: лимит DNS-lookup, `pct`, `rua`.
- Блокеры: нет.
- Примечание: безопасность не ослаблена, новые зависимости и активные запросы не добавлены; публичные id находок, Finding v2 и CLI-флаги не меняются. Прежний широкий план U1–U14 сохранён в истории git (коммит `dfee9f9`).

### 2026-12-24 (планирование: углубление аспектов U1–U14)

- Задача: аудит аспектов сканера и план углубления по образцу T1b–T7.
- Статус: done (только документация, код не менялся).
- Изменено: `AGENT_TASKS_DEEPENING.md` (новый: 14 задач U1–U14 по аспектам, с файлами, причинами, изменениями, тестами, проверками, коммитами, шаблонами запуска сессий и DoD; включены реальные `ERR_BODY_TOO_LARGE` из `scans/www_a7_ru`/`scans/msc-invest_ru` и оба пункта прежнего бэклога); этот файл (ссылка на план, текущий фокус, ближайшие задачи, запись журнала).
- Проверки: документация; `npm test` и `npm run check` не требовались (код не менялся), `git status` чистый после коммита.
- Следующий шаг: U1 — усечение тела ответа в пассивных проверках.
- Блокеры: нет.
- Примечание: безопасность не ослаблена, новые зависимости и активные запросы не добавлены; публичные id находок, Finding v2 и CLI-флаги не меняются.

### 2026-12-16 (T6: пассивная проверка `auth.login-surface`)

- Задача: T6 — info-находка `auth.login-surface` по данным FFUF/inventory.
- Статус: done.
- Изменено: `lib/checks/index.js` (`runChecks` принимает опциональный `fuzzResults = []`, `createContext` пробрасывает `context.fuzzResults`); `web_scanner.js` (передаёт `fuzzResults: scanSummary.fuzzResults` в `runChecks`); `lib/checks/auth.js` (новая пассивная проверка `LOGIN_SURFACE_CHECK` в `AUTH_CHECKS`: кандидаты из `fuzzResults`/`inventory.urls`, сегмент пути `login|signin|auth|admin` с границами, статус 2xx, исключение `/_next|static|assets|public` и статических расширений, дедупликация pathname, `stableId("checks.auth.login-surface", path)`, severity `info`, evidence только pathname+HTTP-статус+источник без query/токенов, remediation про rate limit/lockout/MFA/CAPTCHA, лимит 20 находок); `tests/checks-auth.test.js` (+5: положительный с query-секретом и дедупликацией, inventory-кандидаты, отрицательные 404/обычные пути/статика, пустые источники и `inventory: null`, FFUF-подобный fixture; `requests === 0`), `tests/checks.test.js` (реестр содержит `auth.login-surface`), `tests/smoke.test.js` (проверка выполняется в полном прогоне), `README.md`; `notes/LEARNING.md`; этот файл. До фикса: `tests/checks-auth.test.js` красный (нет экспорта `LOGIN_SURFACE_CHECK` и `fuzzResults` в `runChecks`).
- Проверки: `node --test tests/checks-auth.test.js` — 16/16; `node --test tests/checks-auth.test.js tests/checks.test.js tests/smoke.test.js` — 27/27; `npm test` и `npm run check` — см. ниже.
- Следующий шаг: активная очередь `AGENT_TASKS.md` (T1b–T7) закрыта; следующие шаги — только по согласованию из «Ближайших задач».
- Блокеры: нет.
- Примечание: проверка полностью пассивна (`context.request` не вызывается), активных запросов не добавлено; расширение источника данных для `/_next/image` из FFUF (T4) не выполнялось.

### 2026-12-16 (T2: дедупликация HSTS/CSP/XFO — headers vs checks)

- Задача: T2 — объединить дублирующиеся находки `header.*` (`headers`) и `checks.*` для HSTS/CSP/XFO.
- Статус: done.
- Изменено: `lib/diff.js` (`FINDING_ID_ALIASES`/`canonicalFindingId`: `header.strict-transport-security` ↔ `checks.hsts.missing`, `header.content-security-policy` ↔ `checks.csp.missing`, `header.x-frame-options` ↔ `checks.clickjacking.missing`; `findingKey` канонизирует id только для сравнения); `lib/export/baseline.js` (`canonicalBaselineKey` для строковых `key` в `filterKnownFindings`, чтобы старые baseline с `header.*` давали `open`/known, а не `new`/`fixed`); `lib/findings.js` (`mergeHeaderCheckFindings`: удаляет старую `header.*` из `summary.findings`, объединяет её evidence/теги/references в соответствующую `checks.*` находку и синхронизирует `checksResult.results[].findings`; без канонической находки старая остаётся); `web_scanner.js` (находки проверок добавляются в `summary.findings` до сведения, сведение вызывается после `runSecurityChecks`, до записи `checks.json` и до `compareWithPreviousRun()`); `tests/findings.test.js` (+2: merge с хостами/CSP/HSTS/clickjacking и сохранение `header.*` при отсутствии канонической находки), `tests/checks-passive.test.js` (+2: конвейер `headers.*`+`checks.*` — по одной находке и согласованный `checks.json`; без `headers.hsts` старая остаётся), `tests/report.test.js` (+1: честные счётчики executive summary и 3 карточки), `tests/diff.test.js` (+2: алиасы в `findingKey`/`compareFindings`/baseline; старые находки без новых полей не ломают diff/baseline), `tests/export.test.js` (+2: старый baseline с `header.*` → `open`/known, `writeExports` не блокирует), `tests/smoke.test.js` (проверка сведения в полном прогоне: `checks.csp.missing` с хостами, согласованный `checks.json`, остающаяся `header.strict-transport-security` на HTTP); `README.md`; `notes/LEARNING.md`; этот файл. До фикса: 6 тестовых файлов/проверок красные (нет экспортов, алиасов и канонизации baseline).
- Проверки: `node --test tests/findings.test.js tests/checks-passive.test.js tests/report.test.js tests/diff.test.js tests/export.test.js` — 67/67; `node --test tests/smoke.test.js` — 2/2; `npm test` — 295/295; `npm run check` — см. ниже.
- Следующий шаг: T6 — пассивная проверка `auth.login-surface` по данным FFUF/inventory.
- Блокеры: нет.
- Примечание: id находок в выводе не переименовываются; старые `header.*` остаются, если проверка `headers.*` не запускалась/не дала находку (включая HTTP для HSTS). `lib/checks/headers.js` и `Finding v2` не менялись, активных запросов не добавлено.

### 2026-12-16 (T7: robots.txt Disallow в HTML-отчёте)

- Задача: T7 — robots.txt Disallow в HTML-отчёте.
- Статус: done.
- Изменено: `lib/report.js` (секция краулера: блок «robots.txt: запрещённые пути (Disallow)» со списком `crawl.robots.disallow` через `escapeHtml`, фильтр пустых/trim, лимит 50, пояснение про чувствительные пути и ручную проверку; при пустом/отсутствующем robots блок не рендерится; находки и счётчики не меняются); `tests/report.test.js` (+3: 5 путей + пояснение + нулевые счётчики/«Находок не обнаружено», экранирование HTML-инъекции, пустой/отсутствующий robots и пустой `disallow`; до фикса 2 теста красные); `README.md` (раздел HTML-отчёта); `notes/LEARNING.md`; этот файл. `lib/crawl.js` и `tests/crawl.test.js` не менялись — `robots.disallow` уже собирался корректно.
- Проверки: `node --test tests/report.test.js` — 26/26; `npm test` — 286/286; `npm run check` — см. ниже.
- Следующий шаг: T2 — дедупликация HSTS/CSP/XFO (headers vs checks).
- Блокеры: нет.
- Примечание: Disallow-пути — info-контекст отчёта, не находка: `findings.json`, diff, baseline, SARIF, `checks.json` и severity-счётчики не затронуты; запросы к путям не выполняются.

### 2026-12-16 (T4: `/_next/*` не upload-endpoint, info `next.image-optimizer`)

- Задача: T4 — `/_next/*` не upload-endpoint; info про image optimizer.
- Статус: done.
- Изменено: `lib/checks/upload.js` (`NEXT_INTERNAL_PATH`/`NEXT_IMAGE_PATH`: `/_next/image`, `/_next/static`, `/_next/data` и вложенные исключены из `UPLOAD_PATH`-цикла до проверки; `nextImageOptimizerFinding`: одна info-находка `next.image-optimizer` при `/_next/image` со статусом 2xx в `inventory.urls`, evidence/request только pathname + статус без query и внешних URL, рекомендация про `images.remotePatterns` с пометкой «SSRF не подтверждён» и отклонением внешних URL при пустом конфиге); `tests/checks-upload-race.test.js` (+3: положительный, отрицательный `/static`/`/data`, граничные 404/`status:null`/пустой inventory/утечка query; до фикса 3 теста красные); `README.md` (раздел ограничений upload); `notes/LEARNING.md`; этот файл.
- Проверки: `node --test tests/checks-upload-race.test.js` — 11/11; `npm test` — 283/283; `npm run check` — см. ниже.
- Следующий шаг: T7 — robots.txt Disallow в HTML-отчёте.
- Блокеры: нет.
- Примечание: запросов не добавлено, `upload.probe`/safe mode не менялись; FFUF-результаты в `inventory.urls` не попадают (если `/_next/image` найден только FFUF, info-находки не будет — расширение источника данных отдельным согласованием); id находки фиксированный `next.image-optimizer`. `NEXT_INTERNAL_PATH` исключает всё пространство `/_next/`.

### 2026-12-16 (T3: CVSS без оценки — скрыть бейдж)

- Задача: T3 — CVSS: скрыть бейдж при `cvss == null` или пустом значении.
- Статус: done.
- Изменено: `lib/report.js` (`cvssInfo`: до `Number(...)` возвращает `null` для `null`/`undefined` и строки только из пробелов; явный `0` остаётся валидным; вне диапазона/нечисловые — как раньше); `tests/report.test.js` (+4: `cvss: 7.5` → `CVSS 7.5 (High)`, явный `0` → `CVSS 0.0 (None)`, нет бейджа при `null`/`undefined`/`""`/`"   "`/отсутствии поля, нет `CVSS 0.0` в главных рисках смешанного отчёта; до фикса 2 теста красные); `README.md` (бейдж CVSS только при наличии явной оценки); `notes/LEARNING.md`; этот файл.
- Проверки: `node --test tests/report.test.js` — 23/23; `npm test` — 280/280; `npm run check` — см. ниже.
- Следующий шаг: T4 — `/_next/*` не upload-endpoint; info про `next.image-optimizer`.
- Блокеры: нет.
- Примечание: `lib/finding.js` не менялся (нормализация `null` уже корректна); «базовые» CVSS по категориям `dns`/`headers`/`checks` намеренно не подставляются; Finding v2, JSON/SARIF, diff и baseline не затронуты.

### 2026-12-15 (изоляция каталогов run_* при standalone web_scanner)

- Задача: `web_scanner.js` при standalone-запуске переиспользовал последний `run_*` и перезаписывал прошлый прогон; нужно создавать новый каталог, сохранив общий каталог для этапов `run.sh`.
- Статус: done.
- Изменено: `lib/diff.js` (`resolveRunDir`: явный валидный `AUTOSEC_RUN_ID` из 14 цифр переиспользует общий каталог, иначе создаёт новый уникальный `run_*`, при занятой метке времени сдвигает её на секунду); `scanner.js` и `web_scanner.js` используют `resolveRunDir` вместо ручного timestamp/поиска последнего каталога; `run.sh` экспортирует единый `AUTOSEC_RUN_ID` на оба этапа; `tests/diff.test.js` (+3: новый каталог без перезаписи, переиспользование по `AUTOSEC_RUN_ID`, некорректный/пустой/отсутствующий идентификатор и занятая метка); `tests/smoke.test.js` (smoke ожидает новый каталог и сохранность прошлого; +1 интеграционный тест переиспользования `AUTOSEC_RUN_ID` с сохранением данных scanner.js); `tests/lab/e2e-runner.js` (очистка `AUTOSEC_RUN_ID` в изолированном окружении сценариев); `README.md`, `notes/LEARNING.md`, этот файл.
- Проверки: `npm run check` — 276/276 тестов, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --test tests/diff.test.js` — 10/10; `node --test tests/smoke.test.js` — 2/2; `node --test tests/lab/e2e.test.js` — 5/5 (офлайн-фикстура).
- Следующий шаг: при необходимости — следующий пункт «Ближайших задач».
- Блокеры: нет.
- Примечание: `AUTOSEC_RUN_ID` — служебная переменная пайплайна, не CLI-флаг; значения не из 14 цифр игнорируются, поэтому path traversal через неё невозможен. Ручной запуск `scanner.js` и `web_scanner.js` по отдельности теперь создаёт два разных прогона; для общего каталога используется `run.sh`.

### 2026-12-15 (auth по plain HTTP: запрет по умолчанию + opt-in)

- Задача: запретить передачу учётных данных по plain HTTP по умолчанию (включая redirect https→http и ffuf), оставив явный opt-in для доверенных локальных стендов.
- Статус: done.
- Изменено: `lib/auth.js` (`allowInsecureHttp` в нормализации профилей и merge; `authAllowedForUrl` — единая политика strict TLS/lenient/HTTP opt-in; `buildFfufAuthArgs` учитывает URL и opt-in); `lib/http.js` (`headersFor` проверяет протокол на каждом hop через `authAllowedForUrl`, профили несут `allowInsecureHttp`, новый параметр клиента `allowInsecureHttp`); `lib/config.js` / `config.json` (`auth.allowInsecureHttp`, флаг `--insecure-auth-http`, usage); `web_scanner.js` (`HTTP_AUTH_BLOCKED` — ошибка до сетевых запросов, если HTTP-цель и есть auth-профили без opt-in; предупреждение при включённом opt-in; ffuf получает URL и opt-in; профили прокидывают `allowInsecureHttp`); `tests/http.test.js` (+2 чистых/поведенческих теста, существующие HTTP-auth тесты получили явный opt-in), `tests/auth.test.js` (+1, проверки `allowInsecureHttp` и ffuf), `tests/config.test.js` (+1), `tests/auth-roles.test.js` (+1 тест блокировки без запросов, флаг для ролевого прогона), `tests/smoke.test.js` (флаг для локального HTTP-стенда), `tests/lab/e2e-runner.js` (auto-opt-in только для loopback HTTP DVWA), `README.md`, `lab/README.md`, этот файл.
- Проверки: см. `npm run check` ниже; `node --test tests/http.test.js tests/auth.test.js tests/config.test.js` — 57/57; `node --test tests/auth-roles.test.js` — 2/2; `node --test tests/smoke.test.js` — OK; `node --test tests/lab/e2e.test.js tests/lab.test.js` — 11/11.
- Следующий шаг: при необходимости — следующий пункт «Ближайших задач».
- Блокеры: нет.
- Примечание: opt-in действует и на редиректы: без него auth-заголовки не добавляются на HTTP-hop, с `--insecure-auth-http`/`auth.allowInsecureHttp` — добавляются и на HTTP-переходы. `test`-стенды и Docker-лаборатория по-прежнему работают по HTTP, но передают opt-in явно; production-цели по HTTPS используют strict TLS как раньше.

### 2026-12-15 (redaction JS-OSINT)

- Задача: маскировать секреты JS-OSINT в `summary.json`, `findings.json` и HTML-отчёте (пункт 2 бэклога аудита).
- Статус: done.
- Изменено: `lib/evidence.js` (`REDACTED_TELEGRAM`, `TELEGRAM_TOKEN_PATTERN`; `redactQuotedPairs` маскирует `key: "value"`/`"key": "value"`/фрагменты без открывающей кавычки; `redactStrongColonPairs` для `secret: '...'`; `BEARER_PATTERN` больше не принимает `token = "..."` за схему авторизации и не оставляет значение открытым); `web_scanner.js` (`scanJsContent` сохраняет только `key: [redacted]`/`[redacted-telegram-token]`, URL скрипта маскируется через `redactUrl`, evidence/id находок используют безопасный URL); `lib/report.js` (защита на границе рендера: `matches` проходят `redactText`, `script` — `redactUrl`); `tests/evidence.test.js` (+1 тест), `tests/report.test.js` (+1 тест), `tests/smoke.test.js` (в `/app.js` добавлены ключ и Telegram-токен; проверяется отсутствие значений в `summary.json`, `findings.json`, `report.html` и наличие замаскированных записей); `README.md`, этот файл.
- Проверки: `npm run check` — 268/268 тестов, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `node --test tests/smoke.test.js` — OK.
- Следующий шаг: при необходимости — следующий пункт «Ближайших задач» (требует решения по политике auth-over-HTTP или отдельного согласования).
- Блокеры: нет.
- Примечание: API-пути (`/api/v1/...`) не считаются секретами и остаются в `jsSecrets`; маскируются только ключи/токены и чувствительные query-параметры URL. Legacy-сводки (со старыми незамаскированными значениями) тоже безопасны при рендере HTML.

### 2026-12-15 (финальный аудит)

- Задача: финальный аудит проекта и актуализация документации.
- Статус: done.
- Изменено: `run.sh` (проброс exit-кода `web_scanner.js` — предупреждение + `exit "$WEB_STATUS"`, корректная строка usage); `lib/auth.js` (`buildFfufAuthArgs`: `-k` только в lenient-режиме, strict TLS при auth-данных, как в HTTP-клиенте); `web_scanner.js` (ffuf использует `buildFfufAuthArgs(ACTIVE_AUTH, { tlsMode: AUTH_TLS_MODE })`, предупреждение при передаче auth по plain HTTP); `lib/config.js` (`--max-hosts` в usage — apex/поддомены для заголовков, TLS и ролей); `tests/auth.test.js` (+1 тест на `buildFfufAuthArgs`); `README.md` (Node >=18.13, `config.local.json` только через `--config`, дерево `lib/` с `finding.js`/`scope.js`/`http.js` и C2.1–C2.7, полный пример конфига с `checks.ssrf`/`notify`, состав `npm run check`, лимит `maxLiveHosts` = 25 целей всего включая apex, `artifacts.json` с `summary`, npm-скрипты `start`/`scan`/`web`, профили лаборатории `core`/`full` и Compose `crapi`, существующий путь `--config`, автономный HTML-отчёт вместо «интерактивного», предупреждение об auth по HTTP); `PENTEST_ROADMAP.md` (F0.1–F0.4, D1.1 → `done`, очередь закрыта, порядок сессий дополнен fallback на «Ближайшие задачи»); этот файл (266 тестов, статус, бэклог аудита).
- Проверки: `npm run check` — 266/266 тестов, синтаксис, `bash -n`, `npm audit` 0 уязвимостей; `npm run demo:ci` — чистый прогон exit 0 (4 артефакта), blocking-прогон exit 1 (CORS high) + webhook; `run.sh` с подменённым `web_scanner.js` (exit 1) возвращает 1.
- Следующий шаг: очередь закрыта; при необходимости — задачи из «Ближайших задач» (бэклог аудита).
- Блокеры: нет.
- Примечание: аудит охватил `npm run check`/`demo:ci`, CLI ↔ README, состав артефактов, `.gitignore`, секреты, изоляцию тестов (loopback, без внешних запросов). Остаточные наблюдения вынесены в «Ближайшие задачи»; поведение strict/lenient TLS и auth-over-HTTP намеренно не менялось для HTTP-целей (только предупреждение), чтобы не сломать локальные стенды и существующие контракты.

### 2026-12-14 (L4.2)

- Задача: L4.2 — E2E-сценарии.
- Статус: done.
- Изменено: `lab/e2e-scenarios.json` (новый: 4 сценария — Juice Shop passive, HTTPS/HSTS, DVWA reflected XSS, DVWA error SQLi; только loopback, ожидания по префиксу id и severity), `tests/lab/e2e-runner.js` (новый: smoke-ожидание стенда, DVWA login + `Create/Reset Database` fallback + `security=low`, запуск `web_scanner.js` в изолированном каталоге, проверка `checks.json`/`summary.findings`, CLI `--profile/--scenario/--keep/--json/--list`), `tests/lab/fixture-server.js` (новый: офлайн-фикстура с CSP/cookie/XSS/SQLi), `tests/lab/e2e.test.js` (новый: 5 тестов, включая полный прогон сканера без Docker), `package.json` (`lab:e2e`, `node --check`), `lab/README.md`, `README.md`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 265/265; `npm run lab:e2e` — 4/4 (Juice Shop: `checks.csp.missing` + `checks.security-txt`; HTTPS: `checks.hsts.missing`; DVWA: `checks.xss.*`, `checks.sqli.error.*`; у каждого сценария созданы summary/checks/findings/SARIF/report/artifacts); `npm run check` — OK, `npm audit` 0 vulnerabilities; `node --check tests/lab/e2e-runner.js` — OK.
- Следующий шаг: финальный аудит проекта.
- Блокеры: нет.
- Примечание: live-сценарии требуют поднятого `npm run lab:up`, но `npm test` остаётся зелёным без Docker — офлайн-фикстура проверяет тот же конвейер (CSP, cookie-флаги, XSS, SQLi, экспорт). `--active` выполняется только на loopback; nmap отключён, `api`/`inventory` выключены там, где не нужны; подготовка DVWA идемпотентна и не зависит от ручного `/setup.php`.

### 2026-12-13 (L4.1)

- Задача: L4.1 — Docker-лаборатория.
- Статус: done.
- Изменено: `lab/docker-compose.yml` (новый: Juice Shop v20.5.0, DVWA + MariaDB, Caddy HTTPS, профиль `crapi` с OWASP crAPI 1.1.6-rc8 и MailHog; pinned-версии, loopback-порты, healthcheck'и, отдельные сети), `lab/Caddyfile` (новый: локальный HTTPS с `tls internal`), `lab/lab-manifest.json` (новый: endpoints/маркеры/версии/параметры скана), `lab/README.md` (новый: запуск, настройка DVWA/crAPI, примеры `SCAN_BASE_URL`, безопасность, troubleshooting), `scripts/lab-smoke.js` (новый: параллельный health-check, профили, `--json`, self-signed HTTPS только для лаборатории), `tests/lab.test.js` (новый: 6 тестов), `package.json` (`lab:up`, `lab:up:full`, `lab:down`, `lab:smoke`, `node --check` для smoke), `README.md`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 260/260; `npm run lab:smoke` — core 3/3; `npm run lab:smoke -- --profile full` — 5/5 (crAPI и MailHog); `docker compose -f lab/docker-compose.yml config --quiet` — OK; `SCAN_BASE_URL=https://127.0.0.1:8443 node web_scanner.js juice.local ...` — отчёт создан; `node --check scripts/lab-smoke.js` — OK; `npm run check` — см. ниже.
- Следующий шаг: **L4.2 — E2E-сценарии**.
- Блокеры: нет.
- Примечание: лаборатория проверена реальным `docker compose up` (Docker Desktop 29.2.0): core и профиль `crapi` поднялись, все healthcheck'и зелёные, smoke прошёл. Во время прогона исправлены три runtime-проблемы: healthcheck Juice Shop вызывает `/nodejs/bin/node` (node нет в PATH образа), Caddy получает `default_sni 127.0.0.1` для клиентов без SNI (иначе TLS alert 80), crAPI identity требует `SMTP_*`, а crapi-web — `CHATBOT_SERVICE` (иначе nginx не стартует). Порты публикует только Caddy; приложения в `internal`-сетях без egress, что проверено DNS-запросом из контейнера. `lab:smoke` делает только GET и не запускает проверки; E2E-прогоны с findings — в L4.2. После проверки контейнеры остановлены; для повторного запуска — `npm run lab:up`.

### 2026-12-13 (R3.4)

- Задача: R3.4 — CI-артефакты и уведомления.
- Статус: done.
- Изменено: `lib/export/artifacts.js` (новый: `buildArtifactManifest`/`writeArtifactManifest`, относительные пути, размер, SHA-256, status/blocking/counts/retest), `lib/notify.js` (новый: `buildNotificationPayload`, `formatNotificationText`, `resolveNotifySettings`, `sendWebhook`, `sendTelegram`, `sendNotifications`, `notifyRun`, `normalizeNotifyConfig`; policy `blocking`/`always`, env `AUTOSEC_*`, redaction и запрет редиректов), `lib/config.js` / `config.json` (`notify`, флаги `--notify`/`--notify-policy`), `web_scanner.js` и `scanner.js` (манифест артефактов, уведомления, exit 1 на blocking), `.github/workflows/ci.yml` (job `artifacts` + upload-artifact), `scripts/ci-demo.js` (новый), `package.json` (`demo:ci`), `tests/artifacts.test.js` (новый), `tests/notify.test.js` (новый), `tests/config.test.js` (+1), `.gitignore`, `README.md`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 254/254; `npm run demo:ci` — чистый прогон exit 0 (4 файла), blocked-прогон exit 1 (CORS high + 1 webhook); `npm run check` — см. ниже.
- Следующий шаг: **L4.1 — Docker-лаборатория**.
- Блокеры: нет.
- Примечание: `artifacts.json` не содержит абсолютных путей и не ссылается на файлы вне каталога прогона. Уведомления по умолчанию выключены; для включения нужен явный `notify.enabled`/`AUTOSEC_NOTIFY=1` и хотя бы один канал. Payload не содержит evidence/request/response, а webhook-редиректы запрещены; ошибки доставки логируются без URL и токенов. В CI job `artifacts` не использует внешнюю сеть и не отправляет настоящие Telegram-сообщения.

### 2026-12-12 (R3.3)

- Задача: R3.3 — Retest и baseline.
- Статус: done.
- Изменено: `lib/diff.js` (`compareWithBaseline`, статусы `new`/`open`/`regressed`/`fixed`, учёт `count` и метаданных baseline), `lib/export/baseline.js` (`compareBaseline`, `readBaselineDocument`), `lib/export/index.js` (retest возвращается и передаётся в JSON/SARIF, блокировка по новым и регрессировавшим critical/high), `lib/export/json.js`/`lib/export/sarif.js` (блок `retest`), `lib/report.js` (раздел «Ретест по baseline», бейдж «Регрессия», baseline-счётчики в executive summary), `web_scanner.js` (retest в `summary.json` и лог), `tests/diff.test.js` (+3), `tests/export.test.js` (+1), `tests/report.test.js` (+1), `README.md`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 242/242; `npm run check` — см. ниже.
- Следующий шаг: **R3.4 — CI-артефакты и уведомления**.
- Блокеры: нет.
- Примечание: ретест по baseline имеет приоритет над diff прошлого прогона в карточках находок. `open` — известная находка без роста критичности, `regressed` — критичность выросла относительно любой записи baseline с тем же id, `fixed` — запись baseline исчезла из текущего прогона. В экспорт при наличии baseline попадают только `new` + `regressed`; `summary.json` и HTML содержат полный список. Метаданные baseline (`generatedAt`, `domain`, `version`) сохраняются для отчёта.

### 2026-12-12 (R3.2)

- Задача: R3.2 — Report v2.
- Статус: done.
- Изменено: `lib/report.js` (executive summary, overall risk, бизнес-влияние, CVSS-рейтинг, reproduction, retest-статусы, ссылки и стили), `tests/report.test.js` (+7 тестов), `README.md`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 237/237; `npm run check` — без ошибок; `npm audit` — 0 уязвимостей.
- Следующий шаг: **R3.3 — Retest и baseline**.
- Блокеры: нет.
- Примечание: отчёт остаётся автономным (без CDN/JS). Executive summary считает общий риск по худшей находке и показывает первые 5 рисков и действий. Per-finding retest выводится из `summary.diff`: `Новая` (added), `Открыта` (persisting), `Исправлена` (fixed, в блоке diff), без diff — `Нет сравнения`. `reproduction` поддержан как необязательное поле и вместе с PoC/request/evidence проходит redaction и HTML-экранирование; ссылки рендерятся только для `http(s)://`, `javascript:` остаётся текстом.

### 2026-12-12 (R3.1)

- Задача: R3.1 — evidence и redaction.
- Статус: done.
- Изменено: `lib/evidence.js` (новый: `redactText`, `redactUrl`, `redactFinding`, `sanitizeHeaders`, `createEvidenceCollector`, `normalizeEvidenceEntry`, `normalizePoc`, `normalizeScreenshots`), `lib/finding.js` (`poc`/`screenshots`, redaction evidence/request/response, валидация), `lib/checks/index.js` (коллектор и `sanitizeHeaders` из `lib/evidence.js`), `lib/report.js` (блок «Доказательства», redaction на границе рендера, CSS), `tests/evidence.test.js` (новый), `tests/finding.test.js`, `tests/fixtures/export/findings.json`, `README.md`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 230/230; `npm run check` — без ошибок; `npm audit` — 0 уязвимостей.
- Следующий шаг: **R3.2 — Report v2**.
- Блокеры: нет.
- Примечание: redaction применяется дважды — при нормализации находки и при рендере отчёта/фильтрации diff, поэтому старые/сырые находки тоже не показывают секреты. В свободном тексте намеренно не маскируются `sid:`/`session:` (это диагностика cookie-флагов), но значения query-параметров `sid`/`session` и заголовки `Cookie`/`Set-Cookie` скрываются. Скриншоты принимаются только как PNG/JPEG/WebP/GIF в base64/data-URI; SVG и превышение лимита отбрасываются. Поля `poc`/`screenshots` добавлены в Finding v2 и JSON-экспорт.

### 2026-12-11 (C2.7)

- Задача: C2.7 — зависимости и CVE.
- Статус: done.
- Изменено: `lib/checks/cve.js` (новый: `cve.inventory`, `cve.nuclei`, `buildNucleiArgs`, `parseNucleiOutput`), `lib/checks/index.js` (`DEFAULT_CHECKS.cve`, регистрация проверок, per-check `timeoutMs`, `options.cve`), `lib/config.js` / `config.json` (валидация `checks.cve`), `lib/inventory.js` (в evidence advisories/npm добавлены версия и источник), `web_scanner.js` (CVE-находки создаёт `cve.inventory`, этап инвентаря больше не дублирует их при включённых проверках; `options.cve` в реестре), `tests/checks-cve.test.js` (новый), `tests/checks.test.js` (per-check timeout и регистрация), `tests/config.test.js`, `tests/inventory.test.js`, `tests/smoke.test.js`, `README.md`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 220/220; `npm run check` — без ошибок; `npm audit` — 0 уязвимостей.
- Следующий шаг: **R3.1 — evidence и redaction**.
- Блокеры: нет.
- Примечание: `cve.inventory` пассивная и работает только по единому `inventory.json`; CVE появляются только при точном совпадении версии/диапазона с офлайн-кэшем OSV/NVD (`--advisories`) или из `npm audit` (`--project`), поэтому без данных кэша ложных CVE нет. `cve.nuclei` выключена по умолчанию и требует `--active` + `checks.cve.nuclei=true`; запускает nuclei только с `-tags cve`, `-exclude-tags intrusive,bruteforce,fuzz,dos`, `-no-interactsh`, ограниченными rate/concurrency/timeout и не сохраняет тела запросов/ответов. Срабатывания nuclei считаются кандидатами на ручное подтверждение. В CI активный nuclei не включается.

### 2026-12-11 (C2.6)

- Задача: C2.6 — загрузка файлов и race conditions.
- Статус: done.
- Изменено: `lib/checks/upload.js` (новый: `upload.surface`, `createUploadProbeCheck`/`upload.probe`, `buildUploadBody`), `lib/checks/race.js` (новый: `createRaceSurfaceCheck`/`race.surface`), `lib/checks/index.js` (`DEFAULT_CHECKS.upload`/`race`, регистрация проверок, `options.upload`/`options.race`), `lib/config.js` / `config.json` (валидация `checks.upload` и `checks.race`), `web_scanner.js` (write-клиент при `auth.defaultCreds` **или** `upload.probe`), `tests/checks-upload-race.test.js` (новый), `tests/checks.test.js`, `tests/config.test.js`, `tests/smoke.test.js` (upload- и coupon-формы на стенде), `README.md`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 209/209; `npm run check` — без ошибок; `npm audit` — 0 уязвимостей.
- Следующий шаг: **C2.7 — зависимости и CVE**.
- Блокеры: нет.
- Примечание: `upload.surface` и `race.surface` пассивные и не делают запросов. `upload.probe` выключен по умолчанию и требует `--active` + `checks.upload.probe=true`; загружает только `autosec-<token>.txt` с `text/plain` и безопасным текстом, не пытается загрузить исполняемые форматы и не удаляет файл — в находке явное предупреждение о ручной очистке. Гонки автоматически не тестируются: параллельные state-changing запросы меняют состояние, поэтому `race.surface` даёт info-находку с чек-листом (идемпотентность, транзакции/блокировки, unique-constraints, rate limit). Для smoke-стенда добавлены `/upload` и `/coupon/redeem` формы; активный probe в CI не включается.

### 2026-12-10 (C2.5)

- Задача: C2.5 — аутентификация и сессии.
- Статус: done.
- Изменено: `lib/checks/auth.js` (новый: `auth.jwt`, `auth.session`, `createDefaultCredsCheck`/`auth.default-creds`, `decodeJwt`, `jwtIssues`, `normalizeCredentialList`), `lib/checks/index.js` (`DEFAULT_CHECKS.auth`, регистрация проверок, `writeClient` + `context.requestWrite`, `options.auth` в реестре), `lib/checks/helpers.js` (`isSessionCookieName`, `domainValue` в `parseSetCookies`), `lib/checks/cookies.js` (общий `isSessionCookieName`), `lib/config.js` / `config.json` (`checks.auth` и валидация credentials), `web_scanner.js` (отдельный POST-клиент только при `defaultCreds`, `writeClient` в `runChecks`), `tests/checks-auth.test.js` (новый), `tests/checks.test.js`, `tests/config.test.js`, `tests/smoke.test.js` (JWT-cookie и auth-проверки на стенде), `README.md`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 201/201; `node --check` — без ошибок.
- Следующий шаг: **C2.6 — загрузка файлов и race conditions**.
- Блокеры: нет.
- Примечание: `auth.jwt` и `auth.session` пассивные и делают только GET; токены/cookie-значения в evidence не попадают. `auth.default-creds` выключена по умолчанию и требует одновременно `--active` и `checks.auth.defaultCreds=true`; пары задаются вручную, встроенных паролей нет. Для неё `web_scanner.js` создаёт отдельный клиент, которому разрешён только `POST`, с общим scope/rate limit; число попыток ограничено `maxAttempts`, между ними пауза `delayMs`. Session fixation/logout/MFA автоматически не проверяются — в отчёт добавляется info-находка с ручным чек-листом. Cookie-флаги остаются за `cookies.flags`.

### 2026-12-10 (C2.4)

- Задача: C2.4 — контроль доступа.
- Статус: done.
- Изменено: `lib/checks/access-control.js` (новый: `access.forced-browsing`, `access.idor`, `access.methods`, `access.mass-assignment`), `lib/checks/index.js` (регистрация, `normalizeProfiles`, `profiles` в контексте и `runChecks`), `web_scanner.js` (передача профилей с флагом authenticated), `tests/checks-access-control.test.js` (новый), `tests/checks.test.js`, `tests/smoke.test.js`, `README.md`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 190/190; `node --check` — без ошибок.
- Следующий шаг: **C2.5 — аутентификация и сессии**.
- Блокеры: нет.
- Примечание: сетевые проверки активные (`--active`), но безопасные — только GET и OPTIONS; POST/PUT/PATCH/DELETE не отправляются. Forced browsing работает только при наличии неаутентифицированного профиля (`guest: {}`), иначе пропускается с заметкой. IDOR не доказывает принадлежность объекта: он ищет инверсию (гость получает 2xx, авторизованный — 401/403) и складывает различия ролей в info-находки роль-матрицы; содержимое ответов в evidence не попадает. Method surface сообщает о TRACE/TRACK и методах, которых не было в inventory, как о поверхности для ручной проверки. Mass assignment — пассивная эвристика по именам полей, без запросов.

### 2026-12-10 (C2.3c)

- Задача: C2.3c — path traversal/LFI и SSRF (safe mode).
- Статус: done.
- Изменено: `lib/checks/lfi.js` (новый: `lfi.traversal`, traversal-payload'ы, сигнатуры `/etc/passwd`/`win.ini`/`boot.ini`, baseline, подтверждение, лимиты), `lib/checks/ssrf.js` (новый: `ssrf.oob`, локальный OOB-listener, уникальный токен, подтверждение по фактическому callback, `createSsrfCheck`), `lib/checks/index.js` (регистрация проверок, `DEFAULT_CHECKS.ssrf`, опции реестра), `lib/config.js` / `config.json` (`checks.ssrf` и валидация), `web_scanner.js` (передача `checks.ssrf` в реестр), `tests/checks-lfi-ssrf.test.js` (новый), `tests/checks.test.js`, `tests/config.test.js`, `tests/smoke.test.js` (`/download` и `/fetch` на стенде, реальный callback), `README.md`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 181/181; `node --check` — без ошибок.
- Следующий шаг: **C2.4 — контроль доступа**.
- Блокеры: нет.
- Примечание: LFI ограничен query-параметрами (путь/JSON/заголовки не проверяются), делает до 3 кандидатов × 4 payload'а + baseline/подтверждение и требует сигнатуру известного файла. SSRF по умолчанию слушает loopback и не создаёт исходящих запросов к внешним хостам; для удалённой цели нужен явный `checks.ssrf.callbackBase`/`listenHost`. Callback-запрос выполняет сама цель, сканер лишь принимает его на свой listener и отвечает `204`; находка создаётся только при реальном входящем обращении, отражение URL в ответе не считается SSRF. Внешний `callbackBase` делает listener доступным из сети — это осознанный opt-in.

### 2026-12-09 (C2.3b)

- Задача: C2.3b — error/time-based SQLi (safe mode).
- Статус: done.
- Изменено: `lib/checks/sqli.js` (новый: `sqli.error`, `sqli.time`, сигнатуры SQL-ошибок, baseline, подтверждение, тайминги, лимиты), `lib/checks/helpers.js` (`collectQueryCandidates`, `withQueryValue`), `lib/checks/xss.js` (переведён на общий сбор кандидатов), `lib/checks/index.js` (регистрация проверок), `tests/checks-sqli.test.js` (новый), `tests/checks.test.js`, `tests/smoke.test.js`, `README.md`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 174/174; `node --check` — без ошибок.
- Следующий шаг: **C2.3c — path traversal/LFI и SSRF**.
- Блокеры: нет.
- Примечание: обе проверки активные (`active:true`) и без `--active` пропускаются. Используются только GET-запросы в scope. Error-based требует появления сигнатуры SQL-ошибки, которой не было в baseline, и подтверждает её повторным запросом; time-based использует SLEEP(2)/pg_sleep(2)/WAITFOR, сравнивает с baseline и требует повторного подтверждения задержки ≥1 с. Максимум 4 кандидата для error-based и 2 для time-based; time-based может добавить несколько секунд к скану. POST/JSON-параметры, заголовки и слепые boolean-based сценарии не проверяются.

### 2026-12-09 (C2.3a)

- Задача: C2.3a — reflected XSS (safe mode).
- Статус: done.
- Изменено: `lib/checks/xss.js` (новый: сбор query-параметров из инвентаря, уникальный payload, подтверждение неэкранированного отражения в HTML, лимиты), `lib/checks/index.js` (регистрация `xss.reflected`), `tests/checks-injection.test.js` (новый), `tests/checks-passive.test.js`, `tests/checks.test.js`, `tests/smoke.test.js` (стенд `/echo` + `--active`), `README.md`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 169/169; `node --check` — без ошибок.
- Следующий шаг: **C2.3b — error/time-based SQLi**.
- Блокеры: нет.
- Примечание: `xss.reflected` — активная (`active:true`) и по умолчанию пропускается без `--active`. Отправляются только `GET`-запросы в scope; payload содержит `</script><svg/onload=alert(1)>` и уникальный маркер. Находка создаётся только при точном вхождении payload в HTML-тело (экранированный вывод не считается XSS). POST/JSON-параметры и заголовки пока не проверяются; для полноты нужен ручной/браузерный этап.

### 2026-12-09 (C2.2)

- Задача: C2.2 — пассивные клиентские проверки.
- Статус: done.
- Изменено: `lib/checks/headers.js` (CSP/HSTS/clickjacking), `lib/checks/cors.js` (CORS), `lib/checks/cookies.js` (cookie flags), `lib/checks/redirects.js` (open redirect), `lib/checks/csrf.js` (CSRF-токены), `lib/checks/helpers.js` (общие помощники), `lib/checks/index.js` (регистрация проверок в реестре по умолчанию), `lib/http.js` (`followRedirects:false`), `tests/checks-passive.test.js` (новый), `tests/checks.test.js`, `tests/http.test.js`, `tests/smoke.test.js`, `README.md`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 164/164; `node --check` — без ошибок.
- Следующий шаг: **C2.3 — инъекции (safe mode)**.
- Блокеры: нет.
- Примечание: все новые проверки пассивные (`active:false`). CSP/HSTS/clickjacking частично пересекаются со старым этапом `headers` — новые проверки дают более точную диагностику (слабые директивы, frame-ancestors), старые находки сохранены для совместимости. Open redirect подставляет `https://outside.invalid/`/`//outside.invalid/` в redirect-параметры из inventory и читает только `Location` (без перехода); CSRF-проверка работает по формам inventory, не отправляет их и пропускает логин-формы с паролем. Значения cookie/секретные заголовки в находки и evidence не попадают.

### 2026-12-09 (C2.1)

- Задача: C2.1 — фреймворк проверок.
- Статус: done.
- Изменено: `lib/checks/index.js` (новый: реестр, `runChecks`, evidence collector, `CheckLimitError`/`CheckTimeoutError`/`UnknownCheckError`, встроенная проверка `http.security-txt`, `DEFAULT_CHECKS`), `lib/config.js` / `config.json` (`checks`, `--check`, `--dry-run`, `--active`), `web_scanner.js` (этап 9, `summary.checks`, `checks.json`, категория `checks`, передача единого инвентаря в контекст), `lib/report.js` (категория «Проверки»), `README.md`, `tests/checks.test.js` (новый), `tests/config.test.js`, `tests/smoke.test.js`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 155/155; `node --check` — без ошибок.
- Следующий шаг: **C2.2 — пассивные клиентские проверки**.
- Блокеры: нет.
- Примечание: `--active` только разрешает активные проверки; HTTP-клиент в safe mode по-прежнему пропускает лишь `GET`/`HEAD`/`OPTIONS`, поэтому будущие активные проверки должны явно менять `safeMode`/`allowedMethods` в своих запросах. Evidence не содержит `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`; тело обрезается (`checks.maxRequestsPerCheck`, evidence body — 4 КБ). `checks.enabled=false` отключает этап, `--check` с неизвестным id даёт ошибку этапа.

### 2026-12-09 (D1.5)

- Задача: D1.5 — хранилище инвентаря.
- Статус: done.
- Изменено: `lib/inventory.js` (`buildUnifiedInventory`, `validateInventory`, `INVENTORY_SCHEMA`, `INVENTORY_SCHEMA_VERSION`), `web_scanner.js` (запись единого `inventory.json` после всех discovery-этапов, валидация схемы, лог), `README.md`, `tests/inventory.test.js`, `tests/smoke.test.js`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 146/146; `node --check` — без ошибок.
- Следующий шаг: **C2.1 — фреймворк проверок**.
- Блокеры: нет.
- Примечание: `inventory.json` теперь пишется один раз в конце (раньше — этапом краулера); верхнеуровневые ключи краулера (`pages`, `links`, `forms`, `scripts`, `parameters`, `robots`) сохранены для совместимости, добавлены `urls`, `api`, `technologies`, `sources`, общий `stats` и объединённый `errors`. Значения query-параметров в URL сохраняются как часть URL (как и раньше), но отдельный список параметров содержит только имена.

### 2026-12-09 (D1.4)

- Задача: D1.4 — инвентарь технологий и зависимостей.
- Статус: done.
- Изменено: `lib/inventory.js` (новый: detectTechnologies, parseServerHeader/parseGenerator, extractNextData/extractScriptAssets/extractChunkPaths, compareVersions/matchAdvisories, loadAdvisoryCache, parseNpmAuditOutput, buildInventory/buildInventoryFindings, DEFAULT_INVENTORY), `web_scanner.js` (этап 8, `fetchInventoryPage`, `summary.tech`, `tech.json`, категория `inventory`), `lib/config.js` / `config.json` (`inventory`, `--no-inventory`, `--project`, `--advisories`, `--no-npm-audit`), `lib/report.js` (секция «Технологии и зависимости»), `README.md`, `tests/inventory.test.js` (новый), `tests/config.test.js`, `tests/report.test.js`, `tests/smoke.test.js`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 143/143; `node --check` — без ошибок.
- Следующий шаг: **D1.5 — хранилище инвентаря**.
- Блокеры: нет.
- Примечание: CVE/OSV не запрашиваются из сети — только офлайн-кэш через `--advisories`; без кэша CVE-находок нет. `npm audit` запускается только при `--project` и может требовать доступ к npm registry. Версии Next.js определяются, только если в заголовке/meta они есть явно; иначе компонент сохраняется с `version: null`.

### 2026-12-09 (D1.3)

- Задача: D1.3 — API discovery.
- Статус: done.
- Изменено: `lib/api.js` (новый: `parseOpenApiSpec`, `buildApiCandidates`, `discoverApi`, `buildApiFindings`, `DEFAULT_API`), `web_scanner.js` (этап 7, `fetchApiPage`, `summary.api`, `api.json`, категория `api`), `lib/config.js` / `config.json` (`api`, `--no-api`, `--api-candidates`), `lib/report.js` (секция «API discovery»), `README.md`, `tests/api.test.js` (новый), `tests/config.test.js`, `tests/report.test.js`, `tests/smoke.test.js`, `PENTEST_ROADMAP.md`, этот файл.
- Проверки: `npm test` — 129/129; `node --check` — без ошибок.
- Следующий шаг: **D1.4 — инвентарь технологий и зависимостей**.
- Блокеры: нет.
- Примечание: API discovery пассивен (GET/HEAD/OPTIONS, introspection — read-only GET); YAML-спеки не парсятся, сохраняется только JSON; endpoint'ы проверяются на доступность, но не атакуются; при отключённом краулере robots не соблюдается (нет данных), поэтому `api.respectRobots` действует только вместе с `crawl.enabled`.

### 2026-12-08 (D1.2b)

- Задача: D1.2b — краулер: JS/параметры.
- Статус: done.
- Изменено: `lib/crawl.js` (extractScripts, extractJsEndpoints, скрипты в инвентаре, callback для inline, `maxScripts`), `web_scanner.js` (сбор JS со всех crawled-страниц, `summary.jsEndpoints`, дедупликация), `lib/config.js` / `config.json` (`crawl.maxScripts`), `lib/report.js` (секция «JS endpoints»), `README.md`, `tests/crawl.test.js`, `tests/config.test.js`, `tests/report.test.js`, `tests/smoke.test.js`, этот файл.
- Проверки: `npm test` — 119/119; `node --check` — без ошибок.
- Следующий шаг: **D1.3 — API discovery**.
- Блокеры: нет.
- Примечание: inline-скрипты сканируются, но не сохраняются в `inventory.json`; endpoint'ы только same-origin, внешние и статические ассеты отбрасываются, сами endpoint'ы не вызываются.

### 2026-12-08 (D1.2a)

- Задача: D1.2a — краулер: ссылки и формы.
- Статус: done.
- Изменено: `lib/crawl.js` (новый: same-origin обход, robots/sitemap, ссылки/формы/параметры, пассивные находки), `lib/config.js` (`crawl`, `--no-crawl`, `--crawl-depth`, `--crawl-pages`), `web_scanner.js` (этап 5, `inventory.json`, категория `crawl`), `lib/report.js` (секция краулера), `config.json`, `README.md`, `tests/crawl.test.js` (новый), `tests/config.test.js`, `tests/report.test.js`, `tests/smoke.test.js`, этот файл.
- Проверки: `npm test` — 116/116; `node --check` — без ошибок.
- Следующий шаг: **D1.2b — краулер: JS/параметры**.
- Блокеры: нет.
- Примечание: краулер ходит только по origin цели, соблюдает robots.txt и не отправляет формы; значения полей и cookie/token в инвентарь не попадают. `inventory.json` — основа для D1.2b и D1.5.

### 2026-12-08 (D1.1)

- Задача: D1.1 — профили аутентификации и роли.
- Статус: done.
- Изменено: `lib/auth.js` (профили, token→Bearer, изоляция заголовков, сравнение ролей и info-находки), `lib/http.js` (`authProfiles`, `profile` на запрос, профильный `allowInsecureTls`, `defaultProfile`), `lib/config.js` (`auth.profile`, `auth.profiles`, `--auth-profile`), `web_scanner.js` (активный профиль, этап 1.5 сравнения ролей, запросы без утечки токенов в summary), `config.json`, `README.md`, тесты, этот файл.
- Проверки: `npm test` — 105/105; `node --check` — без ошибок.
- Следующий шаг: **D1.2a — краулер: ссылки и формы**.
- Блокеры: нет.
- Примечание: при двух и более профилях сканер сравнивает ответы на apex и живые хосты; различие статусов даёт info-находку категории `auth`. Cookie/токены не попадают в `summary.json`, отчёт и экспорт.

### 2026-12-06 (аудит F0.1/F0.2)

- Задача: проверка и исправление замечаний по F0.1/F0.2.
- Статус: done.
- Изменено: `lib/finding.js` (строгий CVSS), `lib/tls.js` (scope для TLS-целей), `lib/http.js` (лимит тела по умолчанию, auth только по strict TLS), `lib/auth.js` и `lib/config.js` (`allowInsecureTls` / `--insecure-auth-tls`), `web_scanner.js`, `config.json`, `README.md`, тесты, этот файл.
- Проверки: `npm test` — 89/89; `npm run check` — синтаксис, `bash -n`, audit 0.
- Следующий шаг: **D1.1 — профили аутентификации и роли**.
- Блокеры: нет.
- Примечание: auth по-прежнему уходит на HTTP-цели (как и раньше); TLS-аудит теперь не выходит за scope, а lenient TLS с auth требует явного opt-in.

### 2026-12-06 (F0.4)

- Задача: F0.4 — единая команда `npm run check`, CI и README.
- Статус: done.
- Изменено: `package.json` (`check`), `.github/workflows/ci.yml` (`npm run check`), `README.md`, этот файл.
- Проверки: `npm run check` — 82/82, синтаксис, `bash -n`, audit 0.
- Следующий шаг: **D1.1 — профили аутентификации и роли**.
- Блокеры: нет.
- Примечание: README уже описывает флаги F0.3 (`--format`, `--baseline`) и коды возврата; CI теперь запускает ту же команду, что и локальная проверка.

### 2026-12-06 (F0.3)

- Задача: F0.3 — JSON/SARIF-экспорт и baseline.
- Статус: done.
- Изменено: `lib/export/json.js`, `lib/export/sarif.js`, `lib/export/baseline.js`, `lib/export/index.js` (новые), `lib/config.js` (`--format`, `--baseline`, `output`), `scanner.js`, `web_scanner.js`, `config.json`, `README.md`, `tests/export.test.js`, `tests/fixtures/export/*`, `tests/config.test.js`, `tests/smoke.test.js`, этот файл.
- Проверки: `npm test` — 82/82; `node --check` — без ошибок; `bash -n run.sh`; `npm audit --omit=dev` — 0.
- Следующий шаг: **F0.4 — `npm run check`, CI и README**.
- Блокеры: нет.
- Примечание: baseline применяется на финальном веб-этапе; при отсутствии файла создаётся из текущего прогона, при наличии новые critical/high дают код 1. `summary.json` и HTML всегда содержат полный список находок.

### 2026-12-05 (F0.2)

- Задача: F0.2 — Scope guard + безопасный HTTP-клиент.
- Статус: done.
- Изменено: `lib/scope.js` и `lib/http.js` (новые), `web_scanner.js` (все запросы на новом клиенте, убраны axios-инстанс и перехватчик auth), `tests/scope.test.js`, `tests/http.test.js`, этот файл.
- Проверки: `npm test` — 72/72; `node --check` — без ошибок; `bash -n run.sh`; `npm audit --omit=dev` — 0.
- Следующий шаг: **F0.3 — JSON/SARIF + baseline**.
- Блокеры: нет.
- Примечание: внешние JS/CDN-скрипты теперь пропускаются как вне scope (логируется в `scan.log`); ffuf и TLS-аудит (`lib/tls.js`) работают напрямую и не проходят через клиент.

### 2026-12-05 (F0.1)

- Задача: F0.1 — Finding v2 + валидация.
- Статус: done.
- Изменено: `lib/finding.js` (новая модель), `lib/tools.js`, `lib/findings.js`, `lib/tls.js`, `lib/report.js`, `tests/finding.test.js`, этот файл.
- Проверки: `npm test` — 55/55; `node --check` — без ошибок; `bash -n run.sh`; `npm audit --omit=dev` — 0.
- Следующий шаг: **F0.2 — Scope guard + безопасный HTTP-клиент**.
- Блокеры: нет.

### 2026-12-05

- Задача: планирование.
- Статус: done.
- Изменено: добавлен `PENTEST_ROADMAP.md`, обновлён этот файл.
- Проверки: `npm test` — 38/38.
- Следующий шаг: **F0.1 — Finding v2**.
- Блокеры: нет.

## Правила продолжения

- Сначала прочитать этот файл, `PENTEST_ROADMAP.md` и `git status`.
- Делать одну задачу за сессию; после неё — `npm test`.
- Не перечитывать большие файлы целиком: `grep -n`, `read` с `offset/limit`.
- Если израсходовано ~70% контекста — остановиться, обновить файл и закоммитить.
- Не начинать новую задачу, пока тесты красные или есть незакоммиченные изменения.
- Коммит — атомарный, по одному логическому изменению.
