# План углубления аспектов AutoSec Recon & Web Auditor (U1–U14)

Дата планирования: 2026-12-24
Старт реализации: следующая сессия.
Репозиторий на момент планирования: ветка `main`, рабочее дерево чистое,
базовый коммит `6d223cd` (TUN/VPN guard). Очередь T1b–T7 из
`AGENT_TASKS.md` закрыта.

Этот план продолжает подход предыдущих улучшений: **одна сессия — одна
небольшая задача — один атомарный коммит**, сначала тесты и красный
результат, затем минимальное изменение и зелёный результат.

## Зачем и что углубляем

Аудит реальных отчётов и кода показал конкретные «мелкие» места без
меняющихся контрактов:

- `scans/www_a7_ru/run_20261215173120/checks.json`: 6 пассивных проверок
  завершились `ERR_BODY_TOO_LARGE` (`cookies.flags`, `cors.policy`,
  `headers.csp`, `headers.hsts`, `headers.clickjacking`,
  `http.security-txt`); `scans/msc-invest_ru/run_20261217115810/checks.json`:
  `cookies.flags` — `ERR_BODY_TOO_LARGE`. Страница больше лимита тела роняет
  проверку целиком, хотя нужны только заголовки или начало HTML.
- Таймаут проверки в `runChecks` (`withTimeout`) возвращает ошибку, но не
  отменяет уже выполняющийся запрос/промис (пункт 1 «Ближайших задач»).
- В HTML-отчёте нет таблицы покрытия проверок: видны только `completed`
  в «Охвате», ошибки и пропуски активных проверок не показаны.
- DNS-аудит в `scanner.js` проверяет только SPF/DMARC (без числа DNS-lookup,
  `pct`, `rua`, CAA, MTA-STS, TLS-RPT).
- TLS-аудит проверяет валидность/срок сертификата, но не устаревшие версии
  протокола.
- JS-OSINT ищет общий `key/token` по энтропии и Telegram-токены, но не
  известные форматы ключей и не учитывает `sourceMappingURL`.
- API discovery парсит только JSON-спеки из фиксированного списка путей и не
  берёт spec-URL из JS/краулера; имена полей `requestBody` не попадают в
  параметры операции.
- `cors.policy` проверяет только базовую страницу, а не API-endpoint'ы из
  inventory.
- Активные SQLi-проверки есть только error/time-based; boolean-based нет.
- `auth.jwt` не проверяет опасные источники ключей (`jku`/`jwk`/`x5u`),
  подозрительный `kid` и чрезмерно долгий срок жизни токена.
- `upload.surface`/`race.surface` не учитывают GraphQL-мутации из
  `inventory.api.graphql`.
- Инвентарь технологий не определяет версии клиентских JS-библиотек по путям
  вроде `jquery-3.5.1.min.js`, поэтому `cve.inventory` их не видит.
- В лаборатории не покрыт E2E-сценарий API discovery.

### Карта аспектов

| Аспект | Задачи |
| --- | --- |
| Фреймворк проверок и HTTP-клиент | U1, U2 |
| Отчёт и наблюдаемость | U3 |
| Инфраструктурный recon: DNS/почта | U4, U5 |
| Инфраструктурный recon: TLS | U6 |
| Discovery: JS-OSINT | U7 |
| Discovery: API | U8 |
| Пассивные проверки | U1, U3, U9, U12 |
| Активные проверки (safe mode) | U2, U10 |
| Аутентификация | U11 |
| Загрузка/гонки/CVE-поверхность | U12, U13 |
| Лаборатория и E2E | U14 |

## Общие правила

- Одна сессия — одна задача, один атомарный коммит.
- Сначала написать/обновить тесты и показать красный результат, затем
  минимальное изменение и зелёный результат.
- После задачи: `npm test` и `npm run check`; целевые тесты — отдельно.
- Не менять: публичные id существующих находок (если задача прямо не
  добавляет новый id), поля Finding v2, CLI-флаги, safe mode, scope guard,
  redaction, strict TLS при auth, запрет auth по HTTP по умолчанию,
  поведение `race.surface` (только ручная проверка) и `upload.probe`
  (безвредный `.txt`, двойной opt-in).
- Новые активные запросы не добавлять без явной необходимости. Если
  проверка активная — только `GET`/`HEAD`/`OPTIONS` (или отдельный
  double-opt-in клиент для уже существующих исключений), только в scope,
  только при `--active`, с лимитами `maxRequestsPerCheck`, rate и timeout.
- Новые зависимости не добавлять без отдельного согласования.
- Все новые тексты/имена/URL из цели экранировать в HTML и маскировать
  секреты существующими `redactText`/`redactUrl`/`redactFinding`.
- Обновлять после задачи: `PROJECT_STATE.md`, `notes/LEARNING.md`;
  `README.md` — только если меняется поведение/ограничения (в этом плане
  почти везде меняется, поэтому проверять раздел «Ограничения»).
- При ~70% контекста — остановиться, обновить `PROJECT_STATE.md`, закоммитить
  частичное.
- `npm test` — 300+ тестов; target-тесты запускать через
  `node --test tests/<file>.test.js`.

## Порядок выполнения

1. U1 — усечение тела ответа в пассивных проверках (`ERR_BODY_TOO_LARGE`)
2. U2 — отмена зависших запросов проверок по таймауту
3. U3 — покрытие и ошибки проверок в HTML-отчёте
4. U4 — SPF/DMARC: лимит lookup, `pct`, `rua`
5. U5 — CAA, MTA-STS, TLS-RPT в DNS-аудите
6. U6 — устаревшие версии TLS в TLS-аудите
7. U7 — JS-OSINT: форматы секретов и `sourceMappingURL`
8. U8 — API discovery из JS/краулера + поля `requestBody`
9. U9 — `cors.policy` на API-endpoint'ах из inventory
10. U10 — активная boolean-based SQLi (`sqli.boolean`)
11. U11 — `auth.jwt`: `jku`/`jwk`/`x5u`, подозрительный `kid`, долгий `exp`
12. U12 — GraphQL-мутации в `upload.surface`/`race.surface`
13. U13 — версии клиентских JS-библиотек в инвентаре
14. U14 — E2E: API discovery на offline-фикстуре и опционально crAPI

---

## U1 — усечение тела ответа в пассивных проверках

Приоритет: 1 (реальные ошибки проверок на больших страницах).

Проблема:
- `lib/http.js` при `maxContentLength` выбрасывает `ERR_BODY_TOO_LARGE`.
- `headers.js`/`cookies.js`/`cors.js`/`http.security-txt`/`auth.session`
  запрашивают базовую страницу с лимитом 64–256 КБ; на большой HTML-странице
  (например, `www.a7.ru`) проверки падают целиком, хотя заголовки уже
  получены.

Изменение:
- В `lib/http.js` добавить опциональный режим чтения тела
  `truncateBody: true` (по умолчанию `false`, поведение и
  `ERR_BODY_TOO_LARGE` сохраняются).
- В режиме `truncateBody` читать ответ потоком/частями не больше
  `maxBodyBytes` байт, корректно декодировать UTF-8 (не рвать многобайтовый
  символ), останавливать чтение и уничтожать поток при достижении лимита;
  возвращать обычный ответ Axios с `status`/`headers`/`data` и флагом
  `truncated: true` (если ответ больше лимита).
- Для редиректов в режиме `truncateBody` освобождать поток перед следующим
  хопом; scope/redirect/auth-проверки не менять.
- Пассивные проверки, которым достаточно заголовков/начала HTML, передают
  `truncateBody: true`: `lib/checks/headers.js` (`fetchBase`),
  `lib/checks/cookies.js`, `lib/checks/cors.js`, `http.security-txt` в
  `lib/checks/index.js`, базовая страница в `lib/checks/auth.js`
  (`auth.session`). Активные инъекционные проверки оставить на строгом
  лимите, чтобы не терять сигнатуры в конце ответа.
- В `PROJECT_STATE.md`/`README.md` явно указать: пассивные проверки
  анализируют только первые N байт тела, заголовки — полностью.

Тесты:
- `tests/http.test.js`:
  - положительный: сервер отдаёт 1 МБ, `maxBodyBytes: 64 * 1024`,
    `truncateBody: true` → `status === 200`, `headers` на месте,
    `data.length <= лимит`, `truncated === true`, соединение не зависает;
  - отрицательный: без `truncateBody` по-прежнему `ERR_BODY_TOO_LARGE`;
  - граничный: тело ровно равно лимиту → `truncated` не выставлен/ложный;
    многобайтовый UTF-8 на границе не превращается в битый символ;
    редирект с большим телом в truncate-режиме отрабатывает.
- `tests/checks-passive.test.js`: заголовки/cookie/CORS/security.txt на
  локальном сервере с большой HTML-страницей → проверка `completed`, без
  `ERR_BODY_TOO_LARGE`, находки/заметки корректны.
- `tests/checks.test.js`: при необходимости — интеграционный прогон
  `runChecks` с большим ответом, `stats.errors === 0`.

Коммит:
`fix: не ронять пассивные проверки на больших ответах`

---

## U2 — отмена зависших запросов проверок по таймауту

Приоритет: 2 (пункт 1 «Ближайших задач», надёжность/ресурсы).

Проблема:
- `withTimeout` в `lib/checks/index.js` возвращает `CheckTimeoutError`, но
  промис проверки и HTTP-запрос продолжают работать в фоне.

Изменение:
- `lib/http.js`: принимать `signal` в `options` запроса и передавать его в
  `axios.request({ signal })`; при отмене возвращать понятную
  `HttpClientError` с кодом `ERR_ABORTED` (или пробрасывать AbortError с
  нормализованным кодом). Не ломать существующий `timeoutMs`.
- `lib/checks/index.js`:
  - на каждую проверку создавать `AbortController` и передавать `signal`
    в `createContext`/`context.request`;
  - по истечении `timeoutMs`/`check.timeoutMs` вызывать
    `controller.abort()` и возвращать существующий `CheckTimeoutError`
    (`ERR_CHECK_TIMEOUT`);
  - после отмены `context.request` сразу бросает ошибку отмены, не делая
    новый запрос и не увеличивая `requests`; циклы проверок уже
    обрабатывают `err.code !== "ERR_CHECK_REQUEST_LIMIT"` как note и
    завершаются;
  - гарантировать, что отменённый промис не даёт unhandled rejection.
- `writeClient`/`requestWrite` тоже получают signal.
- Активные проверки при отмене не продолжают отправлять запросы; найденные
  до таймаута данные не попадают в результат как успешные (статус `error`).

Тесты:
- `tests/http.test.js`: локальный «висящий» сервер; запрос с `signal`,
  отмена через 30 мс → промис отклоняется быстро, сервер видит закрытие
  соединения/дальнейшие запросы не идут.
- `tests/checks.test.js`:
  - проверка делает запрос к «висящему» серверу, общий таймаут 50 мс →
    результат `status: "error"`, `error: "ERR_CHECK_TIMEOUT"`, вызов
    завершается вскоре после таймаута (а не через socket timeout сервера);
  - после таймаута второй запрос в той же проверке не выполняется;
  - `per-check timeout` по-прежнему переопределяет общий;
  - отдельный тест на отсутствие unhandled rejection (флаг/подписка на
    `process.on("unhandledRejection")` аккуратно локально).

Коммит:
`fix: отменять зависшие запросы проверок по таймауту`

---

## U3 — покрытие и ошибки проверок в HTML-отчёте

Приоритет: 3 (доверие к отчёту; после U1 должно быть меньше ошибок).

Проблема:
- `summary.checks` уже содержит `stats`, результаты, `notes` и `error`, но
  HTML показывает только число `completed` в строке «Охват». Ошибки
  проверок и пропущенные active-проверки не видны в отчёте.

Изменение:
- В `lib/report.js` добавить секцию «Покрытие проверок» (только если
  `summary.checks` — объект; иначе секцию не рисовать и не ломать пустой
  отчёт):
  - сводка: selected/checks, completed, skipped, dry-run, errors, requests,
    findings; режим `active`/пассивный, `dryRun`;
  - таблица по `checks.results`: id, название, статус
    (`completed`/`skipped`/`dry-run`/`error`), запросы, число находок,
    причина пропуска/ошибка, заметки (`notes` кратко, до разумного числа
    строк);
  - ошибки выделять заметным бейджем; `error` и `notes` пропускать через
    `redactText` и `escapeHtml` (в заметках могут быть URL/пути);
  - никакие новые находки не создавать, счётчики severity, `diff`,
    `retest`, `findings.json`, SARIF, `artifacts.json` не менять.
- В `describeCoverage` при наличии ошибок/пропусков показывать их в охвате
  (например, `проверок: N (ошибок: M)`), аккуратно для старых summary без
  `checks`.
- Отчёт остаётся без `<script>` и внешних ресурсов.

Тесты `tests/report.test.js`:
- положительный: summary с `checks.results` (completed/skipped/error) →
  в HTML есть id, статусы, число запросов/находок, причина `требуется
  --active`, ошибка `ERR_BODY_TOO_LARGE`;
- отрицательный/граничный: `checks: null`, `checks` без `results`, пустой
  summary → секция отсутствует/нет исключения;
- экранирование: `<img onerror>` и секрет в `notes`/`error` не попадают
  в HTML как разметка/открытый текст;
- счётчики находок и retest не изменились.

Коммит:
`feat: показывать покрытие и ошибки проверок в отчёте`

---

## U4 — SPF/DMARC: лимит DNS-lookup, `pct`, `rua`

Приоритет: 4 (почтовая безопасность, пассивно, без новых запросов).

Проблема:
- `auditMailDns` в `scanner.js` проверяет только наличие/несколько SPF,
  `+all`/`~all`/`no-all` и DMARC `p=none`. Нет контроля лимита 10 DNS-lookup
  для SPF, `pct < 100` и отсутствия `rua` у DMARC. Логика встроена в
  `scanner.js` и не покрыта unit-тестами.

Изменение:
- Вынести чистую логику в новый `lib/dns-audit.js`:
  - `evaluateSpf(records, domain)` → `{ status, detail, lookups?, findings[] }`;
  - `evaluateDmarc(records, domain)` → `{ status, detail, policy?, pct?, rua?,
    findings[] }`;
  - функции не делают сетевых вызовов, принимают массивы строк.
- `scanner.js` вызывает `dns.resolveTxt` и передаёт результат в функции,
  добавляет находки через `add(...)`; сохранить существующие id
  `dns.spf.missing`, `dns.spf.multiple`, `dns.spf.plus-all`,
  `dns.spf.softfail`, `dns.spf.no-all`, `dns.dmarc.missing`,
  `dns.dmarc.none` и форму `dnsAudit.spf`/`dmarc` (`status`, `detail`),
  добавив необязательные поля `lookups`, `policy`, `pct`, `rua`.
- Новые находки:
  - `dns.spf.lookup-limit` — medium/high? зафиксировать medium: число
    lookup-механизмов (`include`, `a`, `mx`, `ptr`, `exists`, `redirect=`)
    больше 10; evidence — число и запись;
  - `dns.dmarc.pct` — low: `pct` задан и меньше 100 (часть писем не
    покрыта политикой);
  - `dns.dmarc.no-rua` — info/low: отсутствует `rua=` (нет отчётов о
    доставке); выбрать `info`, чтобы не шуметь.
- `lib/report.js`: в DNS-секции показать новые детали (lookup count, pct,
  rua/политику) экранированно; существующие бейджи статусов не ломать.

Тесты `tests/dns-audit.test.js` (новый):
- SPF: 0/1/2 записи; `+all`/`~all`/`?all`; отсутствие `all`;
  `include`/`redirect`/`a`/`mx`/`exists`/`ptr` считаются, `ip4`/`ip6`/`all`
  нет; ровно 10 → нет находки, 11 → есть; несколько `include` и
  макро-записи не ломают разбор;
- DMARC: отсутствие; `p=none`/`quarantine`/`reject`; `pct=100` vs `pct=50`
  vs отсутствие `pct`; `rua=` присутствует/отсутствует; регистр и пробелы;
- `tests/report.test.js`: новые поля DNS не ломают отчёт, экранируются;
- `scanner.js`: только wiring, проверка синтаксиса/`npm test`.

Коммит:
`feat: углубить анализ SPF и DMARC`

---

## U5 — CAA, MTA-STS, TLS-RPT в DNS-аудите

Приоритет: 5 (пассивный DNS-контекст; без HTTP-запросов к политикам).

Проблема:
- Нет проверки CAA (`resolveCaa`), `_mta-sts` TXT (`v=STSv1`) и
  `_smtp._tls` TXT (`v=TLSRPTv1`).

Изменение:
- В `lib/dns-audit.js` добавить чистые функции:
  - `evaluateCaa(records, domain)` → `{ status, detail }` + находка
    `dns.caa.missing` (low, если записей нет; если записи есть — ok, без
    находки; можно отметить `issue`/`iodef` в detaile);
  - `evaluateMtaSts(records, domain)` → `{ status, detail }` + находка
    `dns.mta-sts.missing` (low); принимать TXT с `v=STSv1`, id;
  - `evaluateTlsRpt(records, domain)` → `{ status, detail }` + находка
    `dns.tls-rpt.missing` (info); принимать `v=TLSRPTv1`, rua.
- `scanner.js`: в `auditMailDns` (или отдельном `auditTransportDns`,
  вызываемом рядом) вызвать `dns.resolveCaa(domain)` (если функция
  доступна в Node — обернуть `typeof` и ошибки в graceful skip), `resolveTxt`
  для `_mta-sts.${domain}` и `_smtp._tls.${domain}`; результаты писать в
  `scanSummary.dnsAudit.caa/mtaSts/tlsRpt` и добавлять находки.
- Важно: MTA-STS проверяется только по наличию DNS-записи. HTTPS-политику
  `https://mta-sts.<domain>/.well-known/mta-sts.txt` не запрашиваем (не
  добавляем новых сетевых запросов) и в evidence/remediation явно пишем,
  что enforce-политика не подтверждена и требует ручной проверки.
- `lib/report.js`: в DNS-секции показать статусы CAA/MTA-STS/TLS-RPT или
  строки с объяснением; экранирование; старые summary без новых полей
  рендерятся как раньше.
- `README.md`/`PROJECT_STATE.md`: описать новые DNS-находки и ограничение
  «только наличие DNS-записи».

Тесты `tests/dns-audit.test.js`:
- положительный/отрицательный для CAA (есть `issue "letsencrypt.org"` /
  пусто / массив объектов Node);
- MTA-STS: `v=STSv1; id=...` vs отсутствие/мусорная TXT;
- TLS-RPT: `v=TLSRPTv1; rua=mailto:...` vs отсутствие;
- нормализация массивов TXT (как `dns.resolveTxt` возвращает массив
  массивов) и плоских строк;
- `tests/report.test.js`: новые секции/строки, экранирование, пустой
  `dnsAudit`.

Коммит:
`feat: проверять CAA, MTA-STS и TLS-RPT в DNS-аудите`

---

## U6 — устаревшие версии TLS в TLS-аудите

Приоритет: 6 (TLS-аспект; аккуратно, без ложных срабатываний).

Проблема:
- `checkTlsHost` проверяет валидность/срок сертификата и фиксирует
  согласованный протокол, но не проверяет поддержку TLS 1.0/1.1. Сервер с
  TLS 1.3 может по-прежнему принимать старые протоколы.

Изменение:
- В `lib/tls.js` добавить экспортируемую функцию
  `probeWeakProtocols(target, options = {})`:
  - пытается установить TLS-handshake с `maxVersion: "TLSv1.1"` (фактически
    проверить TLS 1.0/1.1; можно отдельными попытками `TLSv1.0` и
    `TLSv1.1` с коротким таймаутом);
  - если handshake успешен — возвращает negotiated `protocol`
    (`TLSv1`/`TLSv1.1`) и закрывает socket; если ошибка сети/таймаут/отказ
    из-за политики клиента — `null`/пустой список, без ложной находки;
  - поддержать внедряемый `connect` в options для детерминированных тестов;
  - не использовать auth/cookie и не делать HTTP-запросов.
- В `checkTlsHost`/`web_scanner.js`: для валидных HTTPS-целей добавить поле
  `weakProtocols` (или `tls10`/`tls11`) в `tlsHosts`; не ломать текущие
  поля и `tls`-объект. Лимит времени на probe (например, 2–3 с), ошибки не
  считаются находкой.
- `buildTlsFindings`: при найденном weak protocol добавить находку
  `tls.weak-protocol:<host>` severity medium (confidence medium), evidence
  с протоколом/хостом, remediation отключить TLS < 1.2.
- `lib/report.js`: в таблице TLS-хостов показать поставляемые протоколы/
  предупреждение (если поле есть), экранирование.
- `README.md`: описать, что проверка эвристическая и зависит от
  OpenSSL/Node; отсутствие находки не гарантирует отключение старых
  протоколов.

Тесты `tests/tls.test.js`:
- unit с внедряемым `connect`: handshake успешен для TLSv1.1 → в
  `weakProtocols` есть TLSv1.1; отказ/`ECONNREFUSED`/timeout → пусто, нет
  находки; `TLSv1.3`/TLS1.2 — не weak;
- `buildTlsFindings`: weak protocol → `tls.weak-protocol:<host>` medium,
  старые находки сертификата/истечения не меняются;
- таймаут/ошибка probe не роняет общий TLS-этап.

Коммит:
`feat: проверять поддержку устаревших версий TLS`

---

## U7 — JS-OSINT: форматы секретов и `sourceMappingURL`

Приоритет: 7 (discovery/секреты; все значения только маскированно).

Проблема:
- В `web_scanner.js` `scanJsContent` ищет только обобщённый
  `secret/api_key/token/auth_key` с энтропией и Telegram-токен; шумно и
  пропускает известные форматы. Логика смешана с записью в summary и
  трудно тестируется. Source map ищется только как `<script>.map`.

Изменение:
- Выделить чистый модуль `lib/js-osint.js`:
  - `scanJsContent(content, options)` → `{ secrets: [...], endpoints: [...] }`;
    формат `secrets`: `{ kind, label, redacted }` без сырых значений;
  - `extractSourceMapUrl(content, scriptUrl)` — искать
    `//# sourceMappingURL=...` / `/*# sourceMappingURL=... */`, только
    same-origin путь (без внешних/`data:`), возвращать абсолютный URL;
  - паттерны (все значения заменяются на `[redacted]`/`[redacted-<kind>]`,
    сырой секрет не попадает в summary/evidence/логи):
    - AWS Access Key ID `AKIA[0-9A-Z]{16}`;
    - GitHub token `gh[pousr]_[A-Za-z0-9]{20,}`;
    - Slack token `xox[baprs]-...`;
    - Google API key `AIza[0-9A-Za-z_-]{35}`;
    - приватный ключ `-----BEGIN ... PRIVATE KEY-----`;
    - сохранить обобщённый `Potential Key` с порогом энтропии;
    - сохранить `API Path` и Telegram.
- `web_scanner.js`: использовать модуль; сохранить существующие id
  `/^js\.key\./` и `js.telegram.*`, для новых типов добавить отдельные
  находки `js.secret.<kind>.<redacted-script-url>` (или стабильный
  `js.secret.*` id; главное — не ломать существующие тесты/формат
  `scanSummary.jsSecrets` с полями `script/type/matches`, где `matches`
  только маскированные строки).
- Source maps: при наличии `sourceMappingURL` загружать его вместо/в
  дополнение к эвристике `.map` (не дублировать один URL, соблюдать scope,
  лимит размера/числа скриптов). Внешние source map не загружать.
- `README.md`: перечислить форматы и правило «сырые секреты не
  сохраняются».

Тесты `tests/js-osint.test.js` (новый):
- положительный для каждого формата (значение в результате отсутствует,
  есть маскированный маркер и kind);
- отрицательный: случайные строки/короткие токены/обычный текст не дают
  находок; низкая энтропия не даёт `Potential Key`;
- `extractSourceMapUrl`: относительный путь, абсолютный same-origin,
  `data:`/внешний URL отбрасываются, комментарий `/*# ... */`;
- `tests/smoke.test.js`/`tests/report.test.js`: регрессия на маскирование
  секретов в summary/HTML.

Коммит:
`feat: расширить JS-OSINT паттерны секретов и source maps`

---

## U8 — API discovery из JS/краулера + поля `requestBody`

Приоритет: 8 (discovery API; без новых зависимостей).

Проблема:
- `discoverApi` проверяет только фиксированный `specPaths`; URL'ы вида
  `/api/openapi.json`, найденные в JS/краулере, считаются обычными
  endpoint'ами, но не парсятся как спецификации.
- `parseOpenApiSpec` собирает `parameters`, но не учитывает имена полей
  `requestBody`/`formData`, поэтому нижележащие reference-проверки хуже
  видят входные параметры API.

Изменение:
- В `lib/api.js`:
  - собрать дополнительные spec-кандидаты из `jsEndpoints` и
    `crawl.links`/`crawl.forms` (same-origin, только пути, похожие на
    спецификацию: `openapi`, `swagger`, `api-docs`, `*.json` рядом с
    API-путём; лимит, например, 10 дополнительных), проверить их через
    `GET` в том же цикле, что и `specPaths`, с соблюдением robots и
    `maxSpecBytes`; дедупликация с `specPaths`;
  - в `parseOpenApiSpec`/`collectParameters` добавить извлечение имён
    полей тела: `requestBody.content[*].schema` (через `$ref`),
    `requestBody.content[*].example` (только ключи), Swagger 2 `in: body`,
    `formData`; включать их в `parameters` операции (без значений и без
    новых сетевых запросов);
  - в `api.json` — `stats`/`specSources` или `source` у `openapi`
    (`"path"`/`"js"`/`"crawl"`), чтобы отчёт/тесты видели источник;
  - не пытаться парсить YAML (без новой зависимости) — такие ответы
    просто не дают OpenAPI-находку; это ограничение отразить в README.
- `lib/report.js` (если уже показывает API): при желании показать source
  спецификации; не менять существующие находки.

Тесты `tests/api.test.js`:
- JS endpoint `/api/openapi.json` + JSON-спека → `openapi` найдена,
  `source: "js"`, находка `api.openapi.*`;
- crawl link на `/swagger.json` → найден;
- robots disallow / внешний URL / битый JSON → не парсится, ошибка/скип;
- `requestBody` с `$ref` и Swagger 2 `formData`/`body` → имена полей в
  `parameters` операции; значения/секреты не попадают;
- YAML-ответ не ломает `discoverApi`; дубли spec-URL не дают дублей.

Коммит:
`feat: углубить API discovery за счёт JS/краулера и requestBody`

---

## U9 — `cors.policy` на API-endpoint'ах из inventory

Приоритет: 9 (пассивная проверка; один GET на endpoint, лимит).

Проблема:
- `cors.policy` делает один GET базовой страницы; API-endpoint'ы из
  inventory (особенно JSON/API) не проверяются, хотя CORS-ошибки чаще
  встречаются именно там.

Изменение:
- В `lib/checks/cors.js`:
  - оставить текущую проверку базовой страницы и её id
    (`checks.cors.reflected-credentials` и т.д.) без изменений;
  - дополнительно выбрать до 2–3 same-origin API URL из
    `context.inventory.urls`/`inventory.api.endpoints` (пути `/api...`,
    `/graphql`, JSON-спеки/эндпоинты, исключить статику и базовый URL,
    дедуплицировать pathname);
  - для каждого сделать GET с `Origin: CORS_ORIGIN` (как сейчас,
    `truncateBody: true`, `maxBodyBytes` 64–128 КБ, тот же rate/лимит
    запросов), проанализировать заголовки; для endpoint'а HTML-исключение
    «reflected без credentials на HTML» сохранить, для JSON — нет;
  - id находки для endpoint'а: `stableId("checks.cors.endpoint", url)` с
    префиксом/тегом `endpoint`; evidence содержит pathname, не query/секреты;
  - уважать `maxRequestsPerCheck` (не падать при лимите, писать note).
- Тесты `tests/checks-passive.test.js`:
  - положительный: inventory с `/api/users` → второй запрос с Origin,
    находка `checks.cors.endpoint.*` medium/high; 
  - отрицательный: endpoint без CORS-заголовков / 404 / статический
    ассет → нет находки, лишних запросов нет;
  - граничный: лимит запросов/несколько endpoint'ов с дедупликацией,
    query-секрет не попадает в evidence, базовая находка сохраняет старый
    id; `requests` соответствует числу реальных запросов.

Коммит:
`feat: проверять CORS на API-endpoint'ах из inventory`

---

## U10 — активная boolean-based SQLi (`sqli.boolean`)

Приоритет: 10 (активный аспект; только `--active`, GET, лимиты).

Проблема:
- Есть `sqli.error` и `sqli.time`, но нет boolean-based слепой проверки,
  когда ошибки не выводятся и задержка не срабатывает.

Изменение:
- В `lib/checks/sqli.js` добавить `createSqliBooleanCheck`/`SQLI_BOOLEAN_CHECK`
  с id `sqli.boolean`, `active: true`, `category: "checks"`,
  `severity: "high"` (или medium; зафиксировать medium/high обоснованно —
  high для подтверждённой дифференциальной инъекции с confidence medium).
- Алгоритм (только GET, query-параметры из `collectQueryCandidates`, до
  2 кандидатов, лимит запросов):
  - baseline — исходный URL без payload (кэш по URL);
  - пары boolean-payload'ов: `' AND '1'='1` (true) и `' AND '1'='2`
    (false), при необходимости ещё одна пара с `"`/числовым вариантом; не
    смешивать с error-payload'ами;
  - сравнить ответы: body-текст нормализовать (например, убрать лишние
    пробелы) и сравнить длину/содержимое; true-ответ должен быть близок к
    baseline, false — значимо отличаться (порог разницы, например, ≥10%
    или стабильное изменение ключевого признака), при этом true и false
    стабильны при повторном запросе;
  - пропускать кандидат, если baseline/ответы содержат SQL-ошибку
    (`sqli.error` уже покрывает) или если ответы одинаковы/нестабильны;
  - подтверждение: повторить true/false ещё раз; находка только при
    воспроизводимом различии; в evidence — параметр, класс payload'а,
    статусы/длины тел (без сырых тел и query-секретов), request/response
    через существующий формат.
- Добавить `SQLI_BOOLEAN_CHECK` в `SQLI_CHECKS` (реестр автоматически);
  не менять id/логику error/time; `maxRequestsPerCheck` и rate соблюдать;
  при `ERR_CHECK_REQUEST_LIMIT` аккуратно завершать и писать note.
- Обновить README (новый чек, только `--active`, GET, ограничения).

Тесты `tests/checks-sqli.test.js`:
- положительный: клиент возвращает для true ~baseline, для false заметно
  другой/пустой ответ, повтор стабилен → находка `checks.sqli.boolean.*`,
  `requests <= maxRequestsPerCheck`, payload/URL в evidence без секретов;
- отрицательный: все ответы одинаковы / baseline уже с SQL-ошибкой /
  find без разницы → находок нет;
- граничный: нестабильный ответ (true/false меняется между повторами) →
  нет находки; лимит запросов; пустой inventory; safe mode (active-чек
  пропускается без `--active`).

Коммит:
`feat: добавить активную boolean-based проверку SQLi`

---

## U11 — `auth.jwt`: `jku`/`jwk`/`x5u`, подозрительный `kid`, долгий `exp`

Приоритет: 11 (пассивный статический анализ JWT; без запросов и без
сохранения токенов).

Проблема:
- `jwtIssues` проверяет `alg:none`, отсутствие подписи, `exp`, будущие
  `nbf`/`iat`. Заголовки с внешним/встроенным ключом (`jku`, `jwk`, `x5u`,
  `x5c`), подозрительный `kid` и слишком долгий срок действия не
  обнаруживаются.

Изменение:
- В `lib/checks/auth.js` расширить `jwtIssues(decoded, nowMs)`:
  - `jku`/`x5u` (URL в заголовке) → info/low issue
    `untrusted-key-source` (заголовок указывает источник ключа; проверить
    allowlist ключей; не утверждать уязвимость без проверки сервера);
  - `jwk`/`x5c` (встроенный ключ) → low/medium
    `embedded-key` (не доверять ключу из токена);
  - `kid`, содержащий `/`, `..`, URL-схему, кавычки/пробелы или
    подозрительные символы → low/medium `suspicious-kid` (возможна
    инъекция пути/SQL/команды в хранилище ключей — проверить вручную);
  - `exp - iat` больше порога (например, 30 дней; порог
    экспортировать/зафиксировать в константе) и оба поля числовые → low
    `long-lived` (слишком долгий срок действия токена);
  - существующие issue codes/titles/ids не менять; evidence не содержит
    сам токен, только claim/заголовок и источник.
- Убедиться, что `jwtFinding` формирует стабильный id
  `checks.auth.jwt-<code>.<hash>` и severity из issue; `MAX_JWT_FINDINGS`
  сохраняется.
- README/LEARN: описать новые статические признаки и что они не являются
  подтверждённой эксплуатацией.

Тесты `tests/checks-auth.test.js`:
- положительный: JWT с `jku: "https://evil..."` / `jwk` / `kid: "../../etc"`
  / `iat`+`exp` больше 30 дней → соответствующие находки; значения токена
  не в evidence;
- отрицательный: нормальный JWT с `alg: RS256`, обычным `kid: "key-1"`,
  коротким `exp` → нет новых находок; отсутствие `iat`/`exp` обрабатывается
  как раньше;
- граничный: ровно 30 дней — нет `long-lived` (или > порога), пробелы/
  регистр в `kid`, нестроковый `kid`; `jku` в уже существующем `alg:none`
  токене даёт обе находки без падения.

Коммит:
`feat: расширить статический анализ JWT-заголовков`

---

## U12 — GraphQL-мутации в `upload.surface` и `race.surface`

Приоритет: 12 (пассивно, без запросов; закрывает пробел по API/GraphQL).

Проблема:
- `upload.surface` и `race.surface` смотрят формы и `inventory.urls`, но не
  GraphQL-мутации из `inventory.api.graphql[].mutations` (например,
  `uploadFile`, `createTransfer`, `applyCoupon`).

Изменение:
- `lib/checks/upload.js` (`UPLOAD_SURFACE_CHECK`):
  - собрать мутации из `context.inventory.api.graphql` (учитывать формат
    `{ name, args }`, а также строки — защититься от старого формата);
  - если имя мутации соответствует `UPLOAD_PATH`/upload/file/avatar/image/
    import/media (с границами слов) → info-находка
    `stableId("checks.upload.graphql", mutationName)` с evidence
    `GraphQL mutation <name>(args...)` (только имена аргументов, без
    значений), remediation про проверку типа/размера/хранения файлов;
  - не дублировать существующие URL/формы; лимит находок как у остальных
    surface (например, 3); `requests === 0`.
- `lib/checks/race.js` (`createRaceSurfaceCheck`):
  - сделать то же для мутаций, имя которых матчит `RACE_PATH`
    (transfer/coupon/payment/order/vote/invite/...), добавив info-находку
    `stableId("checks.race.graphql", mutationName)` с явным предупреждением
    «активные параллельные запросы не отправлялись»;
  - учитывать `maxFindings`/дедупликацию, не менять формат обычных
    находок и поведение manual-only.
- `README.md`: обновить описание поверхностей.

Тесты `tests/checks-upload-race.test.js`:
- положительный: inventory с `api.graphql[].mutations = [{name:
  "uploadAvatar", args:[...]}]` → info `checks.upload.graphql.*`; mutations
  `applyCoupon`/`transferBalance` → `checks.race.graphql.*`, запросов 0,
  аргументы без значений/query;
- отрицательный: мутации с обычными именами (`getUser`, `updateProfile`)
  → нет находок; пустой/битый `api.graphql`/`null` inventory → нет падений;
- граничный: дубли мутаций, лимит находок, пересечение upload/race не
  ломает существующие находки; активные проверки без `--active` по-прежнему
  skipped.

Коммит:
`feat: учитывать GraphQL-мутации в поверхностях upload и race`

---

## U13 — версии клиентских JS-библиотек в инвентаре

Приоритет: 13 (inventory/CVE; только точные версии из имён файлов, без
выдуманных CVE).

Проблема:
- `detectTechnologies` определяет серверные компоненты/фреймворки по
  заголовкам, cookie и общим признакам, но не извлекает версии
  клиентских библиотек из `<script src>`/имён чанков
  (`jquery-3.5.1.min.js`, `lodash-4.17.21.js`, `bootstrap-4.6.0.bundle.js`,
  `moment-2.29.4.min.js`, `handlebars-4.7.7.min.js`, `vue-2.6.14.min.js`,
  `angular-1.8.2.min.js`), поэтому офлайн-кэш advisories и
  `cve.inventory` их не видят.

Изменение:
- В `lib/inventory.js`:
  - добавить `extractClientLibraryComponents(html, baseUrl?)` (или
    расширить `detectTechnologies` отдельным шагом по HTML/script URL):
    распознавать ограниченный список библиотек по имени файла в URL с
    версией `x.y[.z]`, только при явном имени+версии в пути; нормализовать
    имя пакета для advisories (например, `jquery`, `lodash`, `bootstrap`,
    `moment`, `handlebars`, `vue`, `angular`);
  - компонент: `{ name, version, source: "script-url", confidence: "medium",
    ecosystem: "npm" }`; дедупликация по имени (при конфликте версий
    оставлять/помечать наиболее точную как существующий `addComponent`);
  - не пытаться угадывать версии по содержимому чанков и не создавать
    CVE-находки без точного совпадения в кэше advisories;
  - в `tech.json`/`summary.tech` компоненты уже сохраняются — проверить,
    что `cve.inventory` их подхватывает.
- README: перечислить поддерживаемые паттерны и ограничение «версия только
  из явного имени файла; без гарантии полноты».

Тесты `tests/inventory.test.js`:
- положительный: HTML с несколькими script src известных библиотек →
  компоненты с точными версиями и `source: "script-url"`;
- отрицательный: `app.js`, `chunk-abc123.js`, `jquery.min.js` без версии →
  нет выдуманных версий; внешние CDN-URL распознаются по имени файла так же
  (без сетевых запросов), это зафиксировано в тесте;
- граничный: дубли/разные версии, `?v=1.2.3` (не считать версией имени
  файла), `jquery-3.5.1.min.js.map` не дублировать;
- интеграция с `matchAdvisories`/`cve.inventory`: компонент с версией
  сопоставляется с кэшем advisories как раньше.

Коммит:
`feat: определять версии клиентских JS-библиотек в инвентаре`

---

## U14 — E2E: API discovery на offline-фикстуре и опционально crAPI

Приоритет: 14 (лаборатория/CI; offline-часть не требует Docker, live —
опционально, как пункт 2 «Ближайших задач»).

Проблема:
- `tests/lab/e2e-scenarios.json` покрывает passive, HSTS, XSS, SQLi, но не
  API discovery; `tests/lab/fixture-server.js` не отдаёт OpenAPI/GraphQL,
  поэтому API-этап не проверяется E2E без Docker.

Изменение:
- `tests/lab/fixture-server.js`: добавить на фикстуре offline-маршруты
  `/openapi.json` (минимальная валидная OpenAPI-спека с `paths`) и
  `/graphql` (JSON с `data.__schema` для introspection) + страницу со
  ссылкой/JS-упоминанием `/openapi.json` (для U8).
- `tests/lab/e2e-scenarios.json`/`tests/lab/e2e.test.js`:
  - новый offline-сценарий `offline-api-discovery` (target `fixture`,
    `api: true`, `crawl: true` при необходимости, active false) с
    ожиданием находки `api.openapi.*` (low) и/или `api.graphql-introspection.*`;
  - проверить, что `api.json`/`summary.api.stats` содержат endpoint'ы;
  - опциональный Docker-сценарий `crapi-api-discovery` для профиля
    `full`/target `crapi` (пассивный: crawl/api/inventory, active false);
    если профиль full/стенд не поднят, сценарий не должен ломать
    `lab:e2e` (skip с понятным сообщением или отдельная группа).
- `tests/lab/e2e-runner.js`: при необходимости поддержать ожидания по
  артефактам/статам, но не ослаблять существующие проверки; все URL
  остаются loopback.
- `lab/README.md`/`README.md`: описать новые сценарии и как запускать
  (core vs full).

Тесты:
- `node --test tests/lab/e2e.test.js` (offline-часть без Docker);
- `node --test tests/lab.test.js` (валидность compose/манифеста);
- `npm run check` (Docker-сценарий отдельно: `npm run lab:up:full &&
  npm run lab:smoke`, при наличии Docker).

Коммит:
`test: расширить E2E-сценарии API discovery в лаборатории`

---

## Вне рамок этого плана

- Автоматическая эксплуатация, destructive-действия, активный перебор
  паролей сверх существующего double-opt-in `auth.default-creds`, активные
  параллельные запросы в `race.surface`, загрузка исполняемых файлов в
  `upload.probe` — не добавляются.
- Новые внешние сетевые зависимости (например, YAML-парсер) — только после
  отдельного согласования; в API discovery YAML-спеки не парсятся.
- Переименование существующих публичных id находок, изменение полей
  Finding v2, CLI-флагов, safe mode, scope guard, redaction и strict TLS
  при auth.
- Полная мультихостовость пассивных проверок (запуск checks на каждом
  поддомене) — отдельное крупное решение после U1–U12, если понадобится;
  текущий план сохраняет проверку базовой страницы и добавляет точечные
  поверхности (API/CORS/GraphQL).

## Шаблоны запуска сессий

U1:
```text
Прочитай PROJECT_STATE.md, AGENT_TASKS_DEEPENING.md (раздел U1) и проверь git status.
Запусти npm test.

TASK_ID    = U1
TASK_TITLE = усечение тела ответа в пассивных проверках (ERR_BODY_TOO_LARGE)
FILES      = lib/http.js, lib/checks/headers.js, lib/checks/cookies.js,
             lib/checks/cors.js, lib/checks/index.js, lib/checks/auth.js,
             tests/http.test.js, tests/checks-passive.test.js, tests/checks.test.js

Выполни только эту задачу по шагам из AGENT_TASKS_DEEPENING.md.
Добавь тесты, обнови PROJECT_STATE.md и notes/LEARNING.md, сделай коммит.
Если контекст ~70% — остановись после checkpoint.
```

U2:
```text
TASK_ID    = U2
TASK_TITLE = отмена зависших запросов проверок по таймауту
FILES      = lib/http.js, lib/checks/index.js, tests/http.test.js, tests/checks.test.js
```

U3:
```text
TASK_ID    = U3
TASK_TITLE = покрытие и ошибки проверок в HTML-отчёте
FILES      = lib/report.js, tests/report.test.js
```

U4:
```text
TASK_ID    = U4
TASK_TITLE = SPF/DMARC: лимит DNS-lookup, pct, rua
FILES      = lib/dns-audit.js (новый), scanner.js, lib/report.js,
             tests/dns-audit.test.js (новый), tests/report.test.js
```

U5:
```text
TASK_ID    = U5
TASK_TITLE = CAA, MTA-STS и TLS-RPT в DNS-аудите
FILES      = lib/dns-audit.js, scanner.js, lib/report.js,
             tests/dns-audit.test.js, tests/report.test.js
```

U6:
```text
TASK_ID    = U6
TASK_TITLE = проверка поддержки устаревших версий TLS
FILES      = lib/tls.js, tests/tls.test.js, lib/report.js
```

U7:
```text
TASK_ID    = U7
TASK_TITLE = JS-OSINT: форматы секретов и sourceMappingURL
FILES      = lib/js-osint.js (новый), web_scanner.js, tests/js-osint.test.js (новый),
             tests/smoke.test.js, tests/report.test.js
```

U8:
```text
TASK_ID    = U8
TASK_TITLE = API discovery из JS/краулера + поля requestBody
FILES      = lib/api.js, tests/api.test.js
```

U9:
```text
TASK_ID    = U9
TASK_TITLE = cors.policy на API-endpoint'ах из inventory
FILES      = lib/checks/cors.js, tests/checks-passive.test.js
```

U10:
```text
TASK_ID    = U10
TASK_TITLE = активная boolean-based SQLi (sqli.boolean)
FILES      = lib/checks/sqli.js, lib/checks/index.js,
             tests/checks-sqli.test.js, tests/checks.test.js
```

U11:
```text
TASK_ID    = U11
TASK_TITLE = auth.jwt: jku/jwk/x5u, подозрительный kid, долгий exp
FILES      = lib/checks/auth.js, tests/checks-auth.test.js
```

U12:
```text
TASK_ID    = U12
TASK_TITLE = GraphQL-мутации в upload.surface и race.surface
FILES      = lib/checks/upload.js, lib/checks/race.js,
             tests/checks-upload-race.test.js
```

U13:
```text
TASK_ID    = U13
TASK_TITLE = версии клиентских JS-библиотек в инвентаре
FILES      = lib/inventory.js, tests/inventory.test.js
```

U14:
```text
TASK_ID    = U14
TASK_TITLE = E2E: API discovery на offline-фикстуре и опционально crAPI
FILES      = tests/lab/fixture-server.js, lab/e2e-scenarios.json,
             tests/lab/e2e-runner.js, tests/lab/e2e.test.js, lab/README.md
```

## Definition of done для каждой сессии

- Новые тесты: положительный, отрицательный, граничный.
- До фикса целевой тест красный, после — зелёный (зафиксировать в ответе).
- `npm test` и `npm run check` зелёные; целевые тесты — отдельно.
- `git status` чистый, один атомарный коммит.
- Обновлены `PROJECT_STATE.md` и `notes/LEARNING.md`; при изменении
  поведения/ограничений — `README.md`.
- В ответе: текущее поведение, причина проблемы, diff и построчное
  объяснение; отметка о пройденных/упавших проверках.
