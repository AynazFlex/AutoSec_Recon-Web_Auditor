# План углубления разведки AutoSec Recon & Web Auditor (R1–R14)

Дата планирования: 2026-12-25
Старт реализации: следующая сессия.
Базовый коммит: `dfee9f9` (планирование), ветка `main`, рабочее дерево чистое.

Этот план **сфокусирован только на разведке (recon)** — сбор фактов и
расширение покрытия без активных атак и без изменения логики проверок.
Предыдущий широкий план U1–U14 (проверки, отчёт, лаборатория) заменён этим
документом. Не входят в очередь: фреймворк проверок, активные проверки,
переработка отчёта, Docker-лаборатория и её live-сценарии.

Подход тот же: **одна сессия — одна небольшая задача — один атомарный
коммит**, сначала тесты (красный результат), затем минимальное изменение
(зелёный результат), обновление `PROJECT_STATE.md` и `notes/LEARNING.md`.

## Зачем и что углубляем

Аудит кода и реальных артефактов (`scans/www_a7_ru`,
`scans/msc-invest_ru`, `scans/app_a7-agent_ru`, `scans/hrreshenie_ru`)
показал конкретные пробелы именно в разведке:

- `scanner.js`: DNS-аудит проверяет только наличие/несколько SPF и
  `p=...` DMARC. Нет лимита 10 DNS-lookup для SPF, `pct`, `rua`, CAA,
  MTA-STS и TLS-RPT (`lib/dns-audit.js` отсутствует, логика встроена в
  `auditMailDns`).
- `scanner.js`: takeover-аудит смотрит только прямой CNAME и считает
  любой отказ `resolve4`/`resolve6` доказательством «висячего» CNAME
  (`SERVFAIL`/таймаут тоже дают `takeoverRisk: true`); список
  fingerprint'ов зашит в `scanner.js`.
- `scanner.js`: `httpx` запускается с `-status-code -tech-detect`, но
  результат сохраняется сырыми строками (`https://www.a7.ru [200]
  [Envoy,HSTS,HTTP/3,Nginx]`); статусы, title, tech, CDN и сервер по
  хостам не структурированы.
- `lib/tls.js`: проверяются валидность/срок и фиксируется согласованный
  протокол, но нет проверки поддержки устаревших TLS 1.0/1.1 и сбора
  SAN-имён сертификата (пассивный источник дополнительных поддоменов).
- `web_scanner.js`: JS-OSINT смешан с записью summary в
  `scanJsContent`; ищутся общий `key/token` по энтропии и Telegram-токен;
  нет известных форматов (AWS, GitHub, Slack, Google, private key), нет
  разбора `//# sourceMappingURL=...` (только эвристика `<script>.map`).
- `lib/api.js`: `discoverApi` проверяет OpenAPI только по фиксированному
  `specPaths`; spec-URL из JS/краулера не добавляются. `parseOpenApiSpec`
  собирает `parameters`, но не имена полей `requestBody`/schemas.
- `lib/inventory.js`: `detectTechnologies` не извлекает версии клиентских
  библиотек из имён скриптов (`jquery-3.5.1.min.js` и т.п.), поэтому
  advisories по ним не могут сопоставиться.
- `lib/crawl.js`: `extractLinks` обходит только `<a>`/`<area href>`;
  `<iframe src>`, `<frame src>`, `<embed src>`, `<object data>`,
  `<meta http-equiv="refresh">` и `<base href>` не учитываются.
- `scanner.js`: XML `nmap` разбирается в двух местах
  (`generateMetasploitScript` и далее), теряются hostnames/CPE/tunnel;
  разбор не покрыт unit-тестами.
- `web_scanner.js`: `detectCMS` — цепочка `includes` по трём CMS на
  базовой странице, без cookie/заголовков/meta generator и без других
  распространённых CMS.
- `web_scanner.js`: результат `ffuf` разбирается inline, расширения
  файлов (`-e`) не поддерживаются; словарь всегда один.
- `tests/lab/fixture-server.js`: офлайн-фикстура не отдаёт OpenAPI,
  GraphQL и JS-скрипты, поэтому этапы crawl/JS/API/inventory не
  проверяются E2E без Docker.

### Карта разведочных аспектов

| Аспект | Задачи |
| --- | --- |
| DNS и почта | R1, R2 |
| Поддомены и takeover | R3 |
| Live-хосты (httpx) | R4 |
| TLS и сертификаты | R5, R6 |
| JS-OSINT и клиентские библиотеки | R7, R9 |
| API discovery | R8 |
| Краулер | R10 |
| Порты и сервисы (nmap) | R11 |
| CMS | R12 |
| FFUF | R13 |
| Офлайн E2E разведки | R14 |

## Общие правила

- Одна сессия — одна задача, один атомарный коммит.
- Сначала тесты (положительный, отрицательный, граничный) и красный
  результат, затем минимальное изменение и зелёный результат.
- После задачи: целевые тесты (`node --test tests/<file>.test.js`),
  `npm test`, `npm run check`.
- Сохранять ограничения: safe mode HTTP-клиента (`GET`/`HEAD`/`OPTIONS`),
  scope guard, redaction/маскирование секретов, strict TLS при auth,
  запрет auth по HTTP по умолчанию, `robots.txt` и существующие лимиты
  запросов/размера/времени. Новые активные запросы не добавлять; DNS/TLS
  проверки — только чтение/рукопожатие без отправки данных.
- Не менять: публичные id существующих находок, поля Finding v2,
  CLI-флаги (кроме явно указанных в задаче), формат `summary.json` для
  старых полей (новые поля только добавляются обратносовместимо).
- Новые зависимости не добавлять (YAML-парсер в R8 не вводится; YAML
  спеки не парсятся — ограничение фиксируется в README).
- Все новые строки/URL/имена из цели экранировать в HTML через
  `escapeHtml`, маскировать секреты через `redactText`/`redactUrl`/
  `redactFinding`; в summary/отчёт не сохранять сырые секреты, query-
  токены, значения полей форм, содержимое cookie.
- Обновлять `PROJECT_STATE.md`, `notes/LEARNING.md`; `README.md` — если
  меняется поведение/ограничения/конфиг. При ~70% контекста — остановиться
  и закоммитить частичное состояние с обновлённым `PROJECT_STATE.md`.
- Целевые тесты запускать отдельно; полный `npm test` — 300+ тестов.

## Порядок выполнения

1. R1 — SPF/DMARC: лимит DNS-lookup, `pct`, `rua`
2. R2 — CAA, MTA-STS, TLS-RPT в DNS-аудите
3. R3 — takeover: CNAME-цепочки, transient-ошибки, fingerprint'ы
4. R4 — структурированный инвентарь live-хостов из httpx
5. R5 — устаревшие версии TLS (TLS 1.0/1.1)
6. R6 — SAN и детали TLS-сертификатов в разведке
7. R7 — JS-OSINT: форматы секретов и `sourceMappingURL`
8. R8 — API discovery: spec-URL из JS/краулера и поля `requestBody`
9. R9 — версии клиентских JS-библиотек в инвентаре
10. R10 — краулер: iframe/frame/embed/object/meta refresh/base href
11. R11 — структурированный разбор Nmap (hostnames/CPE/сервисы)
12. R12 — CMS-детект по заголовкам/cookie/HTML/meta
13. R13 — FFUF: расширения и разбор JSON-результатов
14. R14 — офлайн E2E разведки (crawl/JS/API/inventory)

---

## R1 — SPF/DMARC: лимит DNS-lookup, `pct`, `rua`

Приоритет: 1 (почтовая разведка, полностью пассивно через DNS).

Проблема:
- Логика SPF/DMARC встроена в `auditMailDns` в `scanner.js`: нет
  подсчёта 10 DNS-lookup для SPF, `pct < 100` и отсутствия `rua` у
  DMARC не обнаруживаются. Unit-тестов нет.

Изменение:
- Новый `lib/dns-audit.js` (чистые функции, без сети):
  - `flattenTxtRecords(value)` — принимает плоский массив строк или
    массив массивов (как возвращает `dns.resolveTxt`), возвращает
    плоский массив строк без пустых;
  - `evaluateSpf(rawRecords, domain = "")` → `{ status, detail, lookups,
    findings }`. Статусы сохранить как раньше (`missing`/`critical`/
    `warning`/`ok`), id существующих находок не менять:
    `dns.spf.missing`, `dns.spf.multiple`, `dns.spf.plus-all`,
    `dns.spf.softfail`, `dns.spf.no-all`. Считать lookup-механизмы:
    `include:`, `a` (включая `a:domain`, `a/24`), `mx`, `ptr`,
    `exists:`, `redirect=`; не считать `ip4`, `ip6`, `all`, `exp=`.
    При `lookups > 10` добавить `dns.spf.lookup-limit` (severity
    `medium`, evidence — число lookup и сама запись).
  - `evaluateDmarc(rawRecords, domain = "")` → `{ status, detail, policy,
    pct, rua, findings }`. Сохранить `dns.dmarc.missing` и
    `dns.dmarc.none` (policy отсутствует или `none`). Парсить теги с
    пробелами и в любом регистре: `p=none|quarantine|reject`,
    `pct=<0..100>`, `rua=<...>`. Новые находки: `dns.dmarc.pct` (low,
    если `pct` задан и `< 100`), `dns.dmarc.no-rua` (info, если `rua`
    отсутствует или пуст). Значение `pct` без `p=`? обрабатывать как
    раньше (policy отсутствует → `dns.dmarc.none`).
- `scanner.js`: `auditMailDns` вызывает `evaluateSpf`/`evaluateDmarc`,
  пишет `scanSummary.dnsAudit.spf = { status, detail, lookups }` (поле
  `lookups` только если есть) и `dmarc = { status, detail, policy, pct,
  rua }`, добавляет findings через `add(...)`. Сетевые вызовы и
  `dns.resolveTxt` не менять (никаких новых запросов).
- `lib/report.js`: в DNS-секции минимально показать `lookups`, `pct`,
  `policy`, `rua` (если есть; через `escapeHtml`); старые summary без
  полей рендерятся как раньше.
- `README.md`: описать новые проверки и ограничение «только чтение DNS».

Тесты:
- `tests/dns-audit.test.js` (новый):
  - положительный: SPF 11 lookup-механизмов → `dns.spf.lookup-limit`,
    `lookups === 11`; DMARC `pct=50` → `dns.dmarc.pct`; DMARC без
    `rua` → `dns.dmarc.no-rua`;
  - отрицательный: 0/1/2 SPF-записи, `+all`/`~all`/`?all`,
    отсутствие `all`, нормальный SPF ≤10 lookup, DMARC `pct=100` и
    `rua=mailto:...` → новых находок нет; существующие id сохранены;
  - граничный: ровно 10 lookup — без находки, 11 — с находкой;
    `ip4:/ip6:/all/exp=` не считаются; `a:host/24`, `mx/24`, `ptr`,
    `exists:%{i}.x`, `redirect=_spf.x`, несколько `include` учитываются;
    `dns.resolveTxt`-подобный массив массивов; регистр/пробелы в DMARC;
    `pct=0`, `pct` отсутствует; `rua=` пустой.
- `tests/report.test.js`: новые поля DNS отображаются и экранируются
  (`<img onerror>`), старый `dnsAudit` без новых полей не ломает отчёт.
- `scanner.js`: только wiring; проверить `node --check scanner.js`.

Документация/коммит:
- `README.md`, `PROJECT_STATE.md`, `notes/LEARNING.md`.
- Коммит: `feat: углубить DNS-аудит SPF и DMARC`

---

## R2 — CAA, MTA-STS, TLS-RPT в DNS-аудите

Приоритет: 2 (пассивный DNS-контекст; без HTTP-запросов к политикам).

Проблема:
- Нет проверки CAA (`resolveCaa`), TXT `_mta-sts.<domain>`
  (`v=STSv1`) и `_smtp._tls.<domain>` (`v=TLSRPTv1`).

Изменение:
- `lib/dns-audit.js`:
  - `evaluateCaa(records, domain)` → `{ status, detail, findings }`:
    принимает массив строк/объектов Node (`issue`, `issuewild`,
    `iodef`, `critical`); нет записей → `status: "missing"`,
    `dns.caa.missing` (low, evidence — domain); есть → `ok`, detail с
    краткими тегами (без секретов);
  - `evaluateMtaSts(rawTxt, domain)` → `{ status, detail, findings }`:
    ищет TXT с `v=STSv1` (регистр/пробелы), нет → `dns.mta-sts.missing`
    (low); есть → `ok`, detail явно указывает «DNS-запись есть,
    HTTPS-политика не проверялась»;
  - `evaluateTlsRpt(rawTxt, domain)` → `{ status, detail, findings }`:
    ищет `v=TLSRPTv1`, нет → `dns.tls-rpt.missing` (info).
- `scanner.js`: в `auditMailDns` (или отдельной `auditTransportDns` рядом)
  вызвать `dns.resolveCaa(TARGET_DOMAIN)` с graceful fallback (проверка
  `typeof dns.resolveCaa === "function"`, ошибки не роняют скан),
  `dns.resolveTxt("_mta-sts." + domain)` и
  `dns.resolveTxt("_smtp._tls." + domain)`. Результаты в
  `scanSummary.dnsAudit.caa/mtaSts/tlsRpt`; findings через `add`.
  **Не запрашивать** `https://mta-sts.<domain>/.well-known/mta-sts.txt`
  и не делать новых HTTP-запросов.
- `lib/report.js`: в DNS-секции показать статусы/detail CAA, MTA-STS,
  TLS-RPT (экранирование); если полей нет — блок не ломает отчёт.
- `README.md`: новые DNS-находки и ограничение «проверяется только
  наличие DNS-записи, политика MTA-STS вручную».

Тесты:
- `tests/dns-audit.test.js`:
  - положительный: CAA `issue "letsencrypt.org"` → ok; MTA-STS
    `v=STSv1; id=...` → ok; TLS-RPT `v=TLSRPTv1; rua=mailto:...` → ok;
  - отрицательный: пустые/`null`/мусорные TXT → соответствующие
    находки; CAA-записи без `issue` всё равно считаются наличием;
  - граничный: массивы массивов TXT и плоские строки; регистр и пробелы;
    `v=STSv1` не путается с `v=spf1`; объекты CAA с `critical`/`issuewild`;
    отсутствие `dns.resolveCaa` не падает.
- `tests/report.test.js`: новые DNS-поля отображаются/экранируются,
  пустой/старый `dnsAudit` безопасен.

Документация/коммит:
- `README.md`, `PROJECT_STATE.md`, `notes/LEARNING.md`.
- Коммит: `feat: проверять CAA, MTA-STS и TLS-RPT в DNS-аудите`

---

## R3 — takeover: CNAME-цепочки, transient-ошибки, fingerprint'ы

Приоритет: 3 (качество поддоменов; снижает ложные critical-находки).

Проблема:
- `auditSubdomainTakeover` в `scanner.js` проверяет только прямой CNAME,
  fingerprint-список зашит в файл, а любой reject от `resolve4`/`resolve6`
  (включая `SERVFAIL`/таймаут) помечается как `takeoverRisk: true`.

Изменение:
- Новый `lib/takeover.js`:
  - `CLOUD_FINGERPRINTS` — расширяемый массив `{ name, pattern }`;
    сохранить текущие GitHub Pages, Heroku, S3 (+ legacy), Azure,
    Zendesk, Shopify, Bitbucket, Netlify, Vercel, Surge, Unbounce и
    добавить консервативные известные SaaS-паттерны (например, S3
    website, Fastly, Pantheon, Ghost, Readme.io, Statuspage) с
    комментарием, что список требует сопровождения;
  - `resolveTakeover(subdomain, { resolveCname, resolve4, resolve6, maxDepth
    = 5 })` → массив/объект с `{ subdomain, cname, provider,
    takeoverRisk, chain, reason }`: идти по CNAME-цепочке до 5 шагов,
    обнаруживать цикл; провайдер определять по конечному (или
    совпавшему) CNAME; `takeoverRisk: true` только если цель провайдера
    реально不存在 (ошибки `ENOTFOUND`, `ENODATA`, `NXDOMAIN` и нет
    A/AAAA); `SERVFAIL`, `ETIMEOUT`/`ETIMEDOUT`, `ECONNREFUSED`, прочие
    временные ошибки → `takeoverRisk: false`, `reason:
    "unresolved-transient"`; успешное разрешение A/AAAA → false;
  - `buildTakeoverFinding(entry)` или findings в результате с прежним
    id `takeover.<subdomain>`, severity `high/critical` (как сейчас
    critical), evidence содержит цепочку CNAME → terminal и провайдера,
    remediation сохранить.
- `scanner.js`: удалить локальный `CLOUD_FINGERPRINTS` и логику;
  использовать `resolveTakeover` с `dns.resolveCname/resolve4/resolve6`
  (или инжектируемыми обёртками), записывать `dnsAudit.cnames` с
  прежними полями + `chain`/`reason`, findings через `add`.
  Сохранить прежний id `takeover.<subdomain>`.
- `README.md`: описать цепочки, отличие подтверждённого takeover от
  временной ошибки DNS.

Тесты `tests/takeover.test.js` (новый):
- положительный: прямой CNAME на GitHub Pages, NXDOMAIN → confirmed
  `takeoverRisk: true` и id `takeover.sub.example.com`;
- отрицательный: валидный CNAME с A-записью; неизвестный провайдер;
  CNAME без fingerprint → нет находки;
- граничный: цепочка из 2–3 CNAME с NXDOMAIN на конце; цикл CNAME;
  временная ошибка (`SERVFAIL`/`ETIMEDOUT`) → `takeoverRisk: false` и
  нет critical-находки; `ENODATA` при отсутствии A/AAAA; пустой список
  CNAME; лимит глубины; `resolveCname` бросает ошибку;
- `tests/report.test.js`: новые поля cnames (`chain`/`reason`)
  экранируются и не ломают старый формат.

Документация/коммит:
- `README.md`, `PROJECT_STATE.md`, `notes/LEARNING.md`.
- Коммит: `feat: углубить проверку subdomain takeover`

---

## R4 — структурированный инвентарь live-хостов из httpx

Приоритет: 4 (реальные данные httpx сейчас теряются).

Проблема:
- `scanner.js` запускает `httpx` с `-status-code -tech-detect`, но
  `scanSummary.liveHosts` — только сырые строки; статус, title, tech,
  CDN, webserver, host/ip не попадают в структурированный отчёт.

Изменение:
- Новый `lib/httpx.js` (чистый парсер, без сети):
  - `parseHttpxOutput(text, { domain = "", maxHosts = 500 } = {})` →
    массив `{ url, status, title, tech, webserver, cdn, host, ip }`;
    основной формат — JSON Lines (`{"url":...,"status_code":...,
    "title":...,"tech":[...],"webserver":...,"cdn":...,"host":...,
    "ip":...}`), fallback для старых строк `url [status] [tech]`;
    обрезать строки/массивы, дедуплицировать по URL, отфильтровывать
    хосты вне `domain` (если `domain` задан) и не более `maxHosts`;
    никакие сырые заголовки/тела/значения query не сохранять (URL без
    query/fragment или через `redactUrl`).
- `scanner.js`: запустить `httpx` с `-json` (при этом оставить
  `-status-code -tech-detect -no-color` и лимиты), читать `liveFile`
  через `parseHttpxOutput(..., { domain: TARGET_DOMAIN })`. Сохранить
  обратносовместимый `scanSummary.liveHosts` (строки с URL, как ждёт
  `web_scanner.js`/`lib/tls.js`) и добавить `scanSummary.hosts` —
  структурированный массив. Если JSON-парсинг не дал результатов —
  fallback на старые строки, скан не падает.
- `lib/report.js`: минимальная таблица «Живые хосты» (`hosts`) со
  статусом/title/tech/webserver/CDN, всё через `escapeHtml`; при
  отсутствии `hosts` — прежнее поведение.
- `README.md`: описать `summary.hosts` и ограничение (только поля,
  которые вернул httpx; без заголовков/тел).

Тесты `tests/httpx.test.js` (новый):
- положительный: JSONL с 2 хостами, tech-массивом, CDN, webserver,
  status/title → корректные поля, дубли URL схлопнуты, `domain`-фильтр
  оставляет `app.example.com`, но не `evil.example.com.other`;
- отрицательный: пустой текст, битые JSON-строки, только `url` без
  обязательных полей, внешний домен при заданном `domain` → пустой
  результат/без исключения;
- граничный: fallback старого формата `https://a.example.com [200]
  [Nginx]`; URL с `?token=secret` не сохраняет секрет; > maxHosts;
  нестроковые/огромные поля обрезаются.
- `tests/report.test.js`: таблица `hosts` экранирует XSS и стабильна
  без `hosts`.

Документация/коммит:
- `README.md`, `PROJECT_STATE.md`, `notes/LEARNING.md`.
- Коммит: `feat: структурировать live-хосты из httpx`

---

## R5 — устаревшие версии TLS (TLS 1.0/1.1)

Приоритет: 5 (TLS-разведка; без false-positive при отказе клиента).

Проблема:
- `checkTlsHost` проверяет валидность/срок сертификата и фиксирует
  согласованный протокол, но не проверяет, принимает ли сервер
  TLS 1.0/1.1 наряду с TLS 1.2/1.3.

Изменение:
- `lib/tls.js`:
  - `probeWeakProtocols(target, options = {})` — пытается TLS-handshake
    с `minVersion`/`maxVersion` TLSv1.0 и TLSv1.1 по отдельности
    (короткий таймаут, по умолчанию 2500 мс; `servername = hostname`,
    порт из target/443, `rejectUnauthorized: false` только для
    определения поддержки протокола, без HTTP-данных и без auth);
    поддерживает инжектируемый `connect` для детерминированных тестов;
    успешный handshake → `{ supported: ["TLSv1", "TLSv1.1"], ... }`,
    отказ/ошибка/таймаут → пустой список без ложной находки;
  - в `checkAllTls` (web_scanner.js) после `checkTlsHost` для валидных
    TLS-хостов запускать probe с ограничением конкурентности/таймаута,
    добавлять `weakProtocols: string[]` в объект `tlsHosts`; ошибки
    probe не роняют этап и не превращают хост в невалидный;
  - `buildTlsFindings`: при непустом `weakProtocols` добавлять находку
    `tls.weak-protocol:<host>` severity `medium`, confidence `medium`,
    evidence с хостом и протоколами, рекомендация отключить TLS < 1.2;
    прежние id `tls.*`/`web.https.unavailable:*` не менять.
- `lib/report.js`: в таблице TLS-хостов показать weak-протоколы
  (экранирование); старые `tlsHosts` без поля рендерятся как раньше.
- `README.md`: ограничение «эвристика зависит от OpenSSL/Node; пустой
  результат не гарантирует отключение старых протоколов».

Тесты `tests/tls.test.js`:
- положительный: mock `connect` успешно завершает handshake для
  TLSv1.1 → `supported` содержит `TLSv1.1`; `buildTlsFindings` создаёт
  `tls.weak-protocol:a.example.com` medium;
- отрицательный: `ECONNREFUSED`/таймаут/ошибка handshake для всех
  попыток → пустой список, нет находки; TLSv1.2/1.3 не считаются weak;
- граничный: поддержка только TLSv1.0/TLSv1.1/оба; дубли протоколов;
  таймаут probe не роняет `checkAllTls`; `weakProtocols: []` не даёт
  находки; IPv6/нестандартный порт в target.
- `tests/report.test.js`: weak-протоколы отображаются и экранируются.

Документация/коммит:
- `README.md`, `PROJECT_STATE.md`, `notes/LEARNING.md`.
- Коммит: `feat: проверять поддержку устаревших версий TLS`

---

## R6 — SAN и детали TLS-сертификатов в разведке

Приоритет: 6 (пассивное расширение поддоменов из сертификатов).

Проблема:
- `certificateDetails` в `lib/tls.js` сохраняет issuer/subject/validity/
  protocol, но не SAN; SAN-имена — ценный источник дополнительных
  поддоменов, который сейчас теряется.

Изменение:
- `lib/tls.js`:
  - `parseSubjectAltNames(value)` — разбирает `subjectaltname`
    (`DNS:a.example.com, DNS:*.example.com, IP Address:...`), возвращает
    только DNS-имена, уникальные, lower-case, обрезанные, до 50;
  - `certificateDetails` добавляет `san: [...]` в результат
    `checkTlsHost` (не ломая существующие поля);
  - `collectCertSubdomains(results, scope, { max = 100 } = {})` —
    собирает конкретные same-scope DNS-имена из `san` (исключает
    wildcard `*.`, IP, внешние домены через `scope.allowsUrl` или
    проверку домена), сортирует/дедуплицирует.
- `web_scanner.js`: после `checkAllTls` записать
  `scanSummary.certSubdomains = collectCertSubdomains(results, scope)`.
  **Не добавлять** SAN-хосты автоматически в `liveHosts`, HTTP-проверки
  или TLS-пробы в этой задаче (это только пассивный кандидат для
  следующего запуска/ручной проверки; сетевой поверхности не расширяем).
- `lib/report.js`: показать SAN-кандидатов (`certSubdomains`) и/или SAN
  в TLS-секции с экранированием; при отсутствии поля — без изменений.
- `README.md`: описать поле, ограничение «SAN не проверяются
  автоматически в этом прогоне».

Тесты `tests/tls.test.js`:
- положительный: `parseSubjectAltNames("DNS:A.Example.com,
  DNS:*.example.com, IP Address:127.0.0.1")` → `["a.example.com",
  "*.example.com"]`; `collectCertSubdomains` с scope оставляет
  `a.example.com`, исключает `evil.com`;
- отрицательный: отсутствующий/пустой SAN, только IP/email, чужие
  домены → пустой список; wildcard не разворачивается в конкретные;
- граничный: пробелы/дубли/верхний регистр, >50 имён обрезаются,
  `scope` отсутствует (фильтр по домену), невалидный URL в `scope`.
- `tests/report.test.js`: `certSubdomains` экранируются, старый
  `tlsHosts` без `san` не ломает рендер.

Документация/коммит:
- `README.md`, `PROJECT_STATE.md`, `notes/LEARNING.md`.
- Коммит: `feat: собирать SAN-имена TLS-сертификатов`

---

## R7 — JS-OSINT: форматы секретов и `sourceMappingURL`

Приоритет: 7 (discovery секретов; все значения только маскированно).

Проблема:
- `scanJsContent` в `web_scanner.js` ищет только обобщённый
  `secret/api_key/token` с энтропией и Telegram-токен; известные форматы
  ключей пропускаются. Source maps ищутся только добавлением `.map`
  к URL скрипта, директива `sourceMappingURL` не разбирается.

Изменение:
- Новый `lib/js-osint.js` (чистые функции):
  - `scanJsSecrets(content)` → массив групп `{ type, kind, severity,
    matches: [masked...] }`; паттерны:
    AWS Access Key ID `AKIA[0-9A-Z]{16}`;
    GitHub token `gh[pousr]_[A-Za-z0-9]{20,}`;
    Slack token `xox[baprs]-...`;
    Google API key `AIza[0-9A-Za-z_-]{35}`;
    приватный ключ `-----BEGIN ... PRIVATE KEY-----` (без тела ключа);
    сохранить обобщённый `Potential Key` с порогом энтропии и Telegram.
    Любое совпадение заменяется на `[redacted]`/`[redacted-<kind>]`;
    сырые значения не возвращаются и не пишутся в summary/evidence.
  - `extractSourceMapUrl(content, scriptUrl)` — находит
    `//# sourceMappingURL=...` и `/*# sourceMappingURL=... */`,
    возвращает абсолютный URL только same-origin (как и скрипт),
    отбрасывая `data:`, внешние URL и невалидные значения.
- `web_scanner.js`:
  - `scanJsContent` использовать `scanJsSecrets`; сохранить формат
    `scanSummary.jsSecrets` (`{ script, type, matches }`) и прежние id
    `js.key.<script>`/`js.telegram.<script>` для существующих типов;
    для новых форматов добавлять стабильные находки
    `js.secret.<kind>.<redacted-script-url>` (severity по типу, не ниже
    high для ключей/AWS/GitHub/Slack/Google/private key) с
    маскированным evidence;
  - source maps: для каждого скрипта брать URL из
    `extractSourceMapUrl`; если директивы нет — сохранить fallback
    `<script>.map`, но не загружать один URL дважды; скачивание через
    существующий `fetchText`/лимиты, внешние source map не запрашивать;
  - `extractJsEndpoints` оставить как есть (R8 использует его данные).
- `README.md`: перечислить форматы, правило «сырые секреты не
  сохраняются», ограничение source maps.

Тесты `tests/js-osint.test.js` (новый):
- положительный: каждый формат → группа с `kind`, в `matches` есть
  маскированный маркер и нет исходного секрета; Telegram/`Potential Key`
  с высокой энтропией;
- отрицательный: обычный текст, короткие токены, низкая энтропия,
  случайные строки → пустой результат, ложных `Potential Key` нет;
- граничный: ключ на границе длины; несколько ключей одного типа;
  `sourceMappingURL` с относительным путём, абсолютным same-origin,
  `data:`/внешним URL, в блочном комментарии `/*# ... */`, с query;
  дубли source map URL.
- `tests/smoke.test.js`/`tests/report.test.js`: регрессия на отсутствие
  сырых секретов в summary/HTML.

Документация/коммит:
- `README.md`, `PROJECT_STATE.md`, `notes/LEARNING.md`.
- Коммит: `feat: расширить JS-OSINT паттерны секретов и source maps`

---

## R8 — API discovery: spec-URL из JS/краулера и поля `requestBody`

Приоритет: 8 (discovery API; без новых зависимостей и без YAML).

Проблема:
- `discoverApi` проверяет только фиксированный `specPaths`; URL'ы вида
  `/api/openapi.json`, найденные в JS/краулере, не парсятся как спеки
  (хотя `buildApiCandidates` уже использует JS/crawl для endpoint-проб).
- `parseOpenApiSpec` собирает только `parameters`; имена полей
  `requestBody`/schema не попадают в `parameters` операции.

Изменение:
- `lib/api.js`:
  - в `discoverApi` собрать дополнительные spec-кандидаты из
    `jsEndpoints` и `crawl.links`/`crawl.forms`: только same-origin,
    пути, похожие на спецификацию (`openapi|swagger|api-docs` с
    `.json`/без расширения или `.json` рядом с API-путём), дедупликация
    с `specPaths`, лимит дополнительных кандидатов (например, 10);
    проверять теми же GET через `request`, с `respectRobots`,
    `maxSpecBytes` и `maxSpecPaths`; YAML-ответы не парсить (JSON-
    парсер вернёт null) — зафиксировать ограничение;
  - у найденных `openapi` сохранять `source`: `"path"` / `"js"` /
    `"crawl-link"` / `"crawl-form"` (не ломая существующие поля);
  - `parseOpenApiSpec` расширить `collectParameters`: имена полей
    `requestBody.content[*].schema` (через локальные `$ref`, глубина
    до 2, лимит), ключи `example` (только ключи, не значения),
    Swagger 2.0 `in: body` schema properties и `formData` names;
    включать в `parameters` операции без значений и секретов.
- `web_scanner.js`: уже передаёт `jsEndpoints`/`crawl` в `discoverApi`;
  проверить, что `api.json`/`summary.api` получает `source` без
  изменения формата старых полей.
- `lib/report.js` (минимально): если отображается таблица OpenAPI,
  показать `source` экранированно (не обязательно менять вёрстку).
- `README.md`: новые источники спеков и ограничение «YAML не
  парсится без отдельной зависимости».

Тесты `tests/api.test.js`:
- положительный: JS endpoint `/api/openapi.json` + JSON-спека →
  `openapi[0].source === "js"`, находка `api.openapi.*`; ссылка
  краулера на `/swagger.json` → `source: "crawl-link"`; Swagger 2
  `formData`/`body` и OpenAPI `requestBody` с `$ref` → имена полей в
  `parameters`, значения/секреты отсутствуют;
- отрицательный: robots disallow, внешний URL, битый JSON, не-OpenAPI
  JSON → не парсится и не даёт находку; YAML-ответ не ломает
  `discoverApi`; дубли spec URL не дают дублей;
- граничный: циклический `$ref`, глубокая schema-вложенность,
  `example` без ключей, пустой `requestBody`, лимит доп. кандидатов.

Документация/коммит:
- `README.md`, `PROJECT_STATE.md`, `notes/LEARNING.md`.
- Коммит: `feat: углубить API discovery за счёт JS/краулера и requestBody`

---

## R9 — версии клиентских JS-библиотек в инвентаре

Приоритет: 9 (inventory/CVE-контекст; только точные версии из имён).

Проблема:
- `detectTechnologies` определяет серверные компоненты/фреймворки, но
  не извлекает версии клиентских библиотек из `<script src>`/имён
  чанков (`jquery-3.5.1.min.js`, `lodash-4.17.21.js`,
  `bootstrap-4.6.0.bundle.js`, `moment-2.29.4.min.js`,
  `handlebars-4.7.7.min.js`, `vue-2.6.14.min.js`), поэтому advisories
  и `cve.inventory` их не видят.

Изменение:
- `lib/inventory.js`:
  - экспортировать `extractClientLibraryComponents(html, baseUrl = "")`;
    разбирать script/preload URL (включая внешние CDN как источник
    данных, без сетевых запросов), распознавать ограниченный список:
    `jquery`, `lodash`, `bootstrap`, `moment`, `handlebars`, `vue`,
    `react`, `underscore` — только при явном имени и версии
    `x.y[.z]` в имени файла; нормализовать имя пакета для advisories;
  - компонент `{ name, version, source: "script-url", confidence:
    "medium", ecosystem: "npm" }`; дедупликация/слияние через
    существующий `addComponent` (более надёжный источник/версия
    приоритетнее, конфликт версий не терять молча — фиксировать
    первое/наиболее точное правило и покрыть тестом);
  - в `buildInventory` добавлять эти компоненты к результату
    `detectTechnologies` до `matchAdvisories`; не угадывать версии по
    содержимому чанков и не создавать CVE без точного совпадения кэша.
- `tests/inventory.test.js`:
  - положительный: HTML с несколькими script src → компоненты с
    точными версиями и `source: "script-url"`; интеграция
    `matchAdvisories`/`buildInventoryFindings`;
  - отрицательный: `app.js`, `chunk-abc123.js`, `jquery.min.js` без
    версии, `?v=1.2.3` (query не версия), `.js.map` → нет выдуманных
    версий;
  - граничный: дубли/разные версии, внешний CDN (распознаётся, но не
    запрашивается), `bootstrap.bundle.min.js` без версии, регистр.
- `tests/report.test.js`: source/version компонентов отображаются и
  экранируются (если меняется рендер; иначе проверить обратную
  совместимость).

Документация/коммит:
- `README.md`, `PROJECT_STATE.md`, `notes/LEARNING.md`.
- Коммит: `feat: определять версии клиентских JS-библиотек в инвентаре`

---

## R10 — краулер: iframe/frame/embed/object/meta refresh/base href

Приоритет: 10 (расширение покрытия URL без отправки форм).

Проблема:
- `extractLinks` в `lib/crawl.js` видит только `<a>`/`<area href>`;
  страницы, на которые ведут `<iframe>`, `<frame>`, `<embed>`,
  `<object data>`, `<meta http-equiv="refresh">`, не обходятся, а
  `<base href>` не учитывается при разрешении относительных ссылок.

Изменение:
- `lib/crawl.js`:
  - `extractLinks(html, baseUrl)` расширить: учитывать первый
    валидный `<base href>` как базу для разрешения относительных URL
    (сам `<base>` не становится ссылкой); добавить `iframe[src]`,
    `frame[src]`, `embed[src]`, `object[data]`,
    `meta[http-equiv="refresh"][content]` (разбор `url=` без
    выполнения), сохранить пропуск `#`, `javascript:`, `mailto:`,
    `tel:`, `data:`, `blob:`; дедупликация/удаление fragment как
    раньше;
  - `crawlSite` автоматически получает новые ссылки через
    `extractLinks`, продолжает соблюдать `respectRobots`, origin,
    `maxDepth`/`maxLinks`/`maxPages`; формы не отправляются.
- `tests/crawl.test.js`:
  - положительный: iframe/object/embed/meta refresh/base href →
    корректные абсолютные URL, вложенные страницы обходятся;
  - отрицательный: `javascript:`, `data:`, внешний origin, битый
    refresh без url, пустой `<base>` → игнорируются;
  - граничный: `<base href="/sub/">` меняет разрешение относительных
    ссылок; meta refresh с кавычками/без кавычек/`0;URL=...`;
    дубли ссылок; robots Disallow для iframe-цели.
- `README.md`: перечень поддерживаемых источников URL и ограничение
  «только same-origin, без исполнения JS/форм».

Документация/коммит:
- `README.md`, `PROJECT_STATE.md`, `notes/LEARNING.md`.
- Коммит: `feat: расширить источники URL в краулере`

---

## R11 — структурированный разбор Nmap (hostnames/CPE/сервисы)

Приоритет: 11 (порты/сервисы и корреляция с хостами).

Проблема:
- В `scanner.js` XML Nmap разбирается дважды
  (`generateMetasploitScript` и основной цикл), теряются hostnames,
  CPE, tunnel/method/extra info; логика не покрыта unit-тестами.

Изменение:
- Новый `lib/nmap.js`:
  - `parseNmapXml(xml, { maxHosts = 500, maxPorts = 5000 } = {})` →
    `{ hosts: [{ ip, hostnames: [], ports: [{ port, state, service,
    product, version, extraInfo, tunnel, method, cpe }] }],
    openPorts: [{ ip, port, service, product, version, ... }] }`;
    xml2js уже в зависимостях; нормализовать одиночные объекты и
    массивы, фильтровать `state === "open"`, брать IPv4-адрес хоста,
    ограничивать объёмы, при ошибке парсинга возвращать пустые
    структуры (или явную ошибку — зафиксировать контракт);
  - `buildMetasploitCommands(hosts)`/`appendSearch` — при необходимости
    вынести генерацию поисковых команд из XML-структуры (без изменения
    формата `.rc`, санитизация через `safeForRc`), либо оставить
    генератор в scanner и использовать общий парсер.
- `scanner.js`: заменить оба ручных разбора на `parseNmapXml`;
  `openPorts` сохранить с прежними полями `ip/port/service/product/
  version` (+ новые необязательные `hostnames/cpe/tunnel`), добавить
  `scanSummary.nmapHosts`; `evaluateOpenPorts` и TUN/VPN guard не
  менять; поведение при отсутствии/пустом XML сохранить.
- `lib/report.js`: в таблице портов минимально показать hostnames/CPE
  при наличии (экранирование); старые `openPorts` без новых полей
  рендерятся как раньше.
- `README.md`: описать новые поля `openPorts`/`nmapHosts`.

Тесты `tests/nmap.test.js` (новый):
- положительный: XML с 2 хостами, IPv4/IPv6, hostnames, открытыми
  портами и сервисами/версиями/CPE → корректные `hosts`/`openPorts`;
- отрицательный: пустой XML, только закрытые порты, нет `host`/
  `ports`, некорректный XML → пустые структуры без исключения;
- граничный: одиночный `host`/`port` (не массив); несколько адресов
  у хоста — выбирается IPv4; лимиты `maxHosts`/`maxPorts`; TUN-пропуск
  не затрагивается; санитизация RC-строк (перевод строки/кавычки).
- `tests/report.test.js`: новые поля портов/экранирование.

Документация/коммит:
- `README.md`, `PROJECT_STATE.md`, `notes/LEARNING.md`.
- Коммит: `feat: структурировать разбор Nmap в разведке`

---

## R12 — CMS-детект по заголовкам/cookie/HTML/meta

Приоритет: 12 (CMS-разведка; без новых запросов).

Проблема:
- `detectCMS` в `web_scanner.js` использует только `html.includes` для
  Next.js/WordPress/1C-Bitrix; не учитывает cookie, заголовки, meta
  generator, Drupal/Joomla/Shopify/Nuxt и другие признаки.

Изменение:
- Новый `lib/cms.js` (чистые функции):
  - `detectCms({ html = "", headers = {}, cookies = "" })` →
    `{ primary, detected: [{ name, confidence, source }] }`;
    признаки: Next.js (`/_next/`, `__NEXT_DATA__`, `turbopack`),
    WordPress (`wp-content`, `wp-includes`, generator WordPress,
    `X-Powered-By: WordPress`), 1C-Bitrix (`/bitrix/`, generator),
    Drupal (`X-Drupal-Cache`, `sites/default/files`, generator Drupal),
    Joomla (`/media/jui/`, generator Joomla), Shopify
    (`cdn.shopify.com`, `X-Shopify-Stage`), Nuxt (`/_nuxt/`,
    `__NUXT__`), Tilda/другие явные маркеры — без угадывания по
    общему HTML; приоритет и `confidence` зафиксировать в коде;
  - `primary`: первый/наиболее вероятный CMS, иначе
    `"Custom / Static HTML"`; принимать заголовки в любом регистре.
- `web_scanner.js`: использовать `detectCms` в `detectCMS(baseUrl)`;
  сохранить `scanSummary.cms` (строка как раньше), добавить
  `scanSummary.cmsDetails = detected`; `server` брать из
  `response.headers.server` как раньше; запросов не добавлять.
- `lib/report.js`: при наличии `cmsDetails` показать список/уверенность
  (экранирование), при отсутствии — прежняя строка.
- `README.md`: список признаков и ограничение «эвристика, не
  доказательство».

Тесты `tests/cms.test.js` (новый):
- положительный: HTML/заголовки/cookie/meta для Next.js, WordPress,
  1C-Bitrix, Drupal, Joomla, Shopify, Nuxt, Tilda → корректный
  `primary` и `detected`; регистр заголовков;
- отрицательный: обычный HTML/ASP.NET/React без CMS-маркеров →
  `Custom / Static HTML` и пустой/безложный список; мусорные/
  нестроковые поля не падают;
- граничный: несколько CMS-маркеров (приоритет), пустой HTML,
  генератор в meta, cookie `wordpress_*`, `X-Powered-By` как массив.
- `tests/report.test.js`: `cmsDetails` экранируется, старый summary
  без `cmsDetails` не ломает отчёт.

Документация/коммит:
- `README.md`, `PROJECT_STATE.md`, `notes/LEARNING.md`.
- Коммит: `feat: углубить определение CMS по признакам`

---

## R13 — FFUF: расширения и разбор JSON-результатов

Приоритет: 13 (контент-разведка; опционально, по умолчанию поведение
не меняется).

Проблема:
- `web_scanner.js` разбирает `ffuf_out.json` inline и сохраняет только
  `url/status/length/redirectLocation/contentType`; расширения файлов
  (`-e`) не поддерживаются, поэтому `.bak`/`.old`/`.php` и т.п. не
  ищутся.

Изменение:
- `lib/ffuf.js` (новый, чистый):
  - `parseFfufJson(text, { maxResults = 500 } = {})` → массив
    `{ url, status, length, redirectLocation, contentType, words, lines,
    durationMs, input, position }` (только безопасные поля из JSON,
    без сырых тел/заголовков; лимит и дедупликация по URL);
  - `normalizeFfufExtensions(value)` → нормализованный список
    расширений (без точек/пробелов, `[a-z0-9]{1,10}`, уникальные,
    лимит 20);
  - при необходимости `buildFfufArgs`/`formatExtensionArg` для
    тестируемой сборки `-e` (без изменения существующих аргументов).
- `lib/config.js`: в `DEFAULT_CONFIG.ffuf` добавить `extensions: []`
  (и при необходимости `maxResults: 500`); нормализовать
  `config.ffuf.extensions` через `normalizeFfufExtensions` при загрузке
  конфига; CLI-флаги **не добавлять** (настройка через config.json).
- `web_scanner.js`: если `config.ffuf.extensions` непуст, добавить в
  аргументы ffuf `-e` со списком; разбор JSON через `parseFfufJson`
  (при ошибке — лог и прежний пустой результат); `buildFuzzFindings`
  и формат `fuzzResults` не ломать.
- `config.json`/`README.md`: описать `ffuf.extensions` (по умолчанию
  пусто — поведение как раньше; непустой список увеличивает число
  запросов и требует согласования/лимитов) и `maxResults`.

Тесты `tests/ffuf.test.js` (новый) и `tests/config.test.js`:
- положительный: `parseFfufJson` с 2 результатами (включая words/
  lines/duration) → корректные поля; `normalizeFfufExtensions([".PHP",
  "bak", "php", "bad/ext", ""])` → `["php", "bak"]`;
- отрицательный: пустой/битый JSON, `results` не массив, внешний/
  пустой URL → пустой результат/без исключения; extensions по
  умолчанию `[]` и ffuf не получает `-e`;
- граничный: >maxResults, дубли URL, status строкой/числом; конфиг с
  `extensions` нормализуется; `ffuf` без расширений вызывает `buildArgs`
  без `-e`; maxResults не превышает лимит.

Документация/коммит:
- `config.json`, `README.md`, `PROJECT_STATE.md`, `notes/LEARNING.md`.
- Коммит: `feat: расширить FFUF расширениями и разбором результатов`

---

## R14 — офлайн E2E разведки (crawl/JS/API/inventory)

Приоритет: 14 (интеграционная проверка разведки без Docker).

Проблема:
- Офлайн-фикстура `tests/lab/fixture-server.js` не отдаёт OpenAPI,
  GraphQL и JS-скрипты; существующий offline E2E проверяет проверки
  (`api: false`, `inventory: false`), а не crawl/JS/API/inventory.

Изменение:
- `tests/lab/fixture-server.js`: добавить на фикстуру (только
  `127.0.0.1`) маршруты:
  - `/openapi.json` — минимальная валидная OpenAPI 3 JSON-спека с
    `paths`/`parameters`/`requestBody`;
  - `/graphql` — ответ JSON с `data.__schema` (read-only introspection)
    для GET с `query`;
  - `/assets/app.js` — скрипт с `fetch("/api/v1/users")` и, при
    необходимости, тестовым `//# sourceMappingURL=/assets/app.js.map`
    и `/assets/app.js.map`;
  - `/api/v1/users` — JSON/`Allow` для OPTIONS как нужно для discovery;
  - при необходимости страница `/` со ссылкой/скриптом; не менять
    существующие маршруты (`/search`, `/item`, `/robots.txt`) так,
    чтобы старые тесты остались зелёными.
- `tests/lab/e2e.test.js`: добавить offline-тест `offline-recon`:
  - запускать `runScenario` (из `tests/lab/e2e-runner.js`) с runtime
    `baseUrl` на ephemeral-порт, `crawl: true`, `api: true`,
    `inventory: true`, `active: false`, `checks: ["http.security-txt"]`
    (или единственная пассивная проверка) и доменом `fixture.local`;
  - ожидать: `summary.api.stats.specsFound >= 1`,
    `summary.crawl.stats.pagesFetched >= 1`,
    `summary.tech`/`inventory.json` содержит компоненты, `api.json` и
    `inventory.json` созданы, находки `api.openapi.*` /
    `api.graphql-introspection.*` есть в `summary.findings`, код 0;
  - все запросы только loopback, без Docker и без внешней сети.
  - При необходимости экспортировать `createVulnerableFixtureServer`
    уже экспортирован; дополнительный helper для нового сервера не
    ломать.
- `tests/lab/e2e-runner.js`: убедиться, что `runScenario` принимает
  runtime `baseUrl` и `scenario.api/inventory/crawl: true` (сейчас
  обрабатывает `false`; проверить отсутствие принудительного
  `--no-api` и т.п.); при необходимости минимально расширить без
  ослабления проверок. `lab/e2e-scenarios.json` (Docker) не менять.
- `README.md`/`lab/README.md`: описать офлайн-сценарий `offline-recon`
  и как его запускать (`node --test tests/lab/e2e.test.js`).

Тесты/проверки:
- `node --test tests/lab/e2e.test.js` (offline без Docker);
- `node --test tests/lab.test.js` (если затронуты lab-хелперы);
- `npm test`, `npm run check`.

Документация/коммит:
- `README.md`, `lab/README.md`, `PROJECT_STATE.md`, `notes/LEARNING.md`.
- Коммит: `test: добавить офлайн E2E разведки`

---

## Вне рамок этого плана

- Фреймворк проверок (`lib/checks/*`), активные проверки (XSS/SQLi/LFI/
  SSRF/access-control/auth/upload/race/CVE), `--active`, отчёт
  Executive summary/Report v2, baseline/SARIF/уведомления — не менять.
- Автоматические запросы к MTA-STS HTTPS-политике, DNS-брутфорс,
  дополнительные активные сканеры, новые внешние утилиты/зависимости.
- YAML-парсер спеков OpenAPI (без новой зависимости не добавляется).
- Автоматическое расширение сетевой поверхности SAN-хостами, если это
  не согласовано отдельно; R6 только собирает пассивный список.
- Docker-лаборатория и live-сценарии crAPI — отдельно, только по
  согласованию (R14 использует офлайн-фикстуру).

## Шаблоны запуска сессий

```text
Прочитай PROJECT_STATE.md, AGENT_TASKS_DEEPENING.md (раздел нужной задачи)
и проверь git status. Запусти npm test (базовая линия).

TASK_ID    = R1
TASK_TITLE = SPF/DMARC: лимит DNS-lookup, pct, rua
FILES      = lib/dns-audit.js (новый), scanner.js, lib/report.js,
             tests/dns-audit.test.js (новый), tests/report.test.js
Сделай только R1: сначала красные тесты, затем минимальное изменение,
обнови README.md / PROJECT_STATE.md / notes/LEARNING.md, сделай коммит.
```

```text
TASK_ID    = R2
TASK_TITLE = CAA, MTA-STS, TLS-RPT в DNS-аудите
FILES      = lib/dns-audit.js, scanner.js, lib/report.js,
             tests/dns-audit.test.js, tests/report.test.js
```

```text
TASK_ID    = R3
TASK_TITLE = takeover: CNAME-цепочки, transient-ошибки, fingerprint'ы
FILES      = lib/takeover.js (новый), scanner.js, tests/takeover.test.js (новый),
             tests/report.test.js, README.md
```

```text
TASK_ID    = R4
TASK_TITLE = структурированный инвентарь live-хостов из httpx
FILES      = lib/httpx.js (новый), scanner.js, lib/report.js,
             tests/httpx.test.js (новый), tests/report.test.js, README.md
```

```text
TASK_ID    = R5
TASK_TITLE = устаревшие версии TLS (TLS 1.0/1.1)
FILES      = lib/tls.js, web_scanner.js, lib/report.js, tests/tls.test.js,
             tests/report.test.js, README.md
```

```text
TASK_ID    = R6
TASK_TITLE = SAN и детали TLS-сертификатов в разведке
FILES      = lib/tls.js, web_scanner.js, lib/report.js, tests/tls.test.js,
             tests/report.test.js, README.md
```

```text
TASK_ID    = R7
TASK_TITLE = JS-OSINT: форматы секретов и sourceMappingURL
FILES      = lib/js-osint.js (новый), web_scanner.js, tests/js-osint.test.js (новый),
             tests/smoke.test.js, tests/report.test.js, README.md
```

```text
TASK_ID    = R8
TASK_TITLE = API discovery: spec-URL из JS/краулера и поля requestBody
FILES      = lib/api.js, lib/report.js, tests/api.test.js, tests/report.test.js,
             README.md
```

```text
TASK_ID    = R9
TASK_TITLE = версии клиентских JS-библиотек в инвентаре
FILES      = lib/inventory.js, tests/inventory.test.js, tests/report.test.js,
             README.md
```

```text
TASK_ID    = R10
TASK_TITLE = краулер: iframe/frame/embed/object/meta refresh/base href
FILES      = lib/crawl.js, tests/crawl.test.js, README.md
```

```text
TASK_ID    = R11
TASK_TITLE = структурированный разбор Nmap (hostnames/CPE/сервисы)
FILES      = lib/nmap.js (новый), scanner.js, lib/report.js,
             tests/nmap.test.js (новый), tests/report.test.js, README.md
```

```text
TASK_ID    = R12
TASK_TITLE = CMS-детект по заголовкам/cookie/HTML/meta
FILES      = lib/cms.js (новый), web_scanner.js, lib/report.js,
             tests/cms.test.js (новый), tests/report.test.js, README.md
```

```text
TASK_ID    = R13
TASK_TITLE = FFUF: расширения и разбор JSON-результатов
FILES      = lib/ffuf.js (новый), lib/config.js, web_scanner.js, config.json,
             tests/ffuf.test.js (новый), tests/config.test.js, README.md
```

```text
TASK_ID    = R14
TASK_TITLE = офлайн E2E разведки (crawl/JS/API/inventory)
FILES      = tests/lab/fixture-server.js, tests/lab/e2e.test.js,
             tests/lab/e2e-runner.js (при необходимости), tests/lab/README.md,
             README.md
```

## Definition of done для каждой сессии

- Добавлены тесты: положительный, отрицательный и граничный сценарии.
- До фикса целевые тесты красные (зафиксировать в ответе), после — зелёные.
- `npm test` и `npm run check` зелёные; целевые тесты запущены отдельно.
- `git status` чистый, один атомарный коммит с указанным сообщением.
- Обновлены `PROJECT_STATE.md` и `notes/LEARNING.md`; при изменении
  поведения/ограничений/конфига — `README.md`.
- В ответе: что изменено, причина, diff и объяснение, результаты
  проверок, следующий шаг.
