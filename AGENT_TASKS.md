# План задач AutoSec Recon & Web Auditor (T1b–T7)

Дата планирования: 2026-12-15
Старт реализации: следующая сессия.
Репозиторий на момент планирования: ветка `main`, рабочее дерево чистое,
последний коммит перед добавлением плана `f86c586`.

## Общие правила

- Одна сессия — одна задача, один атомарный коммит.
- Сначала написать/обновить тесты и показать красный результат, затем
  минимальное изменение и зелёный результат.
- После задачи: `npm test` и `npm run check`; целевые тесты — отдельно.
- Не менять: публичные id существующих находок, поля Finding v2, CLI-флаги,
  safe mode, scope guard, redaction, strict TLS при auth, запрет auth по HTTP
  по умолчанию.
- Новые активные запросы не добавлять. Если проверка активная — только
  `GET`/`HEAD`/`OPTIONS`, только в scope, только при `--active`, с лимитами
  `maxRequestsPerCheck`, rate и timeout.
- Обновлять после задачи: `PROJECT_STATE.md`, `notes/LEARNING.md`; `README.md` —
  только если меняется поведение/ограничения.
- При ~70% контекста — остановиться, обновить `PROJECT_STATE.md`, закоммитить
  частичное.
- `T1b` отдельной сессией не делать: код уже корректен, см. ниже.

## Порядок выполнения

1. T3 — CVSS без оценки
2. T4 — `/_next/*` не upload-endpoint
3. T7 — robots.txt Disallow в отчёте
4. T2 — дедупликация headers/checks
5. T6 — пассивная `auth.login-surface`

---

## T1b — закрыть как уже реализованный

Статус: проверено, изменения кода не требуются.

Факты:
- `findPreviousRunDir` в `lib/diff.js` уже:
  - фильтрует директории `run_*`;
  - оставляет только каталоги с `summary.json`;
  - сортирует по имени (лексикографически = хронологически для
    `run_YYYYMMDDHHMMSS`);
  - исключает текущий `run_*`;
  - возвращает `null`, если предыдущего нет.
- В `tests/diff.test.js` уже есть тест на три прогона и отсутствие предыдущего.
- В `scans/hrreshenie_ru/` только два прогона:
  `run_20261205100605` и `run_20261215125808`; сравнение с первым корректно.
- При желании можно позже добавить один регресс-тест «текущий `run_*` с
  `summary.json` исключается», но менять `lib/diff.js` не нужно.

---

## T3 — CVSS: скрыть бейдж при `cvss == null` или пустом значении

Приоритет: 1 (самый безопасный реальный баг).

Файлы:
- `lib/report.js`
- `tests/report.test.js`
- `PROJECT_STATE.md`
- `notes/LEARNING.md`

Причина бага:
- В `lib/report.js` `cvssInfo` делает `Number(finding?.cvss)`.
- `Number(null) === 0`, поэтому находка без CVSS получает
  `CVSS 0.0 (None)`.
- `lib/finding.js` уже нормализует `null` в `null`; менять его не нужно.

Изменение:
- В `cvssInfo` до `Number(...)` вернуть `null`, если значение:
  - `null`;
  - `undefined`;
  - строка пустая или только из пробелов.
- Явное число `0` оставить валидным (если оно реально задано).
- Не назначать «базовые CVSS» категориям `dns`/`headers`/`checks`: это
  выдуманные оценки без вектора и лишнее изменение поведения.

Тесты в `tests/report.test.js`:
- положительный: `cvss: 7.5` → отображается `CVSS 7.5 (High)`;
- отрицательный: `cvss: null` → бейджа CVSS нет;
- граничные: `cvss: undefined`, `cvss: ""`, `cvss: "   "`, поле отсутствует;
- при необходимости: явный `cvss: 0` отображается как `CVSS 0.0 (None)`.

Проверка:
- до изменения: новые тесты красные (есть `CVSS 0.0 (None)`);
- после: `node --test tests/report.test.js`;
- `npm test`, `npm run check`.

Документация:
- `PROJECT_STATE.md`: журнал сессии, счётчик тестов.
- `notes/LEARNING.md`: сценарий High + `CVSS 0.0 (None)`, причина,
  что делает сканер, чего не делает.
- `README.md` — только если явно описать, что бейдж CVSS не выводится без
  оценки.

Коммит:
`fix: не показывать CVSS-бейдж без оценки`

---

## T4 — `/_next/*` не upload-endpoint; info про image optimizer

Приоритет: 2.

Файлы:
- `lib/checks/upload.js`
- `lib/checks/helpers.js` (если нужен общий helper пути)
- `tests/checks-upload-race.test.js`
- `PROJECT_STATE.md`
- `notes/LEARNING.md`
- `README.md` (раздел ограничений/проверок)

Причина:
- `UPLOAD_PATH` в `lib/checks/upload.js` матчит сегмент `image`, поэтому
  `/_next/image` попадает в `upload.surface` как upload-endpoint.
- На `msc-invest.ru` и `hrreshenie.ru` это ложная находка.

Изменение:
- Исключить из upload-поверхности пути `/_next/image`, `/_next/static`,
  `/_next/data` до проверки `UPLOAD_PATH`.
- Если в `inventory.urls` есть `/_next/image` со статусом 2xx (по задаче — 200),
  добавить одну info-находку:
  - id: `next.image-optimizer` (как в задаче);
  - title: image optimizer Next.js;
  - evidence: только pathname без query и внешних URL;
  - remediation: проверить `images.remotePatterns` на SSRF;
  - явно указать, что SSRF не подтверждён и при пустом конфиге внешние URL
    отклоняются.
- Не отправлять запросы, не менять `upload.probe`, не добавлять активность.
- Если `/_next/image` найден только FFUF и не попал в `inventory.urls`,
  сначала проверить, попадает ли он в inventory через crawl/JS/API; при
  необходимости отдельно согласовать расширение источника данных.

Тесты:
- положительный: inventory с `/_next/image` 200 и `/upload` → есть
  `next.image-optimizer`, нет `checks.upload.endpoint` для `/_next/image`,
  обычный upload сохраняется;
- отрицательный: `/_next/static` и `/_next/data` не дают upload-endpoint;
- граничный: `/_next/image` 404 → info нет; query с внешним URL не утекает
  в evidence; пустой inventory.

Коммит:
`fix: исключить /_next/* из upload-surface и добавить info об image optimizer`

---

## T7 — robots.txt Disallow в HTML-отчёте

Приоритет: 3.

Файлы:
- `lib/crawl.js` (только если нужно уточнить нормализацию; поле уже есть)
- `lib/report.js`
- `tests/crawl.test.js`
- `tests/report.test.js`
- `PROJECT_STATE.md`
- `notes/LEARNING.md`
- `README.md` (если меняется описание отчёта/ограничений)

Текущее состояние:
- `summary.crawl.robots.disallow` уже собирается в `lib/crawl.js`.
- В `lib/report.js` показывается только количество запретов.

Изменение:
- В HTML-отчёте в секции краулера вывести список Disallow-путей
  (экранировать HTML).
- Пояснение: владелец считает пути чувствительными; проверить вручную.
- Это info-контекст, не находка: severity-счётчики, `findings.json`, diff,
  baseline, SARIF не должны меняться.
- Пустой robots → пустая секция/отсутствие элементов без ошибок рендера.

Тесты:
- 5 Disallow → 5 путей в HTML;
- пустой robots → пустая секция, нет находок;
- HTML-экранирование пути;
- счётчики severity не изменились.

Коммит:
`feat: показывать robots.txt Disallow в отчёте`

---

## T2 — дедупликация HSTS/CSP/XFO (headers vs checks)

Приоритет: 4 (после T3/T4/T7). Самая сложная задача; список файлов
расширяется.

Файлы:
- `lib/findings.js`
- `lib/checks/headers.js` (только если нужен единый источник соответствий)
- `lib/diff.js`
- `lib/export/baseline.js`
- `web_scanner.js`
- `tests/checks-passive.test.js`
- `tests/report.test.js`
- `tests/diff.test.js`
- `tests/export.test.js`
- `PROJECT_STATE.md`
- `notes/LEARNING.md`
- `README.md` (раздел ограничений/поведения)

Причина:
- `buildHeaderFindings` создаёт `header.strict-transport-security`,
  `header.content-security-policy`, `header.x-frame-options`.
- `runSecurityChecks` создаёт `checks.hsts.missing`, `checks.csp.missing`,
  `checks.clickjacking.missing`.
- В отчёте две находки на одну проблему, статусы ретеста противоречат друг
  другу.

Принятое решение:
- Канонические ID — `checks.*`:
  - `header.strict-transport-security` ↔ `checks.hsts.missing`;
  - `header.content-security-policy` ↔ `checks.csp.missing`;
  - `header.x-frame-options` ↔ `checks.clickjacking.missing`.
- Старая `header.*` находка удаляется из текущего `summary.findings`, её
  evidence (включая host-информацию по поддоменам) объединяется в
  соответствующую `checks.*` находку.
- Если соответствующая проверка `headers.*` не запускалась или не дала
  находку, старая `header.*` остаётся без изменений.
- Сведение выполнять в `web_scanner.js` после `runSecurityChecks`, до записи
  `checks.json` и до `compareWithPreviousRun()`.
- `checks.json` должен быть согласован с объединёнными находками.

Обратная совместимость baseline/diff:
- В `lib/diff.js` добавить карту алиасов ID, чтобы `findingKey` считал
  старый `header.*` и новый `checks.*` одной логической находкой.
- В `lib/export/baseline.js` канонизировать ключ при фильтрации известных
  находок, чтобы старые baseline-файлы с `header.*` не давали ложные
  `new`/`fixed`.
- ID в выводе не переименовывать у существующих находок.

Тесты:
- фикстура без HSTS/XFO/CSP → ровно одна находка на каждый заголовок;
- evidence объединено, host-информация из `header.*` не потеряна;
- при отключённой `headers.hsts` старая `header.*` находка остаётся;
- счётчики executive summary честные;
- старый baseline с `header.*` корректно даёт `open`, а не
  `new`/`fixed`;
- старые находки без новых полей не ломают diff/export.

Коммит:
`fix: объединить дублирующиеся находки headers и checks`

---

## T6 — пассивная `auth.login-surface`

Приоритет: 5.

Проблема с источниками данных:
- FFUF сохраняет результаты в `summary.fuzzResults`, но они сейчас не
  передаются в `runChecks` и не попадают в unified inventory.
- Без расширения `web_scanner.js`/`lib/checks/index.js` проверка не увидит
  `/login`, найденный FFUF.

Файлы:
- `lib/checks/auth.js`
- `lib/checks/helpers.js`
- `lib/checks/index.js`
- `web_scanner.js`
- `tests/checks-auth.test.js`
- `PROJECT_STATE.md`
- `notes/LEARNING.md`
- `README.md` (раздел проверок/ограничений)

Изменение:
- В `runChecks` добавить опциональный параметр `fuzzResults = []` и передать
  его в контекст проверки (`context.fuzzResults`).
- В `web_scanner.js` передать `fuzzResults: scanSummary.fuzzResults`.
- Добавить пассивную проверку `auth.login-surface` в `AUTH_CHECKS`.
- Кандидаты брать из:
  - `context.fuzzResults` (`url`, `status`);
  - при необходимости `context.inventory.urls` со статусом.
- Условия находки:
  - путь содержит сегмент `login|signin|auth|admin` с границами сегмента
    (не срабатывать на случайные слова);
  - статус 200 (по DoD; допускается 2xx, если явно обосновать);
  - исключить статику/файлы;
  - дедуплицировать пути.
- Находка:
  - id стабильный через `stableId` (префикс `checks.auth.login-surface`);
  - severity `info`;
  - evidence: только pathname + статус + источник, без query/токенов;
  - remediation: проверить rate limit, lockout, MFA, CAPTCHA;
  - `context.request` не вызывать — активных запросов нет.

Тесты:
- положительный: `/login` 200 из fuzzResults → находка;
- отрицательный: `/login` 404 → находки нет;
- отрицательный: `/products` 200 → находки нет;
- граничный: пустые fuzzResults/inventory → нет находок и нет запросов;
- `requests === 0`, query-секреты не попадают в evidence;
- интеграционный/фикстурный тест с FFUF-подобным результатом.

Коммит:
`feat: добавить пассивную проверку auth.login-surface`

---

## Шаблоны запуска сессий

T3:
```text
Прочитай PROJECT_STATE.md, PENTEST_ROADMAP.md и AGENT_TASKS.md.
Проверь git status (должен быть чистым) и запусти npm test.

TASK_ID    = T3
TASK_TITLE = CVSS: скрыть бейдж при cvss == null или пустом значении
FILES      = lib/report.js, tests/report.test.js

Выполни только эту задачу по шагам из AGENT_TASKS.md.
Добавь тесты, обнови PROJECT_STATE.md и notes/LEARNING.md, сделай коммит.
Если контекст ~70% — остановись после checkpoint.
```

T4:
```text
TASK_ID    = T4
TASK_TITLE = /_next/* не upload-endpoint; info про next.image-optimizer
FILES      = lib/checks/upload.js, lib/checks/helpers.js, tests/checks-upload-race.test.js
```

T7:
```text
TASK_ID    = T7
TASK_TITLE = info-секция: robots.txt Disallow-пути в отчёте
FILES      = lib/crawl.js, lib/report.js, tests/crawl.test.js, tests/report.test.js
```

T2:
```text
TASK_ID    = T2
TASK_TITLE = дедупликация HSTS/CSP/XFO (headers vs checks)
FILES      = lib/findings.js, lib/checks/headers.js, lib/diff.js,
             lib/export/baseline.js, web_scanner.js,
             tests/checks-passive.test.js, tests/report.test.js,
             tests/diff.test.js, tests/export.test.js
```

T6:
```text
TASK_ID    = T6
TASK_TITLE = info-находка auth.login-surface по данным FFUF/inventory
FILES      = lib/checks/auth.js, lib/checks/helpers.js, lib/checks/index.js,
             web_scanner.js, tests/checks-auth.test.js
```

## Definition of done для каждой сессии

- Новые тесты: положительный, отрицательный, граничный.
- До фикса тест красный, после — зелёный (зафиксировать в ответе).
- `npm test` и `npm run check` зелёные.
- `git status` чистый, один атомарный коммит.
- Обновлены `PROJECT_STATE.md` и `notes/LEARNING.md`.
- В ответе: текущее поведение, причина проблемы, diff и построчное объяснение.
