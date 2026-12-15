#!/usr/bin/env bash
set -u

# Проверяем, передан ли домен
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    node scanner.js --help
    exit 0
fi

if [ -z "${1:-}" ]; then
    echo -e "\x1b[31m[-] Ошибка: Укажите домен!\x1b[0m"
    echo "Использование: ./run.sh example.com [опции]"
    echo "Полный список опций: ./run.sh --help"
    exit 1
fi

DOMAIN=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed -E 's#^https?://##; s#/.*$##; s#\.$##')
shift

if ! command -v node >/dev/null 2>&1; then
    echo -e "\x1b[31m[-] Ошибка: Node.js не найден. Установите Node.js 18.13+.\x1b[0m"
    exit 1
fi

# Экспорт путей Homebrew для macOS
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"

# Общий каталог прогона для scanner.js и web_scanner.js (формат run_YYYYMMDDHHMMSS)
export AUTOSEC_RUN_ID="$(date -u +%Y%m%d%H%M%S)"

echo -e "\x1b[32m[+] ШАГ 1: Запуск инфраструктурного сканера...\x1b[0m"
node scanner.js "$DOMAIN" "$@"

if [ $? -ne 0 ]; then
    echo -e "\x1b[31m[-] Ошибка при выполнении scanner.js. Завершение работы.\x1b[0m"
    exit 1
fi

echo -e "\x1b[32m[+] ШАГ 2: Запуск глубокого веб-аудита...\x1b[0m"
node web_scanner.js "$DOMAIN" "$@"
WEB_STATUS=$?

if [ "$WEB_STATUS" -ne 0 ]; then
    echo -e "\x1b[31m[-] Веб-аудит завершился с ошибкой (код $WEB_STATUS). Отчёт может быть неполным.\x1b[0m"
fi

# Находим самый свежий HTML отчет и открываем его
DOMAIN_DIR=$(echo "$DOMAIN" | tr '.' '_')
LATEST_REPORT=$(ls -td scans/"$DOMAIN_DIR"/run_*/report.html 2>/dev/null | head -n 1)

if [ -n "${LATEST_REPORT:-}" ] && [ -f "$LATEST_REPORT" ]; then
    echo -e "\x1b[35m[🚀] Открываем HTML-отчет в браузере...\x1b[0m"

    if [ "$(uname -s)" = "Darwin" ]; then
        open "$LATEST_REPORT"
    elif command -v xdg-open >/dev/null 2>&1; then
        xdg-open "$LATEST_REPORT"
    else
        echo -e "\x1b[33m[!] Не удалось определить способ открытия. Откройте вручную: $LATEST_REPORT\x1b[0m"
    fi
else
    echo -e "\x1b[33m[!] HTML-отчёт не найден.\x1b[0m"
fi

exit "$WEB_STATUS"
