#!/bin/bash

# Проверяем, передан ли домен
if [ -z "$1" ]; then
    echo -e "\x1b[31m[-] Ошибка: Укажите домен!\x1b[0m"
    echo "Использование: ./run.sh example.com"
    exit 1
fi

DOMAIN=$1

# Экспорт путей Homebrew для macOS
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"

echo -e "\x1b[32m[+] ШАГ 1: Запуск инфраструктурного сканера...\x1b[0m"
node scanner.js "$DOMAIN"

if [ $? -ne 0 ]; then
    echo -e "\x1b[31m[-] Ошибка при выполнении scanner.js. Завершение работы.\x1b[0m"
    exit 1
fi

echo -e "\x1b[32m[+] ШАГ 2: Запуск глубокого веб-аудита...\x1b[0m"
node web_scanner.js "$DOMAIN"

# Находим самый свежий HTML отчет и открываем его
DOMAIN_DIR=$(echo "$DOMAIN" | tr '.' '_')
LATEST_REPORT=$(ls -td scans/"$DOMAIN_DIR"/run_*/report.html 2>/dev/null | head -n 1)

if [ -f "$LATEST_REPORT" ]; then
    echo -e "\x1b[35m[🚀] Открываем HTML-отчет в браузере...\x1b[0m"
    open "$LATEST_REPORT"
fi
