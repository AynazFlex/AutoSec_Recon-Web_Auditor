# 🛡️ AutoSec Recon & Web Auditor

![Node.js](https://img.shields.io/badge/Node.js-v18%2B-green?logo=nodedotjs)
![Bash](https://img.shields.io/badge/Shell-Bash-4EAA25?logo=gnu-bash)
![Platform](https://img.shields.io/badge/OS-macOS%20%7C%20Linux-lightgrey)
![License](https://img.shields.io/badge/License-MIT-blue)

**AutoSec Recon & Web Auditor** — это автоматизированный инструментарий для проведения разведки инфраструктуры (Reconnaissance) и комплексного аудита безопасности веб-приложений. Пайплайн объединяет популярные утилиты командной строки и Node.js-скрипты, формируя наглядный интерактивный HTML-дашборд по завершении работы.

---

## 🚀 Основные возможности

### 1. Инфраструктурный Recon (`scanner.js`)
* **Поиск поддоменов**: Сбор поддоменов с помощью `subfinder`.
* **DNS-аудит и Почтовая безопасность**:
  * Проверка наличия и конфигурации **SPF** и **DMARC** записей.
  * Анализ **CNAME** записей на возможность атаки **Subdomain Takeover** (GitHub Pages, Heroku, AWS S3, Azure, Zendesk, Shopify).
* **Проверка доступности хостов**: Валидация живых HTTP/HTTPS узлов через `httpx`.
* **DNS Резолвинг**: Получение IP-адресов с помощью `dnsx`.
* **Сканирование портов**: Сканирование сетевых портов и определение версий сервисов через `nmap`.
* **Автогенерация Metasploit RC**: Анализ найденных сервисов и их версий с автоматическим созданием `.rc`-скрипта для быстрого поиска эксплойтов в `msfconsole`.

### 2. Глубокий веб-аудит (`web_scanner.js`)
* **Анализ HTTP-заголовков безопасности**: Проверка наличия `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `CSP` и `Referrer-Policy`.
* **Фаззинг веб-ресурсов**: Высокоскоростной поиск скрытых каталогов и чувствительных файлов (`.env`, `.git`, `wp-config.php` и др.) с помощью `ffuf`.
* **Детекция CMS и стека**: Эвристическое определение CMS (Next.js, WordPress, 1C-Bitrix) и веб-сервера.
* **JS-OSINT Разведка**: Скачивание подключенных JavaScript-файлов и поиск с помощью регулярных выражений:
  * Путей API (`/api/v1/...`).
  * Токенов доступа и API-ключей.
  * Токенов Telegram-ботов.

### 3. Интерактивный HTML-отчет
* Визуализация результатов с помощью **Tailwind CSS** и **Chart.js**.
* Диаграммы распределения критичности (Critical, High, Medium, Info).
* Автоматическое открытие отчета в браузере по завершении сканирования.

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
            │  (Headers, FFUF, JS-OSINT)│
            └─────────────┬─────────────┘
                          │  генерация report.html
                          ▼
            ┌───────────────────────────┐
            │  Интерактивный Dashboard  │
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
* Node.js (v18 или выше)
* `axios`
* `xml2js`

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
  node scanner.js example.com
  ```

* **Только веб-аудит:**
  ```bash
  node web_scanner.js example.com
  ```

---

## 📁 Структура результатов сканирования

Все результаты автоматического сканирования сохраняются в изолированные папки внутри каталога `scans/`:

```text
scans/
└── example_com/
    └── run_20260928_143000/
        ├── summary.json                  # Сводные данные сканирования
        ├── scan_example_com_subdomains.txt # Найденные поддомены
        ├── scan_example_com_live.txt       # Живые HTTP-хосты
        ├── scan_example_com_ips.txt        # Разрешенные IP-адреса
        ├── scan_example_com_nmap_report.xml# XML-отчет Nmap
        ├── scan_example_com_metasploit.rc  # Готовый скрипт для Metasploit
        ├── ffuf_out.json                 # Результаты веб-фаззинга
        └── report.html                   # Интерактивный HTML-дашборд
```

---

## ⚖️ Дисклеймер (Legal Disclaimer)

> **ПРЕДУПРЕЖДЕНИЕ**: Данный инструмент предназначен исключительно для **авторизованного аудита безопасности** и целей тестов на проникновение (Penetration Testing) при наличии явного письменного разрешения владельца целевого ресурса. Сканирование чужих систем без предварительного согласия является нелегальным и может повлечь за собой уголовную или гражданскую ответственность. Автор не несет ответственности за любой возможный ущерб, причиненный использованием данного программного обеспечения.

---

## 📄 Лицензия

Распространяется под лицензией [MIT](LICENSE).