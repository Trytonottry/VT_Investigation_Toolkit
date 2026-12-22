# VT Investigation Toolkit

Кроссплатформенный исходный проект для Debian Linux и Windows. GUI: Python + PyQt6.

## Debian Linux — установка и запуск из исходников

```bash
chmod +x install_debian.sh run_debian.sh build_debian.sh
./install_debian.sh
./run_debian.sh
```

Если `sudo` не установлен, выполните установку системных пакетов от `root`, а затем повторите установку Python-зависимостей:
```bash
apt update
apt install -y python3 python3-venv python3-pip libgl1 libegl1 libxkbcommon-x11-0
python3 -m venv .venv
.venv/bin/pip install -r requirements-build.txt
./run_debian.sh
```

## Debian Linux — сборка исполняемого приложения

```bash
./build_debian.sh
```

Результат: `dist/VT-Investigation-Toolkit/VT-Investigation-Toolkit`.

Сборку Linux нужно выполнять на Linux. PyInstaller не является кросс-компилятором: Windows EXE собирается на Windows.

## Windows — установка и запуск

```powershell
py -3.11 -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python main.py
```

## Windows — сборка EXE

Запустите `build_windows.bat`. Результат появится в `dist\VT-Investigation-Toolkit\`.

## Использование

1. Вставьте VirusTotal API key в верхнее поле.
2. Нажмите «Сохранить ключ локально».
3. Введите IP, домены, URL или SHA-256 — по одному на строку.
4. Выберите отношения (Passive DNS, SSL и др.) и запустите анализ.
5. Экспортируйте JSON/CSV.

API key и настройки прокси хранятся в `~/.vt_investigation_toolkit.json` (на Linux права файла ограничиваются до 600). Если в URL прокси указаны credentials, они также сохраняются в этом файле в открытом виде.


### Настройка прокси

Прокси задаётся в GUI и применяется ко всем HTTP-запросам приложения к VirusTotal API. Поддерживаются:

- `socks5h://127.0.0.1:2080` — SOCKS5, DNS-разрешение выполняется через прокси (рекомендуемый вариант).
- `socks5://127.0.0.1:2080` — SOCKS5 с локальным DNS.
- `http://127.0.0.1:8080` и `https://127.0.0.1:8080` — HTTP(S) proxy.
- Прокси с аутентификацией: `socks5h://user:password@host:port` (спецсимволы в логине/пароле должны быть URL-encoded).

Установите флажок «Использовать прокси», чтобы включить его. Снимите флажок для прямого подключения. При включённом прокси и недоступном proxy-сервере запрос завершится ошибкой; автоматического обхода прокси напрямую нет.

Для SOCKS устанавливается PySocks через зависимость `requests[socks]`.

## Анализ EML и сводка расследования

На вкладке **«EML / Сводка»** доступны:

1. **Открыть EML и проанализировать** — локальный разбор оригинального письма.
2. **Добавить JSON-артефакт** — импорт нормализованных промежуточных результатов OSINT.
3. **Сформировать сводку** — объединение EML, последнего VT-анализа и импортированных артефактов.
4. Экспорт сводки в JSON или Markdown.

Модуль EML извлекает:
- основные заголовки: From, To, Cc, Reply-To, Return-Path, Subject, Date, Message-ID;
- Received, Authentication-Results, Received-SPF и DKIM-Signature;
- URL, домены и IPv4 из текстового тела;
- метаданные вложений, размер и SHA-256;
- SHA-256 исходного EML.

Анализ выполняется **локально**, без сетевых запросов, открытия URL или загрузки письма в VirusTotal. Результаты аутентификации SPF/DKIM/DMARC берутся из заголовков письма — модуль не пересчитывает их самостоятельно.

### Формат импортируемых OSINT JSON

Для корректного включения в сводку JSON-артефакт должен содержать объект верхнего уровня. Поддерживаемые поля:

```json
{
  "type": "passive_dns",
  "name": "DNS snapshot",
  "domains": ["example.org"],
  "urls": ["https://example.org/path"],
  "ipv4_addresses": ["192.0.2.10"],
  "sha256": [],
  "email_addresses": [],
  "timeline": [
    {
      "date": "2026-12-22T10:00:00Z",
      "event": "DNS snapshot collected",
      "source": "Google DNS"
    }
  ],
  "findings": [
    {
      "severity": "info",
      "title": "Observation",
      "detail": "Observed value; not attribution."
    }
  ]
}
```

Неизвестные поля сохраняются в импортированном артефакте только в памяти приложения и не интерпретируются автоматически. Для промежуточной сводки используйте нормализованные поля выше.

## Безопасность и ограничения

- Программа выполняет GET-запросы к VirusTotal; исследуемые сайты напрямую не открывает и файлы не загружает.
- VirusTotal API имеет тарифные лимиты. Скрипт выдерживает паузу между запросами, но доступность отношений зависит от тарифа.
- Не отправляйте конфиденциальные внутренние индикаторы в сторонний сервис без разрешения.
- Не помещайте API key в исходный код и не передавайте его третьим лицам.
