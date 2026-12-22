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

## SQLite: база расследований и граф связей

Результаты сохраняются на **центральном Investigation Server** кнопкой **«Передать на сервер»** (кнопка пока может отображаться как «Сохранить в БД») на вкладке «EML / Сводка». Desktop не подключается к SQLite и не хранит копию серверной БД. Сервер использует SQLite из стандартной библиотеки Python; файл БД находится только на сервере.

Схема нормализована и хранит:

- `cases` и `report_snapshots` — карточки расследований и неизменяемые ревизии центрального отчёта;
- `artifacts`, `artifact_blobs` и `case_artifacts` — структурированные результаты EML, VT, DNS/RDAP/RIPEstat, OSINT и сводки; исходный EML сохраняется отдельным BLOB только после проверки SHA-256;
- `entities` — домены, URL, IP, хеши, email, ASN, префиксы, NS, регистраторы и сетевые операторы;
- `artifact_entities` — происхождение сущностей из конкретных артефактов;
- `entity_relations` — ориентированные связи между сущностями с типом связи, источником и уровнем уверенности;
- `observations` — DNS-ответы, SMTP Received, VT detection stats, RDAP и другие наблюдения;
- `snapshot_artifacts` — состав артефактов каждой версии отчёта.

Примеры типов связей: `url_host_domain`, `email_domain`, `dns_resolves_to`, `dns_uses_nameserver`, `uses_dns_provider` (эвристическая связь с confidence=`inferred`), `registered_with`, `origin_asn`, `announced_by`, `reverse_dns_ptr`, `virustotal:resolutions`.

Повторное сохранение идентичного отчёта идемпотентно. Изменённый отчёт создаёт следующую ревизию, предыдущая сохраняется. Включены внешние ключи, WAL и индексы. Каталог БД на POSIX-системах создаётся с правами `0700`, файл БД — `0600`; исходный EML не сохраняется в BLOB, если его SHA-256 не совпадает с результатом локального анализа. Кнопка **«Состояние БД»** запрашивает сервер и показывает число ревизий, артефактов, сущностей, связей и наблюдений. Кнопка **«Граф связей»** загружает граф через API и открывает его в desktop-клиенте: узлы можно выбирать для просмотра отношений, confidence и исходных артефактов. Связи `inferred` отображаются пунктиром и отдельным цветом, чтобы не смешивать эвристики с наблюдаемыми фактами. Граф строится непосредственно из SQLite и не требует отдельного графового движка или дополнительных зависимостей.

## Passive Network Intelligence и центральный отчёт

На вкладке **«EML / Сводка»** кнопка **«Собрать DNS / IP / ASN / RDAP»** выполняет пассивное обогащение индикаторов, полученных из EML, результатов VirusTotal и поля индикаторов:

- Google DNS-over-HTTPS: A, AAAA, NS, MX, TXT, SOA;
- RDAP: registrar, даты регистрации/изменения/истечения, статусы и nameservers;
- RIPEstat: IP prefix, ASN и сведения об ASN holder;
- эвристическая подсказка DNS-провайдера по NS.

Для каждого IP, полученного из A-записей, также запрашивается ASN. Запросы выполняются в фоновом потоке. Если включён прокси в GUI, сетевой модуль использует тот же прокси.

**Разделение ролей:** DNS-провайдер определяется по NS, регистратор — по RDAP, ASN/holder — по маршрутизируемому сетевому префиксу. Ни одно из этих значений не идентифицирует владельца сайта или оператора атаки. DNS — текущий снимок, не исторический Passive DNS.

Кнопка **«Сформировать сводку»** собирает единый центральный отчёт IR-2026-001: EML, VirusTotal, сетевую разведку и импортированные OSINT JSON. Экспорт JSON сохраняет структурированные данные, включая исходные ответы сетевого обогащения; Markdown формирует читаемый отчёт с IOC, временной шкалой, сетевой инфраструктурой, наблюдениями, источниками и пробелами расследования.

## Безопасность и ограничения

- Программа выполняет GET-запросы к VirusTotal; исследуемые сайты напрямую не открывает и файлы не загружает.
- VirusTotal API имеет тарифные лимиты. Скрипт выдерживает паузу между запросами, но доступность отношений зависит от тарифа.
- Не отправляйте конфиденциальные внутренние индикаторы в сторонний сервис без разрешения.
- Не помещайте API key в исходный код и не передавайте его третьим лицам.


## Web console (server mode)

The repository includes the central server process and web console. It owns the SQLite evidence store; desktop clients communicate with it over the authenticated HTTP API. The service does not require PostgreSQL, Redis, Docker, FastAPI or any additional Python package. Features:

- case list with snapshot, artifact, entity and relation counts;
- interactive SVG evidence graph with node details and provenance;
- latest central report IOC and findings view;
- cross-case entity overlap search (normalized entity shared by at least two cases);
- HTTP Basic authentication; all UI/API routes except `/healthz` require credentials;
- authenticated report-ingestion API; report snapshots are append-only and idempotent.

### Debian deployment

1. Install Python 3 and Git, clone this repository into `/opt/vt-investigation-toolkit`.
2. Create a dedicated service account and state directory:
   ```sh
   useradd --system --home /var/lib/vt-investigation-toolkit --create-home --shell /usr/sbin/nologin vtit
   install -d -o vtit -g vtit -m 0700 /var/lib/vt-investigation-toolkit
   ```
3. Copy `vt-investigation-web.env.example` to `/etc/default/vt-investigation-web`. Set a unique long password, then protect the file:
   ```sh
   install -o root -g root -m 0600 vt-investigation-web.env.example /etc/default/vt-investigation-web
   editor /etc/default/vt-investigation-web
   ```
4. Install and start the service:
   ```sh
   install -m 0644 vt-investigation-web.service /etc/systemd/system/vt-investigation-web.service
   systemctl daemon-reload
   systemctl enable --now vt-investigation-web
   systemctl status vt-investigation-web
   journalctl -u vt-investigation-web -f
   ```

The service binds to `127.0.0.1:8080` by default. Keep it on loopback and publish it only through a TLS reverse proxy (Caddy/Nginx) or a VPN. Do not expose plain HTTP or port 8080 directly to the Internet. Example Caddy site:

```caddy
investigations.example.net {
    reverse_proxy 127.0.0.1:8080
}
```

### Database location and migration

The server database is configured with `VT_INVESTIGATION_DB`, defaulting in the example to `/var/lib/vt-investigation-toolkit/investigations.sqlite3`. Desktop clients must never point this variable at a remote share or open the database file directly. All access goes through the HTTPS API. For a database currently stored on a workstation, transfer a consistent SQLite backup to the server; do not share a live SQLite database over NFS/SMB. Before copying a database from a running desktop app, use SQLite's backup API or stop the app and checkpoint WAL:

```sh
sqlite3 /path/to/investigations.sqlite3 'PRAGMA wal_checkpoint(FULL);'
```

Copy the database to the server state directory and set ownership/mode:

```sh
chown vtit:vtit /var/lib/vt-investigation-toolkit/investigations.sqlite3
chmod 0600 /var/lib/vt-investigation-toolkit/investigations.sqlite3
```

If no database is copied, the service starts with an empty store. The web service never scans or contacts IOC hosts; it only reads stored investigation evidence. The `/healthz` endpoint is unauthenticated and returns only `ok`.

### Configuration

- `VT_WEB_USERNAME` / `VT_WEB_PASSWORD`: required Basic Auth credentials; startup fails if absent.
- `VT_WEB_HOST`: defaults to `127.0.0.1`; do not change to `0.0.0.0` unless network isolation and TLS are enforced externally.
- `VT_WEB_PORT`: defaults to `8080`.
- `VT_INVESTIGATION_DB`: explicit SQLite database path shared with desktop mode when needed.

Run the tests with:

```sh
python -m unittest discover -s tests -v
```


### Desktop client configuration

On the desktop client, configure the three **Investigation Server** fields at the top of the window:

- Server URL, for example `https://investigations.example.net`;
- username;
- password.

Click **«Сохранить настройки»**. The client stores these values in `~/.vt_investigation_toolkit.json` with POSIX mode `0600`. The server credentials are stored locally in that protected configuration file; use a dedicated account/password and do not reuse the VirusTotal API key. Remote HTTP is rejected by the client; remote connections require HTTPS.

The desktop performs EML parsing, VirusTotal lookups and passive network enrichment locally. When **«Сохранить в БД»** is clicked, it sends the central JSON report and (if loaded) original EML bytes to `POST /api/cases`. The server verifies the EML SHA-256 against the parser's source hash before persisting the original message. The server responds with the case ID, revision and idempotency status.

The API currently exposes:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/cases` | List cases and aggregate counts |
| POST | `/api/cases` | Import report and optional original EML |
| GET | `/api/cases/{case_id}` | Case overview |
| GET | `/api/cases/{case_id}/graph` | Case-scoped evidence graph |
| GET | `/api/cases/{case_id}/report` | Latest report snapshot |
| GET | `/api/overlaps` | IOC intersections across cases |

All API routes require HTTP Basic authentication over HTTPS. Upload requests are limited to 28 MiB; original EML is limited to 20 MiB. The web UI and desktop client use the same server-side API and the same SQLite database. The web interface has no direct database access from the browser.
