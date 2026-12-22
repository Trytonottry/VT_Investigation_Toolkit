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

Ключ хранится в `~/.vt_investigation_toolkit.json` (на Linux права файла ограничиваются до 600).

## Безопасность и ограничения

- Программа выполняет GET-запросы к VirusTotal; исследуемые сайты напрямую не открывает и файлы не загружает.
- VirusTotal API имеет тарифные лимиты. Скрипт выдерживает паузу между запросами, но доступность отношений зависит от тарифа.
- Не отправляйте конфиденциальные внутренние индикаторы в сторонний сервис без разрешения.
- Не помещайте API key в исходный код и не передавайте его третьим лицам.
