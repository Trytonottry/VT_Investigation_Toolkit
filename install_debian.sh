#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

echo "[1/4] Установка системных зависимостей..."
sudo apt install -y python3 python3-venv python3-pip python3-tk libgl1 libegl1 libxkbcommon-x11-0

echo "[2/4] Создание виртуального окружения..."
python3 -m venv .venv

echo "[3/4] Установка Python-зависимостей..."
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements-build.txt

echo "[4/4] Готово."
echo "Запуск: ./run_debian.sh"
echo "Сборка бинарного приложения: ./build_debian.sh"
