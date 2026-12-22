#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ ! -x ".venv/bin/pyinstaller" ]]; then
  echo "Сначала выполните: ./install_debian.sh"
  exit 1
fi
.venv/bin/pyinstaller --noconfirm --clean --windowed \
  --name VT-Investigation-Toolkit \
  --collect-all PyQt6 \
  main.py
echo "Сборка готова: dist/VT-Investigation-Toolkit/"
