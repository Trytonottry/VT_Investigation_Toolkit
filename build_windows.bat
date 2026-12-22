@echo off
setlocal
cd /d "%~dp0"
py -3.11 -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements-build.txt
pyinstaller --noconfirm --clean --windowed --name VT-Investigation-Toolkit --collect-all PyQt6 main.py
echo.
echo Build ready: dist\VT-Investigation-Toolkit\
pause
