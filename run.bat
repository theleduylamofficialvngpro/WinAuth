@echo off
rem Run WinAuth from source (development). Use build_all.bat to make the installers.
setlocal
cd /d "%~dp0"
where python >nul 2>nul || (echo Python 3.10+ is required. & pause & exit /b 1)
if not exist .venv ( python -m venv .venv & call .venv\Scripts\activate.bat & pip install -r requirements.txt ) else ( call .venv\Scripts\activate.bat )
start "" pythonw authenticator.py
