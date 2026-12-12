@echo off
rem Builds the three installers:  dist\winauth_installer_x64.exe  _x86.exe  _ARM64.exe
rem Each one needs a Python of the SAME architecture (install them from python.org; the "py" launcher
rem picks them).  Missing ones are skipped.   Close WinAuth first.
setlocal
cd /d "%~dp0"
set OK=0
call :try x64   "py -3-64"
call :try x86   "py -3-32"
call :try arm64 "py -3-arm64"
echo.
if exist dist ( echo Installers in %cd%\dist: & dir /b dist\winauth_installer_*.exe ) else ( echo Nothing was built. )
pause
exit /b 0

:try
%~2 -c "import sys" >nul 2>nul
if errorlevel 1 ( echo [skip] %1: no matching Python found & goto :eof )
echo ======================= %1 =======================
%~2 build.py %1
if errorlevel 1 echo [FAILED] %1
goto :eof
