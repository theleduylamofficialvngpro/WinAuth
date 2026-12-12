@echo off
rem usage: build_one.bat <arch> "<py launcher selector>" <winget architecture>
setlocal
cd /d "%~dp0\.."
set ARCH=%~1
set PYSEL=%~2
set WGARCH=%~3
%PYSEL% -c "import sys" >nul 2>nul
if not errorlevel 1 goto build

echo.
echo No %WGARCH% Python was found on this PC.
where winget >nul 2>nul
if errorlevel 1 (
    echo Install Python 3.12 for %WGARCH% from https://www.python.org/downloads/windows/ and run this file again.
    pause
    exit /b 1
)
choice /m "Install Python 3.12 (%WGARCH%) with winget now"
if errorlevel 2 exit /b 1
winget install -e --id Python.Python.3.12 --architecture %WGARCH% --accept-package-agreements --accept-source-agreements
%PYSEL% -c "import sys" >nul 2>nul
if errorlevel 1 (
    echo Python was installed but is not visible yet. Close this window and run this file again.
    pause
    exit /b 1
)

:build
echo ======================= building %ARCH% =======================
%PYSEL% build.py %ARCH%
if errorlevel 1 (
    echo.
    echo [FAILED] %ARCH% - see the messages above.
    pause
    exit /b 1
)
echo.
echo Finished. Your installer is in %cd%\dist
dir /b dist\winauth_installer_*.exe
pause
