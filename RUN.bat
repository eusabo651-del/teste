@echo off
cd /d "%~dp0"
set PY=
where python >nul 2>&1 && set PY=python
if "%PY%"=="" ( where py >nul 2>&1 && set PY=py )
if "%PY%"=="" ( if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe )
if "%PY%"=="" ( if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" set PY=%LOCALAPPDATA%\Programs\Python\Python311\python.exe )

if "%PY%"=="" (
    echo Python makaych. Thabto mn: https://python.org/downloads
    pause
    exit /b 1
)

%PY% -c "import mitmproxy" 2>nul
if errorlevel 1 (
    echo Installing mitmproxy...
    %PY% -m pip install mitmproxy lz4
)

start "" %PY% APP.py
exit
