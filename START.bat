@echo off
title FAKHER ASSEMBLY PROXY
color 0B
cls

echo.
echo  ================================================================
echo       FAKHER ASSEMBLY PROXY - iOS 1.132.10
echo  ================================================================
echo.

cd /d "%~dp0"

set PY=
where python >nul 2>&1 && set PY=python
if "%PY%"=="" ( where py >nul 2>&1 && set PY=py )
if "%PY%"=="" ( if exist "C:\Python312\python.exe" set PY=C:\Python312\python.exe )
if "%PY%"=="" ( if exist "C:\Python311\python.exe" set PY=C:\Python311\python.exe )
if "%PY%"=="" ( if exist "C:\Python310\python.exe" set PY=C:\Python310\python.exe )
if "%PY%"=="" ( if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe )
if "%PY%"=="" ( if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" set PY=%LOCALAPPDATA%\Programs\Python\Python311\python.exe )
if "%PY%"=="" ( if exist "%LOCALAPPDATA%\Programs\Python\Python310\python.exe" set PY=%LOCALAPPDATA%\Programs\Python\Python310\python.exe )

if "%PY%"=="" (
    echo  [X] Python makaych!
    echo.
    echo  shagel INSTALL_PYTHON.bat 3awel
    echo  wla thabet mn: https://python.org/downloads
    echo  MOHIM: check [+] Add Python to PATH
    echo.
    pause
    exit /b 1
)

echo  Python: %PY%
%PY% --version
echo.

%PY% -c "import mitmproxy" >nul 2>&1
if errorlevel 1 (
    echo  [!] Installing mitmproxy...
    %PY% -m pip install --upgrade pip
    %PY% -m pip install -r requirements.txt
    if errorlevel 1 (
        echo  [X] Install fail
        pause
        exit /b 1
    )
)

%PY% -c "import lz4" >nul 2>&1
if errorlevel 1 (
    %PY% -m pip install lz4
)

if not exist "payload\assembly-csharp-patch.bytes" (
    echo  [!] Building payload...
    %PY% build_assembly.py
    if errorlevel 1 (
        echo  [X] Build fail
        pause
        exit /b 1
    )
)

echo  [OK] Payload ready
echo.

%PY% verify.py
if errorlevel 1 (
    echo  [X] Verify fail
    pause
    exit /b 1
)
echo.

set LOCAL_IP=
for /f "tokens=14" %%a in ('ipconfig ^| findstr /c:"IPv4"') do if not defined LOCAL_IP set LOCAL_IP=%%a

echo.
echo  ================================================================
echo       PROXY STARTING ON PORT 7777
echo  ================================================================
echo.
echo       Phone WiFi:
echo       Server: %LOCAL_IP%
echo       Port:   7777
echo.
echo       Thabet CA mn safari fe phone:
echo       http://mitm.it
echo  ================================================================
echo.

%PY% run.py --host 0.0.0.0 --port 7777

pause
