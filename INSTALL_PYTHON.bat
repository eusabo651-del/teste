@echo off
title Install Python 3.12
color 0E
cls

echo.
echo  ================================================================
echo       Python 3.12 Installer - Automatic
echo  ================================================================
echo.
echo  Hadchi ghadi:
echo    1. ynzel Python 3.12 (26 MB)
echo    2. ythabto automatically mea PATH
echo    3. yzid pip w mitmproxy
echo.
echo  Startna fe 3 seconds...
timeout /t 3 /nobreak >nul

set URL=https://www.python.org/ftp/python/3.12.7/python-3.12.7-amd64.exe
set DEST=%TEMP%\python_installer.exe

echo.
echo  [1/3] Downloading Python...
curl -L -o "%DEST%" "%URL%"
if errorlevel 1 (
    echo.
    echo  [X] Download fail - check internet
    pause
    exit /b 1
)

echo.
echo  [2/3] Installing Python (silent mode, mea PATH)...
"%DEST%" /quiet InstallAllUsers=0 PrependPath=1 Include_test=0 Include_pip=1
if errorlevel 1 (
    echo.
    echo  [X] Install fail
    pause
    exit /b 1
)

echo.
echo  [3/3] Waiting for install to finish...
timeout /t 10 /nobreak >nul

del "%DEST%" >nul 2>&1

echo.
echo  ================================================================
echo       DONE!
echo  ================================================================
echo.
echo  Python mthabet. SEKKER had CMD w FTAH wa7ed JDID
echo  bash y3rfo Python. Mn ba3d shagel START.bat
echo.
pause
