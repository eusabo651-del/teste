@echo off
title Fakher Proxy CHECK
color 0E
cls

cd /d "%~dp0"

echo.
echo  ================================================================
echo       FAKHER PROXY - CHECK
echo  ================================================================
echo.

set LOCAL_IP=
for /f "tokens=14" %%a in ('ipconfig ^| findstr /c:"IPv4"') do if not defined LOCAL_IP set LOCAL_IP=%%a

echo  Local IP:    %LOCAL_IP%
echo  Proxy Port:  7777
echo.

netstat -ano | findstr ":7777" | findstr "LISTENING" >nul 2>&1
if %errorlevel%==0 (
    echo  [OK] Proxy khadam 3la port 7777
) else (
    echo  [X]  Proxy makhdamch - shagel START.bat
)

netsh advfirewall firewall show rule name="FakherProxy" >nul 2>&1
if %errorlevel%==0 (
    echo  [OK] Firewall rule mojoud
) else (
    echo  [!]  Zid firewall rule: shagel FIREWALL_FIX.bat as admin
)

echo.
echo  ================================================================
echo       Phone WiFi:
echo       Server: %LOCAL_IP%
echo       Port:   7777
echo  ================================================================
echo.
pause
