@echo off
setlocal
cd /d "%~dp0"

rem ---- auto-elevate to admin (needed for the firewall rule) ----
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting administrator rights...
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

echo === FAKHER TEST PROXY ===

rem ---- firewall: allow port 4156 ----
netsh advfirewall firewall delete rule name="FAKHER Test Proxy 4156" >nul 2>&1
netsh advfirewall firewall add rule name="FAKHER Test Proxy 4156" dir=in action=allow protocol=TCP localport=4156 >nul

echo.
echo Your PC IP (use this in the phone):
for /f "tokens=2 delims=:" %%a in ('ipconfig ^| findstr /c:"IPv4"') do echo   %%a
echo.

echo Starting the proxy on port 4156 (all interfaces)...
echo Press Ctrl+C to stop.
echo.
"%LOCALAPPDATA%\Programs\Python\Python314\Scripts\mitmdump.exe" -s assembly_proxy.py --listen-host 0.0.0.0 --listen-port 4156 --set block_global=false --set connection_strategy=lazy
pause
