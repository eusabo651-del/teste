@echo off
title Add Firewall Rule
echo.
echo Adding firewall rule for port 7777...
netsh advfirewall firewall delete rule name="FakherProxy" >nul 2>&1
netsh advfirewall firewall add rule name="FakherProxy" dir=in action=allow protocol=TCP localport=7777
echo.
echo Done.
pause
