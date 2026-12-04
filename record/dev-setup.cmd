@echo off
rem Run as administrator (right-click, Run as administrator, or from an elevated terminal):
rem installs what the soak tools need from an administrator - see dev-setup.ps1.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0dev-setup.ps1"
pause
