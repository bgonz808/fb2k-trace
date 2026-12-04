@echo off
rem Run as administrator (right-click, Run as administrator, or from an elevated terminal):
rem removes what the soak tools need from an administrator - see dev-undo.ps1.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0dev-undo.ps1"
pause
