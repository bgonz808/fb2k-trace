@echo off
rem Run as administrator (right-click, Run as administrator, or from an elevated terminal):
rem installs what the tools need from an administrator - see dev-setup.ps1. Says which sandbox:
rem   dev-setup.cmd -Sandbox "<its foobar2000.exe>"   (uv run fb2k-ready prints the whole command)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0dev-setup.ps1" %*
pause
