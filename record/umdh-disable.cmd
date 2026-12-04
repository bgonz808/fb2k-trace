@echo off
rem Takes away what umdh-enable.cmd set: the Image File Execution Options key for
rem foobar2000.exe as a whole (there was none on this machine before it, 2026-12-04). A
rem running sandbox keeps collecting until it ends. Run as administrator.
setlocal
set "KEY=HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\foobar2000.exe"
reg query "%KEY%" >nul 2>&1 || (
  echo Nothing to take away.
  exit /b 0
)
reg delete "%KEY%" /f >nul || exit /b 1
echo Heap stack collection is off: the key is gone.
