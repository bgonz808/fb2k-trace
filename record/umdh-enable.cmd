@echo off
rem Turns on Windows' heap stack collection (gflags +ust, FLG_USER_STACK_TRACE_DB) for the
rem sandbox foobar2000 only - matched by its full path (Image File Execution Options with a
rem path filter) - so that UMDH can name who holds heap memory, by call stack. A foobar2000
rem anywhere else (the player in Program Files) is not matched. It takes effect when the
rem sandbox next starts. Run once, as administrator; umdh-disable.cmd takes it away again.
rem
rem   umdh-enable.cmd <full path of the sandbox's foobar2000.exe>
setlocal
set "EXE=%~1"
if "%EXE%"=="" (
  echo Which copy? umdh-enable.cmd ^<full path of its foobar2000.exe^>
  exit /b 2
)
set "KEY=HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\foobar2000.exe"
if not exist "%EXE%" (
  echo No foobar2000 at %EXE%
  exit /b 2
)
reg add "%KEY%" /v UseFilter /t REG_DWORD /d 1 /f >nul || exit /b 1
reg add "%KEY%\foc-sandbox" /v FilterFullPath /t REG_SZ /d "%EXE%" /f >nul || exit /b 1
reg add "%KEY%\foc-sandbox" /v GlobalFlag /t REG_DWORD /d 0x1000 /f >nul || exit /b 1
echo Heap stack collection is on for %EXE% only (from its next start).
