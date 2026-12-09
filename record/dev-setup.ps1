# Once, as administrator: what the soak tools need that only an administrator can give.
#   1. heap stack collection (UMDH) for a copy of the sandbox kept for it alone (fb2k-umdh),
#      matched by its full path (umdh-enable.cmd): collecting stacks slows a process (the
#      Intel encoder started in 10-22 s instead of 2.4, 2026-12-04), so the everyday sandbox
#      (fb2k-helper) never does; a foobar2000 anywhere else is not touched
#   2. %ProgramData%\fb2k-trace: only administrators and SYSTEM may write; the
#      trace script and its settings in trace\; traces and results in trace\out\, which this
#      user alone may read and delete
#   3. the scheduled task \foobar2000\fb2k-trace: trace\trace-task.ps1 (and the WPR
#      profiles it records cpu, faults, gpu and retained with: fb2k-trace.wprp) as SYSTEM, on
#      demand only, runnable by this user without a prompt, stopped after 5 minutes
#   4. the firewall: both copies' stream servers allowed on private networks only (so they
#      never ask), and no rule left for a sandbox somewhere it no longer is
# Nothing is installed over a link or junction. dev-undo.ps1 takes all of it away. Until 2026-12-09
# the recorder was named after foo_out_chromecast (its task, %ProgramData% folder and firewall rule):
# those are let go here, and the user's symbol cache moves to %LOCALAPPDATA%\fb2k-trace.
#Requires -RunAsAdministrator
param([string]$Sandbox = (Join-Path $env:LOCALAPPDATA 'foo_out_chromecast-dev\fb2k-helper\foobar2000.exe'),
      [string]$UmdhCopy = (Join-Path $env:LOCALAPPDATA 'foo_out_chromecast-dev\fb2k-umdh\foobar2000.exe'))
$ErrorActionPreference = 'Stop'
$base = Join-Path $env:ProgramData 'fb2k-trace'
$root = Join-Path $base 'trace'
$out = Join-Path $root 'out'
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not (Test-Path -LiteralPath $Sandbox)) { throw "No sandbox foobar2000 at $Sandbox" }
if (-not (Test-Path -LiteralPath $UmdhCopy)) { throw "No copy for heap stacks at $UmdhCopy (a copy of the sandbox's folder)" }
# 0. the recorder's old names (until 2026-12-09), let go; the user's own folder for requests and symbols
Unregister-ScheduledTask -TaskName 'foo_out_chromecast trace' -Confirm:$false -ErrorAction SilentlyContinue
$old = Join-Path $env:ProgramData 'foo_out_chromecast-dev'
if ((Test-Path -LiteralPath $old) -and -not ((Get-Item -LiteralPath $old -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
  Remove-Item -LiteralPath $old -Recurse -Force
}
$userFolder = Join-Path $env:LOCALAPPDATA 'fb2k-trace'
New-Item -ItemType Directory -Force -Path $userFolder | Out-Null
$oldSymbols = Join-Path $env:LOCALAPPDATA 'foo_out_chromecast-dev\symbols'
$symbols = Join-Path $userFolder 'symbols'
if ((Test-Path -LiteralPath $oldSymbols) -and -not (Test-Path -LiteralPath $symbols)) {
  Move-Item -LiteralPath $oldSymbols -Destination $symbols
}

foreach ($folder in @($base, $root, $out)) {
  if (Test-Path -LiteralPath $folder) {
    if ((Get-Item -LiteralPath $folder -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
      throw "$folder is a link or junction: nothing installed"
    }
  } else {
    New-Item -ItemType Directory -Path $folder | Out-Null
  }
}

# 1. heap stacks for the copy kept for it only
& cmd.exe /c "`"$PSScriptRoot\umdh-enable.cmd`" `"$UmdhCopy`""
if ($LASTEXITCODE -ne 0) { throw 'umdh-enable.cmd failed' }

# 2. the folders' rights: administrators and SYSTEM write; users read and run; out\ this user only
& icacls.exe $base /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $base" }
& icacls.exe $out /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*${user}:(OI)(CI)(RX,D)" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $out" }
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'trace-task.ps1') -Destination (Join-Path $root 'trace-task.ps1') -Force
# The recording profiles (WPR, memory mode, bounded) beside it: the task never reads one from a
# place users can write.
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'fb2k-trace.wprp') -Destination (Join-Path $root 'fb2k-trace.wprp') -Force
$request = Join-Path $userFolder 'trace-request.txt'
Set-Content -LiteralPath (Join-Path $root 'settings.txt') -Value @("request=$request", "sandbox=$Sandbox",
                                                                    "sandbox_umdh=$UmdhCopy", "out=$out")

# 3. the task
$xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>fb2k-trace: one kernel-level trace on request, within fixed limits (record\trace-task.ps1), of foobar2000 and the component under scrutiny.</Description>
    <SecurityDescriptor>D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;GRGX;;;$user)</SecurityDescriptor>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$powershell</Command>
      <Arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$root\trace-task.ps1"</Arguments>
    </Exec>
  </Actions>
</Task>
"@
Register-ScheduledTask -TaskName 'fb2k-trace' -TaskPath '\foobar2000\' -Xml $xml -Force | Out-Null

# 4. the firewall (only rules for a program named ...\fb2k-helper\ or ...\fb2k-umdh\foobar2000.exe are touched)
$rule = 'foobar2000 sandbox (fb2k-trace)'
Get-NetFirewallApplicationFilter |
  Where-Object { $_.Program -like '*\fb2k-helper\foobar2000.exe' -or $_.Program -like '*\fb2k-umdh\foobar2000.exe' -or
                 $_.Program -like '*\fb2k-probe\foobar2000.exe' } |
  Get-NetFirewallRule | Remove-NetFirewallRule
foreach ($program in @($Sandbox, $UmdhCopy)) {
  New-NetFirewallRule -DisplayName $rule -Direction Inbound -Program $program -Action Allow -Profile Private | Out-Null
}

"Installed:"
"  heap stacks (UMDH) for $UmdhCopy only (from its next start); $Sandbox runs without"
"  $root (administrators write; users read), $out (this user reads and deletes)"
"  task \foobar2000\fb2k-trace (SYSTEM, on demand, 5 minutes at most); requests and symbols in $userFolder"
"  firewall: '$rule' (private networks only); older sandbox rules removed"
"Undo: dev-undo.cmd as administrator."
