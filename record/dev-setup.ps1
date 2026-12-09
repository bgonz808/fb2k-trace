# Once, as administrator: what the soak tools need that only an administrator can give.
#   1. heap stack collection (UMDH), where there is a copy of the sandbox kept for it alone (a
#      fb2k-umdh folder beside the sandbox's, or -UmdhCopy), matched by its full path
#      (umdh-enable.cmd): collecting stacks slows a process several times over, so the everyday
#      sandbox never does; a foobar2000 anywhere else is not touched. No such copy: skipped
#   2. %ProgramData%\fb2k-trace: only administrators and SYSTEM may write; the
#      trace script and its settings in trace\; traces and results in trace\out\, which this
#      user alone may read and delete
#   3. the scheduled task \foobar2000\fb2k-trace: trace\trace-task.ps1 (and the WPR
#      profiles it records cpu, faults, gpu and retained with: fb2k-trace.wprp) as SYSTEM, on
#      demand only, runnable by this user without a prompt, stopped after 5 minutes
#   4. the firewall: both copies' stream servers allowed on private networks only (so they
#      never ask), and no rule left for a sandbox somewhere it no longer is
# Again any time: it installs the same over itself. The task runs its script as SYSTEM, so that
# script's folder is never one something else could write: made with its rights in one step, or,
# when it is there already, used only if administrators or SYSTEM own it (anyone may make a folder in
# %ProgramData%, and an owner can always change the rights back). Nothing is installed over a link
# or junction, and nothing in the user's own profile is touched from here. dev-undo.ps1 takes all of
# it away.
#Requires -RunAsAdministrator
param([Parameter(Mandatory)][string]$Sandbox, [string]$UmdhCopy = '')
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -eq 'Desktop') {
  # Started from PowerShell 7, Windows PowerShell inherits 7's module path and cannot load its own
  # modules: use the machine's own path.
  $env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
}
$base = Join-Path $env:ProgramData 'fb2k-trace'
$root = Join-Path $base 'trace'
$out = Join-Path $root 'out'
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$Sandbox = [IO.Path]::GetFullPath($Sandbox)
if (-not (Test-Path -LiteralPath $Sandbox -PathType Leaf)) { throw "No sandbox foobar2000 at $Sandbox" }
$folderName = Split-Path -Leaf (Split-Path -Parent $Sandbox)
if ((Split-Path -Leaf $Sandbox) -ne 'foobar2000.exe' -or $folderName -notin @('fb2k-helper', 'fb2k-probe')) {
  throw "Not a sandbox: $Sandbox (a foobar2000.exe in a folder named fb2k-helper or fb2k-probe)"
}
if (-not $UmdhCopy) {
  $beside = Join-Path (Split-Path -Parent (Split-Path -Parent $Sandbox)) 'fb2k-umdh\foobar2000.exe'
  if (Test-Path -LiteralPath $beside -PathType Leaf) { $UmdhCopy = $beside }
} elseif (-not (Test-Path -LiteralPath $UmdhCopy -PathType Leaf)) {
  throw "No copy for heap stacks at $UmdhCopy"
}

# A folder with exactly these rights, owned by one of $owners: made with them at once (never a moment
# with its parent's, which may let anyone add files), or the one there already if it is trusted.
function Set-SecuredFolder([string]$path, [string]$sddl, [string[]]$owners = @('S-1-5-32-544', 'S-1-5-18')) {
  $security = New-Object System.Security.AccessControl.DirectorySecurity
  # (The owner and the access rules: writing audit rules too would need another privilege.)
  $security.SetSecurityDescriptorSddlForm($sddl, 'Owner, Access')
  if (-not (Test-Path -LiteralPath $path)) {
    if ($PSVersionTable.PSEdition -eq 'Desktop') { [void][IO.Directory]::CreateDirectory($path, $security) }
    else { [void][IO.FileSystemAclExtensions]::CreateDirectory($security, $path) }
  }
  # (Looked at after making it too: had something made it first, that one is what is here.)
  $there = Get-Item -LiteralPath $path -Force
  if (-not $there.PSIsContainer -or ($there.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "$path is a file, link or junction: nothing installed"
  }
  $owner = (Get-Acl -LiteralPath $path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  if ($owner -notin $owners) {
    throw "$path is owned by $owner, not by administrators - something else made it. Nothing installed: look at it, delete it, and run this again."
  }
  if ($PSVersionTable.PSEdition -eq 'Desktop') { $there.SetAccessControl($security) }
  else { [IO.FileSystemAclExtensions]::SetAccessControl($there, $security) }
}

# Administrators and SYSTEM write, users read and run; out\ this user only: to read, and to delete what
# is in it (not the folder; and never WriteAttributes: it could make a link of it for SYSTEM to follow).
$writers = '(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
Set-SecuredFolder $base "O:BAD:PAI$writers(A;OICI;0x1200a9;;;BU)"
Set-SecuredFolder $root "O:BAD:PAI$writers(A;OICI;0x1200a9;;;BU)"
Set-SecuredFolder $out "O:BAD:PAI$writers(A;;0x1200a9;;;$user)(A;OICIIO;0x1300a9;;;$user)"

# 1. heap stacks for the copy kept for it only
if ($UmdhCopy) {
  & cmd.exe /c "`"$PSScriptRoot\umdh-enable.cmd`" `"$UmdhCopy`""
  if ($LASTEXITCODE -ne 0) { throw 'umdh-enable.cmd failed' }
}

# 2. the task's script, profiles and settings: new files, with the folder's rights
foreach ($name in @('trace-task.ps1', 'fb2k-trace.wprp', 'settings.txt', 'dev-setup.ps1')) {
  $file = Join-Path $root $name
  if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'trace-task.ps1') -Destination (Join-Path $root 'trace-task.ps1') -Force
# The recording profiles (WPR, memory mode, bounded) beside it: the task never reads one from a
# place users can write.
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'fb2k-trace.wprp') -Destination (Join-Path $root 'fb2k-trace.wprp') -Force
# (This script too, never run from there: fb2k-ready sees by it that a later one is to be run.)
Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $root 'dev-setup.ps1') -Force
$request = Join-Path $env:LOCALAPPDATA 'fb2k-trace\trace-request.txt'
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
foreach ($program in @($Sandbox, $UmdhCopy) | Where-Object { $_ }) {
  New-NetFirewallRule -DisplayName $rule -Direction Inbound -Program $program -Action Allow -Profile Private | Out-Null
}

"Installed:"
if ($UmdhCopy) { "  heap stacks (UMDH) for $UmdhCopy only (from its next start); $Sandbox runs without" }
else { "  no heap stacks (no fb2k-umdh copy beside the sandbox: only the heap profile needs one)" }
"  $root (administrators write; users read), $out (this user reads and deletes)"
"  task \foobar2000\fb2k-trace (SYSTEM, on demand, 5 minutes at most); it reads $request"
"  firewall: '$rule' (private networks only); older sandbox rules removed"
"Undo: dev-undo.cmd as administrator."
