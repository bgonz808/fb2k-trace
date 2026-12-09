# As administrator: takes away everything dev-setup.ps1 installed - the task, the heap stack
# collection for the sandbox, and %ProgramData%\fb2k-trace with any traces in it.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Continue'
if ($PSVersionTable.PSEdition -eq 'Desktop') {
  # Started from PowerShell 7, Windows PowerShell inherits 7's module path and cannot load its own
  # modules: use the machine's own path.
  $env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
}
Unregister-ScheduledTask -TaskName 'fb2k-trace' -TaskPath '\foobar2000\' -Confirm:$false -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName 'foobar2000 sandbox (fb2k-trace)' -ErrorAction SilentlyContinue
& cmd.exe /c "`"$PSScriptRoot\umdh-disable.cmd`""
$base = Join-Path $env:ProgramData 'fb2k-trace'
if (Test-Path -LiteralPath $base) {
  # (Only the folder dev-setup made: one of another owner's could lead a delete elsewhere.)
  $owner = (Get-Acl -LiteralPath $base).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  if ((Get-Item -LiteralPath $base -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    "Not removed: $base is a link or junction"
  } elseif ($owner -notin @('S-1-5-32-544', 'S-1-5-18')) {
    "Not removed: $base is owned by $owner, not by administrators"
  } else {
    Remove-Item -LiteralPath $base -Recurse -Force
  }
}
"Removed: the task, the sandbox's firewall rule, heap stacks for the sandbox, the recorder's folder."
