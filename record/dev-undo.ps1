# As administrator: takes away everything dev-setup.ps1 installed - the task, the heap stack
# collection for the sandbox, and %ProgramData%\foo_out_chromecast-dev with any traces in it.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Continue'
Unregister-ScheduledTask -TaskName 'foo_out_chromecast trace' -Confirm:$false -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName 'foobar2000 sandbox (foo_out_chromecast tests)' -ErrorAction SilentlyContinue
& cmd.exe /c "`"$PSScriptRoot\umdh-disable.cmd`""
$base = Join-Path $env:ProgramData 'foo_out_chromecast-dev'
if (Test-Path -LiteralPath $base) {
  if ((Get-Item -LiteralPath $base -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    "Not removed: $base is a link or junction"
  } else {
    Remove-Item -LiteralPath $base -Recurse -Force
  }
}
"Removed: the task, the sandbox's firewall rule, heap stacks for the sandbox, $base."
