# As administrator: takes away everything dev-setup.ps1 installed - the task, the heap stack
# collection for the sandbox, and %ProgramData%\fb2k-trace with any traces in it (and the names
# the recorder had until 2026-12-09, if any are left).
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Continue'
Unregister-ScheduledTask -TaskName 'fb2k-trace' -TaskPath '\foobar2000\' -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'foo_out_chromecast trace' -Confirm:$false -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName 'foobar2000 sandbox (fb2k-trace)' -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName 'foobar2000 sandbox (foo_out_chromecast tests)' -ErrorAction SilentlyContinue
& cmd.exe /c "`"$PSScriptRoot\umdh-disable.cmd`""
foreach ($base in @((Join-Path $env:ProgramData 'fb2k-trace'), (Join-Path $env:ProgramData 'foo_out_chromecast-dev'))) {
  if (Test-Path -LiteralPath $base) {
    if ((Get-Item -LiteralPath $base -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
      "Not removed: $base is a link or junction"
    } else {
      Remove-Item -LiteralPath $base -Recurse -Force
    }
  }
}
"Removed: the task, the sandbox's firewall rule, heap stacks for the sandbox, the recorder's folder."
