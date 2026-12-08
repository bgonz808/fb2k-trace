# One kernel-level trace, as the scheduled task "foo_out_chromecast trace" runs it (SYSTEM, on
# demand, never on the screen): the kind the request file asks, within fixed limits, and always a
# result line. Installed by dev-setup.ps1 into an administrators-only folder; this copy in the
# repository is its source.
#
# Profiles: cpu (processor samples, switches, ready threads, with stacks), faults (page faults
# and commits/decommits, with stacks: memory first touched, and commit churn), gpu (the
# graphics kernel's queue and our events), heap (one process's heap, with stacks), retained
# (commits, frees, threads made and GPU allocations, with stacks, no page faults: light enough
# for a whole cast, its stop and what stays after it).
#
# The request (a user-writable file) is data, never code: profile = cpu | faults | gpu | heap |
# retained, seconds = a number, pid = a number (heap only, and only a process of the sandbox's
# own path). Anything else is refused. Limits, all held here:
#   time      5-120 s; retained up to 240 s (the task itself is stopped after 5 minutes, and
#             WPR's stop takes ~30 s)
#   size      1 GB in all, circular files: the newest kept if a trace outgrows it - and said so
#   headroom  starts only with the trace's peak on disk plus 8 GB free (WPR: twice its buffers -
#             the stop's per-collector files, then the merged one), and its buffers plus 4 GB of
#             memory free
#   count     traces older than a day are deleted, and at most one is kept from before
#   spacing   none within 2 minutes of the last one started
param()
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$settings = @{}
foreach ($line in Get-Content -LiteralPath (Join-Path $here 'settings.txt')) {
  $name, $value = $line -split '=', 2
  if ($name) { $settings[$name.Trim()] = "$value".Trim() }
}
$out = $settings['out']
$xperf = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Windows Performance Toolkit\xperf.exe'
$wpr = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Windows Performance Toolkit\wpr.exe'
$wprp = Join-Path $here 'fb2k-trace.wprp'  # (copied here by dev-setup: never read from a user-writable place)
$wprProfiles = @{ cpu = 'Cpu'; faults = 'Faults'; gpu = 'Gpu'; retained = 'Retained' }
$wprBuffersMb = 896  # its profiles: 768 MB kernel + 128 MB events
$capMb = 1024
$reserveGb = 8
$memoryReserveGb = 4
$bufferKb = 1024
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$marker = Join-Path $out 'running.txt'
# Written the moment the recorder runs, removed when the run ends however it ends: a launcher
# waits for it (newer than its request) before it starts what it wants traced from the very start.
$recording = Join-Path $out 'recording.txt'

function Write-Recording {
  Set-Content -LiteralPath $recording -Value ('{0} {1} {2}' -f (Get-Date -Format 'o'), $profileName, $seconds)
}

function Write-Result([string]$text) {
  $line = '{0} {1}' -f (Get-Date -Format 's'), $text
  Remove-Item -LiteralPath $recording -ErrorAction SilentlyContinue
  Set-Content -LiteralPath (Join-Path $out "result-$stamp.txt") -Value $line
  Set-Content -LiteralPath (Join-Path $out 'latest.txt') -Value $line
}

function Stop-Ours {
  # Only sessions this task started (a run stopped before its end leaves the marker).
  if (Test-Path -LiteralPath $marker) {
    foreach ($session in (Get-Content -LiteralPath $marker)) {
      if ($session -eq 'wpr') { & $wpr -cancel 2>$null | Out-Null }
      elseif ($session -eq 'kernel') { & $xperf -stop 2>$null | Out-Null } elseif ($session) { & $xperf -stop $session 2>$null | Out-Null }
    }
    Remove-Item -LiteralPath $marker -ErrorAction SilentlyContinue
  }
}

try {
  Stop-Ours
  # ---- the request, as data
  $request = @{}
  if (Test-Path -LiteralPath $settings['request']) {
    foreach ($line in (Get-Content -LiteralPath $settings['request'] -TotalCount 10)) {
      $name, $value = $line -split '=', 2
      if ($name) { $request[$name.Trim().ToLowerInvariant()] = "$value".Trim() }
    }
  }
  $profileName = $request['profile']
  if ($profileName -notin @('cpu', 'faults', 'gpu', 'heap', 'retained')) { Write-Result "refused: profile '$profileName' (cpu, faults, gpu, heap or retained)"; exit 2 }
  $seconds = 60
  if ($request['seconds'] -match '^\d{1,4}$') { $seconds = [int]$request['seconds'] }
  $mostSeconds = if ($profileName -eq 'retained') { 240 } else { 120 }
  $seconds = [Math]::Min([Math]::Max($seconds, 5), $mostSeconds)
  $processId = 0
  if ($profileName -eq 'heap') {
    if ($request['pid'] -notmatch '^\d{1,7}$') { Write-Result 'refused: heap needs pid = the sandbox foobar2000'; exit 2 }
    $processId = [int]$request['pid']
    $target = Get-Process -Id $processId -ErrorAction SilentlyContinue
    if (-not $target -or ($target.Path -ne $settings['sandbox'] -and $target.Path -ne $settings['sandbox_umdh'])) { Write-Result "refused: process $processId is not a sandbox foobar2000 ($($settings['sandbox']), $($settings['sandbox_umdh']))"; exit 2 }
  }

  # ---- what is kept, and the headroom
  Get-ChildItem -LiteralPath $out -Filter '*.etl' | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-1) } | Remove-Item
  $runs = @(Get-ChildItem -LiteralPath $out -Filter '*.etl' | Group-Object { $_.Name.Substring(0, 15) } | Sort-Object Name)
  if ($runs.Count -ge 2) { $runs[0..($runs.Count - 2)] | ForEach-Object { $_.Group | Remove-Item } }
  $drive = Get-PSDrive -Name ((Get-Item -LiteralPath $out).PSDrive.Name)
  $freeGb = $drive.Free / 1GB
  # WPR's stop writes each collector's buffers to its own file, then merges them into one: twice
  # the trace at its peak (measured 2026-12-04: a 528 MB trace with 548 MB of those files), deleted after.
  $peakMb = if ($wprProfiles.ContainsKey($profileName)) { 2 * $wprBuffersMb } else { $capMb }
  if ($freeGb -lt ($peakMb / 1024) + $reserveGb) { Write-Result ('refused: {0:F1} GB free on {1}:, needs {2:F1} (the trace at its peak {3} MB and {4} GB kept free)' -f $freeGb, $drive.Name, (($peakMb / 1024) + $reserveGb), $peakMb, $reserveGb); exit 3 }
  $memoryGb = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB
  $buffersMb = if ($wprProfiles.ContainsKey($profileName)) { $wprBuffersMb } else { 512 }
  if ($memoryGb -lt ($buffersMb / 1024) + $memoryReserveGb) { Write-Result ('refused: {0:F1} GB of memory free, needs {1:F1}' -f $memoryGb, (($buffersMb / 1024) + $memoryReserveGb)); exit 3 }
  $started = Join-Path $out 'last-started.txt'
  if ((Test-Path -LiteralPath $started) -and ((Get-Item -LiteralPath $started).LastWriteTime -gt (Get-Date).AddMinutes(-2))) { Write-Result 'refused: a trace started less than 2 minutes ago'; exit 5 }
  Set-Content -LiteralPath $started -Value (Get-Date -Format 's')

  # ---- WPR: memory mode, nothing written while it records; one file at the stop. Any other
  # trace file that appears meanwhile (ours, or in Windows' temp folders) is a copy: watched
  # five times a second, and the result says so.
  if ($wprProfiles.ContainsKey($profileName)) {
    $file = Join-Path $out "$stamp-$profileName.etl"
    Set-Content -LiteralPath $marker -Value 'wpr'
    & $wpr -start "$wprp!$($wprProfiles[$profileName])" | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Ours; Write-Result "refused: WPR would not start (exit $LASTEXITCODE; another trace running?)"; exit 4 }
    $began = Get-Date
    Write-Recording
    Start-Sleep -Seconds $seconds
    $watched = @($out, (Join-Path $env:SystemRoot 'Temp'), (Join-Path $env:SystemRoot 'SystemTemp'), $env:TEMP) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
    $before = @{}
    foreach ($folder in $watched) { Get-ChildItem -LiteralPath $folder -Filter '*.etl*' -File -ErrorAction SilentlyContinue | ForEach-Object { $before[$_.FullName] = $true } }
    $stopping = Start-Process -FilePath $wpr -ArgumentList @('-stop', "`"$file`"", '-skipPdbGen') -PassThru -WindowStyle Hidden
    $peakOthers = 0.0
    $seen = @{}
    while (-not $stopping.HasExited) {
      $others = 0.0
      foreach ($folder in $watched) {
        Get-ChildItem -LiteralPath $folder -Filter '*.etl*' -File -ErrorAction SilentlyContinue |
          Where-Object { $_.FullName -ne $file -and -not $before.ContainsKey($_.FullName) } |
          ForEach-Object { $others += $_.Length; $seen[$_.FullName] = $true }
      }
      $peakOthers = [Math]::Max($peakOthers, $others)
      Start-Sleep -Milliseconds 200
    }
    Remove-Item -LiteralPath $marker -ErrorAction SilentlyContinue
    $took = ((Get-Date) - $began).TotalSeconds
    if ($stopping.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $file)) { Write-Result "failed: WPR's stop (exit $($stopping.ExitCode))"; exit 1 }
    $size = (Get-Item -LiteralPath $file).Length / 1MB
    $once = if ($seen.Count -eq 0) { 'written once' } else { ('other trace files during the stop: {0} at most {1:F0} MB ({2})' -f $seen.Count, ($peakOthers / 1MB), (($seen.Keys | ForEach-Object { Split-Path -Leaf $_ }) -join ', ')) }
    $state = if ($size -ge 0.95 * $wprBuffersMb) { 'size limit reached (memory buffers full: the newest kept)' } else { 'complete' }
    Write-Result ('{0}: {1} {2:F0} s; {3} {4:F0} MB; WPR, {5}' -f $state, $profileName, $took, (Split-Path -Leaf $file), $size, $once)
    exit 0
  }

  # ---- xperf (heap): the sessions: (name, file, cap MB, arguments)
  $kernelFile = Join-Path $out "$stamp-kernel.etl"
  $sessions = @()
  switch ($profileName) {
    'cpu' { $sessions += , @('kernel', $kernelFile, $capMb, @('-on', 'PROC_THREAD+LOADER+PROFILE+CSWITCH+DISPATCHER', '-stackwalk', 'Profile+CSwitch+ReadyThread', '-SetProfInt', '10000')) }
    'faults' { $sessions += , @('kernel', $kernelFile, $capMb, @('-on', 'PROC_THREAD+LOADER+ALL_FAULTS+VIRT_ALLOC', '-stackwalk', 'PagefaultDemandZero+PagefaultTransition+PagefaultHard+VirtualAlloc+VirtualFree')) }
    'gpu' {
      $sessions += , @('kernel', $kernelFile, 256, @('-on', 'PROC_THREAD+LOADER+CSWITCH+DISPATCHER'))
      $sessions += , @('focuser', (Join-Path $out "$stamp-user.etl"), ($capMb - 256), @('-start', 'focuser', '-on', '8dc9c1ef-3e87-4413-abb3-718295454a3a+Microsoft-Windows-DxgKrnl:0x1:4'))
    }
    'heap' {
      $sessions += , @('kernel', $kernelFile, 64, @('-on', 'PROC_THREAD+LOADER'))
      $sessions += , @('focheap', (Join-Path $out "$stamp-heap.etl"), ($capMb - 64), @('-start', 'focheap', '-heap', '-Pid', "$processId", '-stackwalk', 'HeapAlloc+HeapRealloc'))
    }
  }
  Set-Content -LiteralPath $marker -Value ($sessions | ForEach-Object { $_[0] })
  foreach ($session in $sessions) {
    $arguments = $session[3] + @('-BufferSize', "$bufferKb", '-MinBuffers', '64', '-MaxBuffers', '256', '-FileMode', 'Circular', '-MaxFile', "$($session[2])", '-f', $session[1])
    & $xperf @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Ours; Write-Result "refused: xperf would not start the $($session[0]) session (exit $LASTEXITCODE; another trace running?)"; exit 4 }
  }
  $began = Get-Date
  Write-Recording
  Start-Sleep -Seconds $seconds
  $lost = 0
  foreach ($session in $sessions) {
    $name = if ($session[0] -eq 'kernel') { 'NT Kernel Logger' } else { $session[0] }
    $text = (& $xperf -loggers $name 2>$null) -join "`n"
    foreach ($match in [regex]::Matches($text, '(?:Events|Buffers) Lost:\s*(\d+)')) { $lost += [int]$match.Groups[1].Value }
  }
  Stop-Ours
  $took = ((Get-Date) - $began).TotalSeconds
  $parts = @()
  $full = $false
  foreach ($session in $sessions) {
    $size = if (Test-Path -LiteralPath $session[1]) { (Get-Item -LiteralPath $session[1]).Length / 1MB } else { 0 }
    if ($size -ge 0.95 * $session[2]) { $full = $true }
    $parts += ('{0} {1:F0} MB' -f (Split-Path -Leaf $session[1]), $size)
  }
  $state = if ($full) { 'size limit reached (the oldest part was written over: the newest kept)' } elseif ($lost -gt 0) { "events lost: $lost" } else { 'complete' }
  Write-Result ('{0}: {1} {2:F0} s; {3}; events lost {4}' -f $state, $profileName, $took, ($parts -join ', '), $lost)
  exit 0
} catch {
  Stop-Ours
  Write-Result "failed: $($_.Exception.Message)"
  exit 1
}
