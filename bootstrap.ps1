# Gets the .NET SDK that global.json names into .dotnet\ beside this file (git-ignored; no
# administrator, nothing machine-wide) with Microsoft's own dotnet-install.ps1 - run only if its
# Authenticode signature is Microsoft's - then builds FbTrace and runs its tests with it. Run it
# again any time: an SDK already there is kept. The CLI's telemetry is off for these runs.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File bootstrap.ps1 [-NoTests]
#
# Afterwards: .dotnet\dotnet.exe analyze\FbTrace\bin\Release\net10.0\FbTrace.dll <trace> <pid> ...
param([switch]$NoTests)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -eq 'Desktop') {
  # Started from PowerShell 7, Windows PowerShell inherits 7's module path and cannot load its own
  # modules (the signature check, the installer's unzip): use the machine's own path.
  $env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
}
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
# No build servers left running afterwards (the compiler's stays for ten minutes otherwise, and holds
# .dotnet\ open).
$env:MSBUILDDISABLENODEREUSE = '1'
$env:DOTNET_CLI_USE_MSBUILD_SERVER = '0'
$env:UseSharedCompilation = 'false'
$root = $PSScriptRoot
$version = (Get-Content -Raw -LiteralPath (Join-Path $root 'global.json') | ConvertFrom-Json).sdk.version
$folder = Join-Path $root '.dotnet'
$dotnet = Join-Path $folder 'dotnet.exe'

if (-not (Test-Path -LiteralPath (Join-Path $folder "sdk\$version"))) {
  $installer = Join-Path ([IO.Path]::GetTempPath()) "dotnet-install-$PID.ps1"
  try {
    Invoke-WebRequest -Uri 'https://dot.net/v1/dotnet-install.ps1' -OutFile $installer -UseBasicParsing
    $signature = Get-AuthenticodeSignature -LiteralPath $installer
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '^CN=Microsoft Corporation,') {
      throw "dotnet-install.ps1 is not signed by Microsoft ($($signature.Status)): not run"
    }
    & $installer -Version $version -InstallDir $folder -NoPath
  }
  finally {
    Remove-Item -LiteralPath $installer -ErrorAction SilentlyContinue
  }
}

# From this folder, wherever it was started: dotnet finds global.json (the SDK, the test runner) from
# the current one.
Push-Location -LiteralPath $root
try {
  & $dotnet build (Join-Path $root 'analyze\FbTrace') -c Release --nologo -v q
  $code = $LASTEXITCODE
  if ($code -eq 0 -and -not $NoTests -and (Test-Path -LiteralPath (Join-Path $root 'analyze\FbTrace.Tests'))) {
    & $dotnet test --project (Join-Path $root 'analyze\FbTrace.Tests') -c Release
    $code = $LASTEXITCODE
  }
}
finally { Pop-Location }
exit $code
