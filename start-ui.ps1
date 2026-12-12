$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'scripts\python.ps1') -m proxy_config @args
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
