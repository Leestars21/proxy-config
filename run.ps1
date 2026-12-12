$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'scripts\python.ps1') (Join-Path $PSScriptRoot 'main.py') @args
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
