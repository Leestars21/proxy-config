$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if (Test-Path -LiteralPath (Join-Path $projectRoot 'dist\ProxyConfig\data')) {
    throw 'Packaging refused: Python runtime data exists. Use a clean checkout.'
}
& (Join-Path $PSScriptRoot 'python.ps1') -m PyInstaller --noconfirm ProxyConfig.spec
if ($LASTEXITCODE -ne 0) { throw 'ProxyConfig build failed.' }
