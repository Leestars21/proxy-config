param([ValidateSet('check','test','build')][string]$Action = 'build')
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Set-Location -LiteralPath $projectRoot
$installedCargo = Get-Command cargo.exe -ErrorAction SilentlyContinue
if (-not $installedCargo) { throw 'Install Rust MSVC and Visual Studio C++ build tools first. See docs/development.md.' }
$cargo = $installedCargo.Source
$env:CARGO_TARGET_DIR = Join-Path $projectRoot 'build\rust-target'
if ($env:RUSTFLAGS -notmatch 'target-feature=\+crt-static') {
    $env:RUSTFLAGS = ($env:RUSTFLAGS + ' -C target-feature=+crt-static').Trim()
}
$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
if (Test-Path -LiteralPath $vswhere) {
    $vsRoot = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($vsRoot) {
        $vsDev = Join-Path $vsRoot 'Common7\Tools\VsDevCmd.bat'
        $compilerEnvironment = & $env:ComSpec /s /c ('"' + $vsDev + '" -no_logo -arch=x64 -host_arch=x64 >nul && set')
        foreach ($entry in $compilerEnvironment) {
            if ($entry -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2], 'Process') }
        }
    }
}
$arguments = @($Action, '--locked', '--manifest-path', (Join-Path $projectRoot 'rust-ui\Cargo.toml'))
if ($Action -eq 'build') { $arguments += '--release' }
& $cargo @arguments
if ($LASTEXITCODE -ne 0) { throw ('Rust ' + $Action + ' failed.') }
