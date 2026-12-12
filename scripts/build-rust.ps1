param(
    [ValidateSet('check','test','build')][string]$Action = 'build',
    [ValidateSet('', 'x86_64-pc-windows-msvc', 'x86_64-pc-windows-gnu')][string]$Target = ''
)
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Set-Location -LiteralPath $projectRoot
$installedCargo = Get-Command cargo.exe -ErrorAction SilentlyContinue
if (-not $installedCargo) { throw 'Install Rust and the Windows build tools first. See docs/development.md.' }
$cargo = $installedCargo.Source
if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $projectRoot 'build\rust-target' }
$rustFlags = @()
if ($env:CARGO_ENCODED_RUSTFLAGS) {
    $rustFlags = @($env:CARGO_ENCODED_RUSTFLAGS.Split([char]0x1f))
} elseif ($env:RUSTFLAGS) {
    $rustFlags = @($env:RUSTFLAGS -split '\s+' | Where-Object { $_ })
}
if ($rustFlags -notcontains 'target-feature=+crt-static') {
    $rustFlags += @('-C', 'target-feature=+crt-static')
}
# Avoid embedding private checkout and dependency-cache paths in distributed binaries.
$sourceMapping = '--remap-path-prefix=' + $projectRoot + '=/src/proxy-config'
if ($rustFlags -notcontains $sourceMapping) { $rustFlags += $sourceMapping }
$targetMapping = '--remap-path-prefix=' + $env:CARGO_TARGET_DIR + '=/target'
if ($rustFlags -notcontains $targetMapping) { $rustFlags += $targetMapping }
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE '.rustup' }
foreach ($mapping in @(@{Home=$cargoHome; Public='/cargo'}, @{Home=$rustupHome; Public='/rust-toolchain'})) {
    if ($mapping.Home) {
        $pathMapping = '--remap-path-prefix=' + $mapping.Home + '=' + $mapping.Public
        if ($rustFlags -notcontains $pathMapping) { $rustFlags += $pathMapping }
    }
}
$env:CARGO_ENCODED_RUSTFLAGS = $rustFlags -join [char]0x1f
if ($Target -eq 'x86_64-pc-windows-gnu') {
    $gcc = Get-Command gcc.exe -ErrorAction SilentlyContinue
    if (-not $gcc) { throw 'Add a MinGW-w64 x64 GCC compiler to PATH. See docs/development.md.' }
    $machine = & $gcc.Source -dumpmachine
    if ($LASTEXITCODE -ne 0 -or $machine -ne 'x86_64-w64-mingw32') { throw 'The GNU build requires a MinGW-w64 x64 compiler.' }
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = $gcc.Source
    $env:CC_x86_64_pc_windows_gnu = $gcc.Source
    $cFlags = @($env:CFLAGS_x86_64_pc_windows_gnu)
    foreach ($sourceRoot in @($projectRoot, $cargoHome, $rustupHome, $env:CARGO_TARGET_DIR)) {
        $cFlags += ('-ffile-prefix-map="' + $sourceRoot + '"=/build')
    }
    $env:CFLAGS_x86_64_pc_windows_gnu = ($cFlags | Where-Object { $_ }) -join ' '
}
$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
if ($Target -ne 'x86_64-pc-windows-gnu' -and (Test-Path -LiteralPath $vswhere)) {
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
if ($Target) { $arguments += @('--target', $Target) }
if ($Action -eq 'build') { $arguments += '--release' }
& $cargo @arguments
if ($LASTEXITCODE -ne 0) { throw ('Rust ' + $Action + ' failed.') }
