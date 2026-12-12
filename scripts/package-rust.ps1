param(
    [string]$ExecutablePath = '',
    [string]$RuntimeDirectory = '',
    [string]$ArchivePath = '',
    [string]$LicensePath = '',
    [string]$ThirdPartyLicensesPath = '',
    [string]$RuntimeLicensesPath = ''
)
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$runtimeRoot = if ($RuntimeDirectory) { [IO.Path]::GetFullPath((Join-Path $projectRoot $RuntimeDirectory)) } else { Join-Path $projectRoot 'dist\ProxyConfigRust' }
foreach ($name in @('data', 'output', 'reports')) {
    if (Test-Path -LiteralPath (Join-Path $runtimeRoot $name)) {
        throw 'Packaging refused: runtime data exists. Keep it intact and use a clean checkout.'
    }
}
if (-not $ExecutablePath) { $ExecutablePath = Join-Path $projectRoot 'build\rust-target\release\proxy-config.exe' }
if (-not $LicensePath) { $LicensePath = Join-Path $projectRoot 'LICENSE' }
if (-not $ThirdPartyLicensesPath) { $ThirdPartyLicensesPath = Join-Path $projectRoot 'build\first-release\third-party-licenses.txt' }
function Get-RegularFile([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Packaging input must be a regular file.'
    }
    return $item.FullName
}
function Ensure-Directory([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    $prefix = $projectRoot + [IO.Path]::DirectorySeparatorChar
    if (-not $full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { throw 'Output is outside the project.' }
    $relative = $full.Substring($prefix.Length)
    $cursor = $projectRoot
    foreach ($part in $relative.Split([IO.Path]::DirectorySeparatorChar)) {
        $cursor = Join-Path $cursor $part
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force
            if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Output directory is not a regular directory.' }
        } else { New-Item -ItemType Directory -Path $cursor | Out-Null }
    }
}
$entries = @(@{Source=(Get-RegularFile $ExecutablePath); Name='ProxyConfig.exe'})
$entries += @{Source=(Get-RegularFile $LicensePath); Name='LICENSE'}
$entries += @{Source=(Get-RegularFile $ThirdPartyLicensesPath); Name='third-party-licenses.txt'}
if ($RuntimeLicensesPath) { $entries += @{Source=(Get-RegularFile $RuntimeLicensesPath); Name='toolchain-runtime-licenses.txt'} }
foreach ($relative in @('README.md','CHANGELOG.md','CONTRIBUTING.md','SECURITY.md','AGENTS.md',
    'THIRD_PARTY_NOTICES.md',
    'docs/README.md','docs/quick-start.md','docs/usage.md','docs/privacy.md','docs/development.md','docs/legacy.md',
    'docs/images/nodes.jpg','docs/images/policies.jpg','examples/fictional-nodes.yaml')) {
    $entries += @{Source=(Get-RegularFile (Join-Path $projectRoot $relative)); Name=$relative}
}
# Check all destinations before copying. Never overwrite a different existing file.
foreach ($entry in $entries) {
    $destination = Join-Path $runtimeRoot $entry.Name
    if (Test-Path -LiteralPath $destination) {
        Get-RegularFile $destination | Out-Null
        if ((Get-FileHash -LiteralPath $destination).Hash -ne (Get-FileHash -LiteralPath $entry.Source).Hash) {
            throw 'Packaging destination differs. Keep it intact and use a clean checkout.'
        }
    }
}
Ensure-Directory $runtimeRoot
foreach ($entry in $entries) {
    $destination = Join-Path $runtimeRoot $entry.Name
    Ensure-Directory ([IO.Path]::GetDirectoryName($destination))
    if (-not (Test-Path -LiteralPath $destination)) { Copy-Item -LiteralPath $entry.Source -Destination $destination }
}
$releaseRoot = Join-Path $projectRoot 'release'
Ensure-Directory $releaseRoot
$versionLine = Get-Content -LiteralPath (Join-Path $projectRoot 'rust-ui\Cargo.toml') -Encoding UTF8 | Where-Object { $_ -match '^version\s*=\s*"([^"]+)"' } | Select-Object -First 1
if ($versionLine -notmatch '^version\s*=\s*"([0-9.]+)"') { throw 'Package version is missing.' }
$version = $matches[1]
$archivePath = if ($ArchivePath) { [IO.Path]::GetFullPath((Join-Path $projectRoot $ArchivePath)) } else { Join-Path $releaseRoot ('proxy-config-' + $version + '-windows-x64-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + '.zip') }
Ensure-Directory ([IO.Path]::GetDirectoryName($archivePath))
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$stream = [IO.File]::Open($archivePath, [IO.FileMode]::CreateNew)
$archive = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Create, $false)
try {
    foreach ($entry in $entries) {
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, (Join-Path $runtimeRoot $entry.Name), $entry.Name, [IO.Compression.CompressionLevel]::Optimal) | Out-Null
    }
} finally { $archive.Dispose() }
Write-Output ('Packaged ' + $entries.Count + ' whitelisted files. Extract the ZIP and start ProxyConfig.exe.')
