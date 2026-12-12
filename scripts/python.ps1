$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Set-Location -LiteralPath $projectRoot
$taskPython = $env:PROXY_CONFIG_PYTHON
if ($taskPython) {
    if (-not (Test-Path -LiteralPath $taskPython -PathType Leaf)) {
        throw 'PROXY_CONFIG_PYTHON must point to an existing Python executable.'
    }
} else {
    $taskPython = Join-Path $projectRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $taskPython -PathType Leaf)) {
        $installedPython = Get-Command python.exe -ErrorAction SilentlyContinue
        if (-not $installedPython) { throw 'Install Python or set PROXY_CONFIG_PYTHON. See docs/legacy.md.' }
        $taskPython = $installedPython.Source
    }
}
$env:PYTHONUTF8 = '1'
& $taskPython -X utf8 @args
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
