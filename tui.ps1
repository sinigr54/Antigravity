# Local launcher. Never downloads an executable or changes network settings.
# Usage: .\tui.ps1 status --path "C:\path\to\Antigravity"
$ErrorActionPreference = 'Stop'

$candidates = @(
    (Join-Path $PSScriptRoot 'ag-local-patch.exe'),
    (Join-Path $PSScriptRoot 'target\release\ag-local-patch.exe'),
    (Join-Path $PSScriptRoot 'target\x86_64-pc-windows-msvc\release\ag-local-patch.exe'),
    (Join-Path $PSScriptRoot 'target\aarch64-pc-windows-msvc\release\ag-local-patch.exe')
)

$binary = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $binary) {
    throw 'ag-local-patch.exe was not found. Extract a verified build next to this script, or build it with python build_rust.py. No file was downloaded.'
}

& $binary @args
exit $LASTEXITCODE
