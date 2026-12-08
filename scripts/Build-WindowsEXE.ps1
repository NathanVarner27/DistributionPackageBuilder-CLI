# Optional. Runs locally on Windows; never installs dependencies or publishes.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
$python = if (Get-Command py -ErrorAction SilentlyContinue) { 'py' } else { 'python' }
if ($python -eq 'py') {
    & py -3 -m PyInstaller --version 2>$null | Out-Null
} else {
    & python -m PyInstaller --version 2>$null | Out-Null
}
if ($LASTEXITCODE -ne 0) {
    throw 'PyInstaller is not installed. No package was installed automatically. Install it in a dedicated Python virtual environment before building.'
}
if (Test-Path -LiteralPath '.\dist\DistributionPackageBuilder.exe') {
    throw 'An existing dist\DistributionPackageBuilder.exe was found. Move or review it before rebuilding; overwrite is disabled.'
}
$arguments = @('-m', 'PyInstaller', '--onefile', '--name', 'DistributionPackageBuilder', '--paths', $root, (Join-Path $PSScriptRoot 'release_prep/dbp_launcher.py'))
if ($python -eq 'py') { & py -3 @arguments } else { & python @arguments }
if ($LASTEXITCODE -ne 0) { throw 'Windows executable build failed.' }
Write-Host 'Built: dist\DistributionPackageBuilder.exe'
Write-Host 'Run verification and security checks before distribution.'
