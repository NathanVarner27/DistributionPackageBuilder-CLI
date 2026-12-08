# The main Windows source launcher. No install, elevation, or publication.
$ErrorActionPreference = 'Stop'
$forward = @($args)
$python = $null
$prefix = @()
$probe = 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'
foreach ($candidate in @('py.exe', 'python.exe', 'python3.exe')) {
    $app = Get-Command $candidate -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $app) { continue }
    $flags = @()
    if ($candidate -eq 'py.exe') { $flags = @('-3') }
    & $app.Source @flags -E -s -B -c $probe *> $null
    if ($LASTEXITCODE -eq 0) {
        $python = $app.Source
        $prefix = $flags
        break
    }
}
if (-not $python) {
    [Console]::Error.WriteLine('Distribution Package Builder needs Python 3.10 or newer to run from source. Use the portable EXE or install a supported Python version.')
    exit 1
}

Push-Location -LiteralPath $PSScriptRoot
try {
    & $python @prefix -E -s -B -m dbp @forward
    $code = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $code
