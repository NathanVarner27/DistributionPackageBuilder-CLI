# Distribution Package Builder (legacy launcher): no administrator privileges or install needed.
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
if (Get-Command py -ErrorAction SilentlyContinue) {
    & py -3 -m gpb @args
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    & python -m gpb @args
} else {
    Write-Error 'Python 3.10+ was not found. Install Python and try again.'
}
