# Distribution Package Builder: no administrator privileges or install needed.
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
if (Get-Command py -ErrorAction SilentlyContinue) {
    & py -3 -m dbp @args
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    & python -m dbp @args
} else {
    Write-Error 'Python 3.10+ was not found. Install Python and try again.'
}
