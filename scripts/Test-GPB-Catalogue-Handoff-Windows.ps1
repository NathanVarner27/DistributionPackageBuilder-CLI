# GitHub Package Builder / Nathan's Release Builder -> Catalogue alpha.17 acceptance
# Safe: read-only local probes and preview-only bridge. No installs, elevation or prompts.
[CmdletBinding()]
param(
    [string]$CatalogueRoot = $env:NATHANS_CATALOGUE_ROOT
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
if ([string]::IsNullOrWhiteSpace($CatalogueRoot)) {
    throw 'Set NATHANS_CATALOGUE_ROOT or pass -CatalogueRoot with the Catalogue folder.'
}
$bridge = Join-Path $CatalogueRoot 'scripts\Invoke-CatalogueDependencyReview.ps1'
if (-not (Test-Path -LiteralPath $bridge -PathType Leaf)) {
    throw "Catalogue alpha.17 bridge not found: $bridge"
}

$python = Get-Command 'py.exe' -ErrorAction SilentlyContinue
if (-not $python) { $python = Get-Command 'py' -ErrorAction SilentlyContinue }
if (-not $python) { throw 'Python launcher py is missing.' }

$oldRoot = [Environment]::GetEnvironmentVariable('NATHANS_CATALOGUE_ROOT', 'Process')
$env:NATHANS_CATALOGUE_ROOT = (Resolve-Path -LiteralPath $CatalogueRoot).ProviderPath

Push-Location -LiteralPath $repo
try {
    Write-Host 'GPB / Catalogue alpha.17 — acceptance (NO INSTALLATION)' -ForegroundColor Cyan
    Write-Host ('Host application: ' + $repo)
    Write-Host ('Catalogue:        ' + $env:NATHANS_CATALOGUE_ROOT)
    Write-Host ''
    Write-Host 'Run read-only independent checks:' -ForegroundColor Cyan
    & py -3 -m gpb dependencies status
    if ($LASTEXITCODE -ne 0) { throw 'Host dependency status command failed.' }

    Write-Host ''
    Write-Host 'Run the ACTUAL host numbered CLI and select 19 -> 2 -> REVIEW -> 0 -> 0:' -ForegroundColor Cyan
    $answerLines = @('19', '2', 'REVIEW', '0', '0')
    $answers = ($answerLines -join [Environment]::NewLine) + [Environment]::NewLine
    $output = $answers | & py -3 -m gpb 2>&1
    $exitCode = $LASTEXITCODE
    $message = ($output | Out-String)
    Write-Host $message

    if ($exitCode -ne 0) {
        throw "Host numbered CLI exited with $exitCode."
    }
    if (-not $message.Contains('--- Dependencies & Build Prerequisites ---')) {
        throw 'Host dependency submenu was not reached.'
    }
    # Match the literal host error marker, not a regex.
    # The older over-escaped regex falsely matched ordinary folder names.
    if ($message.Contains('[BLOCKED]')) {
        throw 'Host reported [BLOCKED]; inspect the host output above.'
    }
    if (-not $message.Contains('Catalogue receipt: VERIFIED for app github-package-builder; no actions performed.')) {
        throw 'The preview-only Catalogue receipt was not validated by the host.'
    }
    if (-not $message.Contains('Returning to Dependencies & Build Prerequisites (no Python prompt).')) {
        throw 'Host did not report a return from Catalogue review.'
    }
    if ($message -match '(?m)^>>>[ ]*') {
        throw 'Unexpected Python interpreter prompt detected.'
    }
    Write-Host 'PASS — host -> Catalogue -> validated receipt -> independent recheck -> host menu -> exit.' -ForegroundColor Green
    Write-Host 'No install, repair, Windows feature enablement or administrator approval invoked.' -ForegroundColor Green
}
finally {
    Pop-Location
    if ($null -eq $oldRoot) {
        Remove-Item Env:NATHANS_CATALOGUE_ROOT -ErrorAction SilentlyContinue
    }
    else {
        $env:NATHANS_CATALOGUE_ROOT = $oldRoot
    }
}
