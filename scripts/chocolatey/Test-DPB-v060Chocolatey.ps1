# Disposable Windows CI only; native installation and uninstall, no publication.
param([Parameter(Mandatory)][string]$OutputRoot)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or !$env:RUNNER_TEMP) { throw 'Run on a disposable GitHub Actions Windows runner only.' }
$choco = (Get-Command choco.exe -CommandType Application -ErrorAction Stop).Source
if (Get-Command dpb -CommandType Application -ErrorAction SilentlyContinue) { throw 'DPB already installed; refuse to alter it.' }
New-Item -ItemType Directory -Path $OutputRoot -ErrorAction Stop | Out-Null
$work = Join-Path $OutputRoot 'Work'
$feed = Join-Path $work 'feed'
$assets = Join-Path $OutputRoot 'ReleaseAssets'
New-Item -ItemType Directory -Path $work,$feed,$assets | Out-Null
function Invoke-Choco {
    & $choco @args
    if ($LASTEXITCODE -ne 0) { throw "Chocolatey command failed: $($args[0])" }
}
function Assert-Hash($path, $expected) {
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLower() -ne $expected) { throw 'Artifact checksum mismatch.' }
}
function Assert-Version([string]$Version, [int]$Files) {
    $shim = Get-Command dpb -CommandType Application -ErrorAction Stop
    if ((Split-Path -Parent $shim.Source) -ne (Join-Path $env:ChocolateyInstall 'bin')) { throw 'Wrong DPB shim.' }
    $result = @(& $shim.Source doctor)
    if ($LASTEXITCODE -ne 0 -or (($result -join "`n") | ConvertFrom-Json).version -ne $Version) { throw "Wrong active version: $Version" }
    $runtime = @(& $shim.Source --runtime-check)
    $exit = $LASTEXITCODE
    Write-Host ($runtime -join "`n")
    if ($exit -ne 0 -or ($runtime -join "`n") -notmatch "PASS: $Files (?:signed-)?source files match the package manifest") { throw 'Runtime verification failed.' }
}
function Uninstall-Dpb {
    Invoke-Choco uninstall dpb.portable --yes --no-progress
    if (Get-Command dpb -CommandType Application -ErrorAction SilentlyContinue) { throw 'DPB shim survived uninstall.' }
}
$archive = Join-Path $work 'DPB-0.6.0-Windows-Python.zip'
Invoke-WebRequest -Uri 'https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases/download/v0.6.0/DPB-0.6.0-Windows-Python.zip' -OutFile $archive
Assert-Hash $archive 'b9eb0c9bc07063d4a2fecbd4e78ce6de13e8f8285c8972983f7514e4a7fbb7ba'
$releaseSource = '98af478fc4d3463c779bd81b11015a2612093a64'
$repo = 'NathanVarner27/DistributionPackageBuilder-CLI'
gh attestation verify $archive --repo $repo --source-digest $releaseSource --source-ref refs/heads/main --signer-workflow "$repo/.github/workflows/ci.yml"
if ($LASTEXITCODE -ne 0) { throw 'Immutable ZIP provenance missing.' }
$recipeCommit = (git rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Recipe source unavailable.' }
& python -B scripts/chocolatey/Prepare-DPB-v060.py --archive $archive --output $work --recipe-commit $recipeCommit
if ($LASTEXITCODE -ne 0) { throw 'Recipe failed.' }
$recipe = Join-Path $work 'DPB-Chocolatey-0.6.0'
Push-Location $recipe
try { Invoke-Choco pack dpb.portable.nuspec --outputdirectory $feed } finally { Pop-Location }
$candidate = Join-Path $feed 'dpb.portable.0.6.0.nupkg'
if (!(Test-Path -LiteralPath $candidate -PathType Leaf)) { throw 'Exact package missing.' }
$digest = (Get-FileHash -LiteralPath $candidate).Hash.ToLower()

Invoke-Choco install dpb.portable --version=0.6.0 --source=$feed --yes --no-progress
Assert-Version '0.6.0' 278
Uninstall-Dpb
Write-Host 'PASS: exact v0.6.0 fresh install and uninstall.'

$old = Join-Path $feed 'dpb.portable.0.5.0.nupkg'
Invoke-WebRequest -Uri 'https://community.chocolatey.org/api/v2/package/dpb.portable/0.5.0' -OutFile $old
$expectedLegacy = 'X50LnA9Jul8xe3Swzf2mkP3Giih6Cr/uZXJghMHSDSQFxOaf6VtcmdXwRwWbjWcwqr40RurhG7LsM79YQ0Sunw=='
$legacyHash = [Convert]::ToBase64String([Convert]::FromHexString((Get-FileHash -LiteralPath $old -Algorithm SHA512).Hash))
if ($legacyHash -cne $expectedLegacy) { throw 'Public approved v0.5.0 package differs.' }
Invoke-Choco install dpb.portable --version=0.5.0 --source=$feed --yes --no-progress
Assert-Version '0.5.0' 267
Invoke-Choco upgrade dpb.portable --version=0.6.0 --source=$feed --yes --no-progress
Assert-Version '0.6.0' 278
Uninstall-Dpb
Assert-Hash $candidate $digest
Write-Host 'PASS: exact approved v0.5.0 upgrade to v0.6.0 and uninstall.'

Copy-Item -LiteralPath $candidate -Destination $assets
$publish = Join-Path $assets 'dpb.portable.0.6.0.nupkg'
Assert-Hash $publish $digest
$status = Get-MpComputerStatus -ErrorAction Stop
if (!$status.AntivirusEnabled -or !$status.AntivirusSignatureLastUpdated -or ((Get-Date)-$status.AntivirusSignatureLastUpdated).TotalDays -gt 7) { throw 'Current Defender unavailable.' }
$since = Get-Date
Start-MpScan -ScanType CustomScan -ScanPath $assets -ErrorAction Stop
$detections = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $since -or (@($_.Resources) -join ' ').IndexOf($assets,[StringComparison]::OrdinalIgnoreCase) -ge 0 })
if ($detections.Count) { throw 'Defender detection reported; publication held.' }
Assert-Hash $publish $digest
[ordered]@{source_commit=$recipeCommit;release_source=$releaseSource;version='0.6.0';package='dpb.portable';sha256=$digest;fresh_verified=$true;upgrade_verified=$true;uninstall_verified=$true;defender_detections=0;published=$false} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputRoot 'Chocolatey-Review.json') -Encoding utf8
Write-Host "PASS: exact nupkg hash $digest; Windows lifecycle and Defender verified; no publication."
