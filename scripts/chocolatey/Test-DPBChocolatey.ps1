param([ValidateSet('fresh','upgrade')][string]$Mode = 'fresh')
$ErrorActionPreference = 'Stop'
$choco = (Get-Command choco.exe -CommandType Application -ErrorAction Stop).Source
$work = Join-Path $env:RUNNER_TEMP ('dpb-choco-' + [guid]::NewGuid().ToString('N'))
$feed = Join-Path $work 'feed'
New-Item -ItemType Directory -Path $work,$feed -Force | Out-Null
function Invoke-Choco {
    & $choco @args
    if ($LASTEXITCODE -ne 0) { throw "Chocolatey command failed: $($args[0])" }
}
function Assert-Hash($path, $expected) {
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLower() -ne $expected) {
        throw 'Artifact checksum mismatch.'
    }
}
function Assert-Version([string]$Version) {
    $shim = Get-Command dpb -CommandType Application -ErrorAction Stop
    $expectedBin = Join-Path $env:ChocolateyInstall 'bin'
    if ((Split-Path -Parent $shim.Source) -ne $expectedBin) { throw 'Wrong DPB shim.' }
    $result = @(& $shim.Source doctor)
    if ($LASTEXITCODE -ne 0 -or (($result -join "`n") | ConvertFrom-Json).version -ne $Version) {
        throw "DPB command did not return $Version."
    }
}
$archive = Join-Path $work 'DPB-0.5.0-Windows-Python.zip'
Invoke-WebRequest -Uri 'https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases/download/v0.5.0/DPB-0.5.0-Windows-Python.zip' -OutFile $archive
Assert-Hash $archive 'bbe161575bc397f72258128c7f24db0bc2cb644d6117008531e07947fe515dd2'
& python -B -m dbp.dpb_chocolatey $archive $work
if ($LASTEXITCODE -ne 0) { throw 'DPB recipe failed.' }
$recipe = Join-Path $work 'DPB-Chocolatey-0.5.0'
Push-Location $recipe
try { Invoke-Choco pack 'dpb.portable.nuspec' --outputdirectory $feed }
finally { Pop-Location }
if (!(Test-Path -LiteralPath (Join-Path $feed 'dpb.portable.0.5.0.nupkg'))) { throw 'No Chocolatey package.' }

# Test the original package's installation logic against the identical old
# archive from its pinned public GHCR bundle. The old GitHub URL is missing;
# the old nupkg is copied for this private test with just the download source
# replaced by a local checksum-verified file. No old package is republished.
if ($Mode -eq 'upgrade') {
    $legacyZip = Join-Path $work 'legacy.nupkg'
    Invoke-WebRequest -Uri 'https://community.chocolatey.org/api/v2/package/dpb.portable/0.4.7' -OutFile $legacyZip
    Assert-Hash $legacyZip '15c7aaf923db9d0477f073539645a9d0d2b2336fc1d3f2b53f5b99b368789f92'
    $legacyRecipe = Join-Path $work 'legacy'
    [IO.Compression.ZipFile]::ExtractToDirectory($legacyZip, $legacyRecipe)
    $blobHash = '59b8971bffff20c4e5d927806b8763e1d547d035f3a5c1a4d41e1ed27b7f2373'
    $digest = 'sha256:84aeb705d0b57a2194711182e560ee04ff6561c3047abc624bc476e1bb5fbc38'
    $package = 'nathanvarner27/distributionpackagebuilder-cli'
    $token = (Invoke-RestMethod -Uri "https://ghcr.io/token?service=ghcr.io&scope=repository:${package}:pull").token
    if (-not $token) { throw 'No GHCR read token.' }
    $ociFile = Join-Path $work 'old-oci.json'
    Invoke-WebRequest -Uri "https://ghcr.io/v2/$package/manifests/$digest" -Headers @{Authorization="Bearer $token"; Accept='application/vnd.oci.image.manifest.v1+json'} -OutFile $ociFile
    Assert-Hash $ociFile $digest.Substring(7)
    $oci = Get-Content -LiteralPath $ociFile -Raw | ConvertFrom-Json
    if (@($oci.layers | Where-Object { $_.digest -eq "sha256:$blobHash" }).Count -ne 1) { throw 'Missing old archive layer.' }
    $oldArchive = Join-Path $work 'DistributionPackageBuilder-v0.4.7-Windows-x64-Portable.zip'
    Invoke-WebRequest -Uri "https://ghcr.io/v2/$package/blobs/sha256:$blobHash" -Headers @{Authorization="Bearer $token"} -OutFile $oldArchive
    Assert-Hash $oldArchive $blobHash
    $legacyInstall = Join-Path $legacyRecipe 'tools/chocolateyInstall.ps1'
    $text = Get-Content -LiteralPath $legacyInstall -Raw
    $old = "-Url 'https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases/download/v0.4.7/DistributionPackageBuilder-v0.4.7-Windows-x64-Portable.zip'"
    if (!$text.Contains($old)) { throw 'Legacy recipe changed.' }
    $text.Replace($old, "-File '$($oldArchive.Replace("'","''"))'") | Set-Content -LiteralPath $legacyInstall -Encoding UTF8
    # Only package inputs (not the old NuGet metadata files) enter the fixture.
    $fixture = Join-Path $work 'legacy-fixture'
    New-Item -ItemType Directory -Path $fixture | Out-Null
    Copy-Item -LiteralPath (Join-Path $legacyRecipe 'dpb.portable.nuspec'),(Join-Path $legacyRecipe 'tools') -Destination $fixture -Recurse
    Push-Location $fixture
    try { Invoke-Choco pack 'dpb.portable.nuspec' --outputdirectory $feed }
    finally { Pop-Location }
    # Hosted Windows already provides the VC runtime. Avoid downloading a
    # dependency through the local-only feed; this is only the old fixture.
    Invoke-Choco install dpb.portable --version=0.4.7 --source=$feed --ignore-dependencies --yes --no-progress
    # The released frozen EXE failed its own security validation when invoked
    # through Chocolatey's old shim. Preserve that result; do not bypass it.
    # Establish that a genuine historical package, payload and shim exist
    # before exercising upgrade and verifying the new launcher.
    $installedVersion = @(& $choco list --exact dpb.portable --limit-output)
    if ($LASTEXITCODE -ne 0 -or 'dpb.portable|0.4.7' -notin $installedVersion) {
        throw 'Historical Chocolatey package is not installed.'
    }
    $oldExe = Join-Path $env:ChocolateyInstall 'lib/dpb.portable/tools/portable/dpb.exe'
    Assert-Hash $oldExe '76f44be1225af21ee14c4579afb8abb546165e2ea9ee928f7e1069b80ca6ff58'
    $legacyShim = Get-Command dpb -CommandType Application -ErrorAction Stop
    if ((Split-Path -Parent $legacyShim.Source) -ne (Join-Path $env:ChocolateyInstall 'bin')) {
        throw 'Historical Chocolatey shim is missing.'
    }
    Write-Host 'Historical package and shim verified; legacy EXE launch remains failed in prior review.'
    Invoke-Choco upgrade dpb.portable --version=0.5.0 --source=$feed --yes --no-progress
} else {
    Invoke-Choco install dpb.portable --version=0.5.0 --source=$feed --yes --no-progress
}
Assert-Version '0.5.0'
$runtimeResult = @(& (Get-Command dpb -CommandType Application).Source --runtime-check)
if ($LASTEXITCODE -ne 0 -or ($runtimeResult -join "`n") -notmatch '267 signed-source files match the package manifest') {
    throw 'The installed DPB launcher did not verify the exact ZIP.'
}
Write-Host ($runtimeResult -join "`n")
Invoke-Choco uninstall dpb.portable --yes --no-progress
if (Get-Command dpb -CommandType Application -ErrorAction SilentlyContinue) {
    throw 'A DPB shim survived uninstall.'
}
Write-Host "PASS: Chocolatey $Mode route; no publication."
