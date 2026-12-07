#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidatePattern('^(?:v)?(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})$')]
    [string]$Version,
    [switch]$ReviewOnly,
    [switch]$PrivatePreview
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-CheckedJson([string]$Endpoint) {
    $raw = & $gh api --hostname github.com $Endpoint
    if ($LASTEXITCODE -ne 0 -or -not $raw) { throw "GitHub check failed: $Endpoint" }
    ($raw -join [Environment]::NewLine) | ConvertFrom-Json
}

function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-ReleaseAsset([object]$Release, [string]$Name, [long]$Limit) {
    $items = @($Release.assets | Where-Object { $_.name -ceq $Name })
    if ($items.Count -ne 1) { throw "Expected exactly one release asset named $Name." }
    $item = $items[0]
    if ($item.state -ne 'uploaded' -or $item.size -lt 1 -or $item.size -gt $Limit -or
        $item.digest -notmatch '^sha256:[a-fA-F0-9]{64}$') {
        throw "GitHub did not provide usable verification details for $Name."
    }
    $item
}

function Assert-Download([string]$Path, [object]$Asset) {
    $file = Get-Item -LiteralPath $Path
    if ($file.PSIsContainer -or $file.Length -ne $Asset.size -or
        (Get-Sha256 $Path) -ine $Asset.digest.Substring(7)) {
        throw "GitHub checksum or size did not match for $($Asset.name)."
    }
}

function Assert-PlainItem([string]$Path) {
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing a linked or redirected path: $Path"
    }
}

function Get-LauncherLines([string]$Number) {
    '@echo off'
    ('"%~dp0v{0}-Portable\Distribution-Package-Builder-v{0}-Windows-x64.exe" %*' -f $Number)
    'exit /b %errorlevel%'
}

function Get-ManagedVersion([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    Assert-PlainItem $Path
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'The stable launcher is not a file.' }
    $lines = @(Get-Content -LiteralPath $Path)
    if ($lines.Count -ne 3 -or -not ($lines[1] -cmatch '^"%~dp0v([0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5})-Portable\\Distribution-Package-Builder-v[0-9.]+-Windows-x64\.exe" %\*$')) {
        throw 'The existing launcher is not managed by this updater. It will not be overwritten.'
    }
    $number = $Matches[1]
    if (($lines -join '|') -cne ((Get-LauncherLines $number) -join '|')) {
        throw 'The existing launcher is customized. It will not be overwritten.'
    }
    $number
}

function Expand-ReviewedPortable([string]$Zip, [string]$Output, [string]$ExeName) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        if ($archive.Entries.Count -lt 4 -or $archive.Entries.Count -gt 150) {
            throw 'Unexpected portable ZIP file count.'
        }
        $files = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $total = 0L
        foreach ($entry in $archive.Entries) {
            $name = $entry.FullName.Replace([char]92,[char]47)
            $unixKind = ([int64]$entry.ExternalAttributes -shr 16) -band 0xF000
            if ($unixKind -eq 0xA000 -or ($entry.ExternalAttributes -band 0x400)) {
                throw 'The portable ZIP contains a link or reparse point.'
            }
            if ($name -ceq 'licenses/') {
                if ($entry.Length -ne 0) { throw 'Unexpected data in the licenses folder entry.' }
                continue
            }
            if ($name -cne $ExeName -and $name -cne 'WINDOWS-QUICK-START.txt' -and
                $name -cne 'THIRD-PARTY-NOTICES.txt' -and
                $name -cnotmatch '^licenses/[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.(?:txt|md)$') {
                throw "Unexpected ZIP entry: $name"
            }
            if (($name -split '/')[-1] -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)' -or
                -not $files.Add($name) -or $entry.Length -le 0 -or $entry.Length -gt 125MB) {
                throw "Unsafe, duplicate, or oversized ZIP entry: $name"
            }
            $total += $entry.Length
            if ($total -gt 150MB) { throw 'The expanded ZIP is too large.' }
        }
        foreach ($name in @($ExeName,'WINDOWS-QUICK-START.txt','THIRD-PARTY-NOTICES.txt')) {
            if (-not $files.Contains($name)) { throw "Portable ZIP is missing $name." }
        }
        if ($files.Count -lt 4) { throw 'Portable ZIP contains no license files.' }
        # Use only canonical, allowed names and check actual bytes as they are written.
        [IO.Directory]::CreateDirectory($Output) | Out-Null
        [IO.Directory]::CreateDirectory((Join-Path $Output 'licenses')) | Out-Null
        $buffer = New-Object byte[] 65536
        foreach ($entry in $archive.Entries) {
            $name = $entry.FullName.Replace([char]92,[char]47)
            if ($name -ceq 'licenses/') { continue }
            $path = Join-Path $Output $name
            $inputStream = $entry.Open()
            try {
                $outputStream = [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                try {
                    $written = 0L
                    while (($read = $inputStream.Read($buffer,0,$buffer.Length)) -gt 0) {
                        $written += $read
                        if ($written -gt $entry.Length) { throw "Expanded size exceeded the ZIP record: $name" }
                        $outputStream.Write($buffer,0,$read)
                    }
                    if ($written -ne $entry.Length) { throw "Expanded size differed from the ZIP record: $name" }
                } finally { $outputStream.Dispose() }
            } finally { $inputStream.Dispose() }
            $name
        }
    } finally { $archive.Dispose() }
}

function Test-BuildHelp([string]$Exe, [string]$Scratch, [string]$ExpectedVersion) {
    $profile = Join-Path $Scratch 'SmokeProfile'
    New-Item -ItemType Directory -Path $profile | Out-Null
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = '--help'
    $psi.WorkingDirectory = $profile
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    foreach ($key in @('LOCALAPPDATA','APPDATA','USERPROFILE','HOME','TEMP','TMP')) {
        $psi.EnvironmentVariables[$key] = $profile
    }
    $psi.EnvironmentVariables['PATH'] = "$env:SystemRoot\System32;$env:SystemRoot"
    foreach ($key in @('PYTHONHOME','PYTHONPATH','_PYI_APPLICATION_HOME_DIR','PYINSTALLER_RESET_ENVIRONMENT','GH_TOKEN','GITHUB_TOKEN','GH_ENTERPRISE_TOKEN','GITHUB_ENTERPRISE_TOKEN')) {
        [void]$psi.EnvironmentVariables.Remove($key)
    }
    $p = [Diagnostics.Process]::Start($psi)
    try {
        $stdout = $p.StandardOutput.ReadToEndAsync()
        $stderr = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(90000)) {
            try { $p.Kill() } catch {}
            throw 'The new EXE did not finish its help check within 90 seconds.'
        }
        if (-not $stdout.Wait(5000) -or -not $stderr.Wait(5000)) { throw 'The help output could not be collected.' }
        if ($p.ExitCode -ne 0 -or $stdout.Result -notmatch '(?im)^\s*usage:' -or
            $stdout.Result -notmatch ('CLI v' + [regex]::Escape($ExpectedVersion) + '\b')) {
            throw "The new EXE did not report the expected version and help. Exit code: $($p.ExitCode)."
        }
    } finally { $p.Dispose() }
}

if ($env:OS -ne 'Windows_NT' -or -not $env:LOCALAPPDATA) { throw 'Run this updater in PowerShell on Windows.' }
if (-not [Environment]::Is64BitOperatingSystem) { throw 'A 64-bit Windows installation is required.' }
$gh = (Get-Command gh.exe -CommandType Application -ErrorAction Stop).Source
if ($PrivatePreview -and -not $ReviewOnly) { throw 'PrivatePreview requires ReviewOnly.' }
$slug = 'NathanVarner27/DistributionPackageBuilder-CLI'
$repo = Get-CheckedJson "repos/$slug"
$expectedPrivate = [bool]$PrivatePreview
if ($repo.full_name -ine $slug -or $repo.id -ne 1486676457 -or
    $repo.private -isnot [bool] -or $repo.private -ne $expectedPrivate) {
    $visibility = if ($expectedPrivate) { 'private' } else { 'public' }
    throw "The intended $visibility repository could not be verified."
}

$requestedTag = if ($Version) { 'v' + $Version.TrimStart('v') } else { $null }
$route = if ($requestedTag) { "tags/$requestedTag" } else { 'latest' }
$release = Get-CheckedJson "repos/$slug/releases/$route"
if ($release.draft -ne $false -or $release.prerelease -ne $false -or
    $release.tag_name -cnotmatch '^v(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})$' -or
    ($requestedTag -and $release.tag_name -cne $requestedTag)) {
    throw 'GitHub did not return the expected stable, published release.'
}

$tag = $release.tag_name
$number = $tag.Substring(1)
$root = Join-Path $env:LOCALAPPDATA 'Programs\DistributionPackageBuilder'
$launcher = Join-Path $root 'Start-DistributionPackageBuilder-Current.cmd'
if ((Test-Path -LiteralPath $root)) { Assert-PlainItem $root }
$current = Get-ManagedVersion $launcher
if ($current -and [version]$current -gt [version]$number) { throw "Refusing to downgrade from v$current to $tag." }
$zipName = "DistributionPackageBuilder-$tag-Windows-x64-Portable.zip"
$exeName = "Distribution-Package-Builder-$tag-Windows-x64.exe"
$zipAsset = Get-ReleaseAsset $release $zipName 125MB
$sumAsset = Get-ReleaseAsset $release 'SHA256SUMS.txt' 64KB
$exeAsset = Get-ReleaseAsset $release $exeName 125MB

Write-Host "Repository: $slug"
Write-Host "Release: $tag | Current: $(if ($current) { 'v' + $current } else { 'no managed launcher' })"
$mode = if ($ReviewOnly) { 'Download, verify, and test without installing.' } else { 'Download, verify, test, and switch the stable launcher if all checks pass.' }
Write-Host $mode
$approval = "VERIFY $tag"
if ((Read-Host "Type $approval to continue (Enter cancels)") -cne $approval) {
    Write-Host 'Cancelled. No app files or launcher were changed.'
    return
}

$id = [guid]::NewGuid().ToString('N')
$scratch = Join-Path ([IO.Path]::GetTempPath()) "DPB-Updater-$id"
New-Item -ItemType Directory -Path $scratch | Out-Null
$pending = $null
try {
    & $gh release download $tag --repo "github.com/$slug" --dir $scratch --pattern $zipName --pattern 'SHA256SUMS.txt'
    if ($LASTEXITCODE -ne 0) { throw 'GitHub download failed.' }
    $zip = Join-Path $scratch $zipName
    $sums = Join-Path $scratch 'SHA256SUMS.txt'
    Assert-Download $zip $zipAsset
    Assert-Download $sums $sumAsset
    $manifest = @{}
    foreach ($line in Get-Content -LiteralPath $sums) {
        if (-not $line.Trim()) { continue }
        if (-not ($line -cmatch '^([a-fA-F0-9]{64})  ([A-Za-z0-9_.-]+)$') -or $manifest.ContainsKey($Matches[2])) {
            throw 'The checksum file is invalid or has duplicate names.'
        }
        $manifest[$Matches[2]] = $Matches[1]
    }
    if ($manifest[$zipName] -ine $zipAsset.digest.Substring(7) -or
        $manifest[$exeName] -ine $exeAsset.digest.Substring(7)) {
        throw 'The checksum file and GitHub asset checksums disagree.'
    }

    $stage = Join-Path $scratch 'Portable'
    $entries = @(Expand-ReviewedPortable $zip $stage $exeName)
    $exe = Join-Path $stage $exeName
    if ((Get-Sha256 $exe) -ine $manifest[$exeName] -or (Get-Item -LiteralPath $exe).Length -ne $exeAsset.size) {
        throw 'The EXE inside the portable ZIP differs from the published EXE.'
    }
    $info = (Get-Item -LiteralPath $exe).VersionInfo
    if ($info.ProductName -cne 'Distribution Package Builder' -or
        $info.ProductVersion -notin @($number,($number + '.0'))) {
        throw 'Windows file details do not identify the expected app and version.'
    }
    Test-BuildHelp $exe $scratch $number
    if ((Get-Sha256 $exe) -ine $manifest[$exeName]) { throw 'The EXE changed during the help test.' }
    Write-Host 'PASS: ZIP and EXE checksums, file details, and help test.'

    if ($ReviewOnly) {
        Write-Host 'Review only: no app files or launcher were changed.'
        return
    }

    if (-not (Test-Path -LiteralPath $root)) { New-Item -ItemType Directory -Path $root | Out-Null }
    Assert-PlainItem $root
    $lockPath = Join-Path $root '.updater.lock'
    if (Test-Path -LiteralPath $lockPath) { Assert-PlainItem $lockPath }
    $lock = [IO.File]::Open($lockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try {
        $live = Get-ManagedVersion $launcher
        if ($live -ne $current) { throw 'The launcher changed during verification. Run the updater again.' }
        $dest = Join-Path $root "$tag-Portable"
        if (Test-Path -LiteralPath $dest) {
            Assert-PlainItem $dest
            foreach ($entry in $entries) {
                $installed = Join-Path $dest $entry
                if ($entry.StartsWith('licenses/')) { Assert-PlainItem (Join-Path $dest 'licenses') }
                Assert-PlainItem $installed
                if ((Get-Sha256 $installed) -ne (Get-Sha256 (Join-Path $stage $entry))) {
                    throw "The existing $tag folder differs. Nothing was overwritten."
                }
            }
        } else {
            $pending = Join-Path $root ".incoming-$id"
            Copy-Item -LiteralPath $stage -Destination $pending -Recurse
            foreach ($entry in $entries) {
                if ((Get-Sha256 (Join-Path $pending $entry)) -ne (Get-Sha256 (Join-Path $stage $entry))) {
                    throw "The installed copy could not be verified: $entry"
                }
            }
            [IO.Directory]::Move($pending,$dest)
            $pending = $null
        }
        if ($live -eq $number) {
            Write-Host "PASS: $tag is already installed and selected. No launcher change needed."
        } else {
            $newLauncher = Join-Path $root "Current-$id.tmp"
            [IO.File]::WriteAllLines($newLauncher,[string[]](Get-LauncherLines $number),[Text.Encoding]::ASCII)
            if (Test-Path -LiteralPath $launcher) {
                $backup = Join-Path $root "Current-backup-$id.cmd"
                [IO.File]::Replace($newLauncher,$launcher,$backup)
                Write-Host "Previous launcher saved: $backup"
            } else {
                [IO.File]::Move($newLauncher,$launcher)
            }
            if ((Get-ManagedVersion $launcher) -cne $number) { throw 'The new launcher could not be read back.' }
            Write-Host "PASS: The current launcher points to $tag. Previous versions were kept."
        }
        Write-Host $launcher
    } finally { $lock.Dispose() }
} finally {
    if ($pending -and (Test-Path -LiteralPath $pending)) { Remove-Item -LiteralPath $pending -Recurse -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
}
