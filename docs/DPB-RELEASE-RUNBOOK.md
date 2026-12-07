# Distribution Package Builder: release runbook

Use this for a **new, intended release version**. The repository is
`NathanVarner27/DistributionPackageBuilder-CLI`. Keep it private until the public launch is approved.
The release-prep tool only writes local candidates. The draft tool does not publish. The updater
is a separate, per-user Windows command.

## 1. Pin the tested source

Prepare the version bump and `RELEASE_NOTES-v<version>.md` on a review branch.
Merge after review, then wait for successful **main-branch push CI on the exact
merge commit**. Use that full commit SHA for both commands below, not the PR head
or a moving branch name. Use an unused version; don't republish a rehearsal.

Start in a clean local checkout that contains the reviewed scripts. Windows
builds require trusted CPython 3.14.10 x64, Git, and an authenticated `gh` with
access to the new release repo. The EXE uses the separately installed Microsoft
Visual C++ v14 x64 runtime.

```powershell
$repo = 'NathanVarner27/DistributionPackageBuilder-CLI'
$work = (Get-Location).Path
$commit = Read-Host 'Full, tested main merge commit SHA'
$version = Read-Host 'Version without v (must match pyproject.toml)'
$baseline = Read-Host 'Path to the verified v0.4.1 portable ZIP'
$out = Join-Path $HOME 'Downloads'

gh run list --repo $repo --workflow ci.yml --branch main --event push --commit $commit --limit 1 --json headSha,status,conclusion,url
```

The baseline ZIP is `DistributionPackageBuilder-v0.4.1-Windows-x64-Portable.zip`.
Its SHA-256 is `1cc05ab9192d79f9d46f9b6d68e3e62ef019f1726e0524812fbe25fbfa98ea46`.
If it isn't available locally, get it from the verified v0.4.1 release in the
legacy private `NathanVarner27/DistributionPackageBuilder` repository. Never republish that baseline.

## 2. Build locally and review

Wait for the CI result to say `completed` and `success` for your commit, then run:

```powershell
py -3.14 -I -B (Join-Path $work 'scripts\release_prep\Prepare-DistributionPackageBuilderRelease.py') `
    --repo $work --commit $commit --baseline $baseline --output $out
```

Check the displayed commit and version before typing `BUILD RELEASE`. This
permits the pinned build-tool download and local `--help` and `--licenses` checks. Record the new
`ReleaseAssets` folder. Expect four files:

- `DistributionPackageBuilder-v<version>-Source.zip`
- `Distribution-Package-Builder-v<version>-Windows-x64.exe`
- `DistributionPackageBuilder-v<version>-Windows-x64-Portable.zip`
- `SHA256SUMS.txt`

The runtime inventory must still match the pinned baseline. Starting with
v0.4.4, the release tool accepts the exact Apache-2.0 application license,
requires NOTICE and the unchanged prior MIT attribution, and preserves every
reviewed upstream license file. It checks the copy of those notices embedded in
the EXE separately from the runtime inventory and tests the `--licenses` output
under a temporary profile. Local review and GitHub draft preview check the ZIP
copies against source. Do not reuse an older MIT draft as an Apache release.

Don't substitute the older repository notice for the reviewed Windows notices.
Matching runtime inventory doesn't imply byte-for-byte reproducible builds.
If resuming, pass `--resume` with the local review folder. The build receipt,
EXE hash and embedded notices must match.

Scan the exact `ReleaseAssets` folder with Microsoft Defender or your trusted
scanner. Stop if there's a detection, a changed hash, or a failed verification.
The portable EXE is unsigned. The help check is not a clean-machine test;
check the portable launch on a clean Windows x64 environment with the documented
runtime before making a wider distribution claim.

## 3. Preview, then approve an unpublished draft

From the same reviewed source checkout, open DPB, choose the release profile,
then choose Distribution Center → 22 → 4. Start with the read-only preview for
the repository's expected visibility. To upload, use the matching creation
mode and type the exact approval shown after verifying the destination and
hashes. This never publishes. The worker command below is the equivalent
fallback for automation and troubleshooting.

```powershell
$assets = Read-Host 'Full ReleaseAssets folder printed by the build'
$draftTool = Join-Path $work 'scripts\draft_release\Prepare-DistributionPackageBuilderDraft.py'
py -3.14 -I -B $draftTool --repo $work --assets $assets --version $version --commit $commit
```

Confirm the destination and its expected visibility, new tag, source commit, four hashes, and release
notes. The preview changes nothing. An existing tag, draft, or release is a
stop, not a reason to overwrite.

For the private staging phase, keep the default destination visibility.
After the new repo goes public, add `--public-destination` to both preview and
creation. The utility rejects a repository whose identity or visibility does not
match. When ready to upload, repeat with `--create-draft`. Confirm with
`CREATE DRAFT v<version>` for private staging or `CREATE PUBLIC REPO DRAFT v<version>`
for the public repo, only after reviewing the assets and notes.
Confirm the resulting draft remains unpublished and that all four hosted
digests match. If the command stops after upload approval, inspect the release
page before retrying. The upload path was tested with fixtures; its first live
use should be for a new version, not the existing v0.4.1 release.

## 4. Publish separately, then verify

Changing repository visibility and publishing the draft are separate decisions.
Review the destination, correct notes and tag, exact target commit, and the
reviewed four files. Publish only to the intended audience. Then verify the published tag resolves to the tested commit and
download all four files into a fresh folder to compare the hashes with the
reviewed local files. Don't move, delete, or replace an existing published tag
as part of this workflow.

## 5. Update locally and verify ProjectShell

Install the reviewed updater from the new repo first; legacy copies still target
the old private repo. The new updater expects the new repo to be public by
default and still needs authenticated GitHub CLI. To verify a published release
inside the private staging repo, use `-PrivatePreview -ReviewOnly`; that mode
will not install or change the launcher.

Close the running DPB instance and select the published version explicitly:

```powershell
& "$env:LOCALAPPDATA\Programs\DistributionPackageBuilder\Update-DistributionPackageBuilder.ps1" -Version $version
```

Type the exact verification phrase only after confirming the expected version.
The updater verifies the release, tests help, and only then points the stable
launcher at the new install. It keeps the previous installation and launcher
backup. For a failed switch, keep the backup and inspect the paths before
making any manual changes.

**ProjectShell reminder:** run `psmenu` → **6** and check the new CLI banner.
If a shortcut is not yet linked to the stable launcher, use **7 → 91** and
paste the full path to
`%LOCALAPPDATA%\Programs\DistributionPackageBuilder\Start-DistributionPackageBuilder-Current.cmd`,
with `%LOCALAPPDATA%` expanded. Keep the shortcut pointed at that CMD file,
not at a versioned EXE or at the updater. Leave intentionally pinned testing
shortcuts alone.
