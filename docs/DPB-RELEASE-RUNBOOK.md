# Distribution Package Builder: release runbook

This is the maintainer workflow for a **new release version** in the public
[`NathanVarner27/DistributionPackageBuilder-CLI`](https://github.com/NathanVarner27/DistributionPackageBuilder-CLI)
repository. Users should download from [GitHub Releases](https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases).
Release preparation writes local candidates. Draft upload does not publish. The
updater is a separate, per-user Windows command.

## Python-required app-only releases (v0.6.0 onward)

The current release format does **not** bundle Python, PyInstaller, or a standalone
runtime. Use Distribution Center → 22 → **Build reviewed Python-required app-only
ZIPs (source checkout)**, or the exact source worker
`scripts/release_prep/Prepare-DPB-AppOnlyRelease.py`. It requires a full reviewed
Git commit matching the requested version, the exact public v0.5.0 WinGet-ready ZIP
and its launcher source ZIP, and a new output folder outside the checkout. The
builder pins both input hashes, reuses the version-independent reviewed launcher,
and verifies each committed Git blob and output ZIP. It writes no external state,
and does not download, install, sign, or publish.

For a release, use the successful exact main-commit Windows CI build and package
acceptance. GitHub Releases, GitHub Packages, Scoop and Chocolatey use the app-only
ZIP; WinGet uses the separate ZIP with the launcher. Microsoft Store is a separate
MSIX acceptance/submission using the existing product identity. A provider
submission is not approval; retain the previous version until the new one is
available. Release notes belong in the single README's exact version section.
The standalone historical procedure below remains for reviewed historical builds
only; it does not generate this Python-required release format.

## 1. Pin the tested source

Prepare the version bump and `RELEASE_NOTES-v<version>.md` on a review branch.
Merge after review, then wait for successful **main-branch push CI on the exact
resulting commit**. Use that full commit SHA for both commands below, not the PR head
or a moving branch name. Use an unused version; don't republish a rehearsal.

Start in a clean local checkout that contains the reviewed scripts. Windows
builds require trusted CPython 3.14.10 x64, Git, and an authenticated `gh` with
access to the CLI repository. The EXE uses the separately installed Microsoft
Visual C++ v14 x64 runtime.

```powershell
$repo = 'NathanVarner27/DistributionPackageBuilder-CLI'
$work = (Get-Location).Path
$commit = Read-Host 'Full, tested main commit SHA'
$version = Read-Host 'Version without v (must match pyproject.toml)'
$baseline = Read-Host 'Path to the verified v0.4.7 portable ZIP'
$out = Join-Path $HOME 'Downloads'

gh run list --repo $repo --workflow ci.yml --branch main --event push --commit $commit --limit 1 --json headSha,status,conclusion,url
```

The v0.5.0 comparison reference is the public
`DistributionPackageBuilder-v0.4.7-Windows-x64-Portable.zip`.
The ZIP SHA-256 is `59b8971bffff20c4e5d927806b8763e1d547d035f3a5c1a4d41e1ed27b7f2373`.
The enclosed EXE SHA-256 is `76f44be1225af21ee14c4579afb8abb546165e2ea9ee928f7e1069b80ca6ff58`.
Get it from the exact v0.4.7 GitHub release. An older private ZIP, first-run
receipt, renamed archive, or a newly built EXE is not a substitute.
The historical v0.4.1 ZIP pin was
`1cc05ab9192d79f9d46f9b6d68e3e62ef019f1726e0524812fbe25fbfa98ea46`.

## 2. Build locally and review

From a reviewed Windows source checkout with CPython 3.14.10 x64, run
`py -3.14 -m dbp self-release prepare` or choose **Guided local build and
exact-file review** under Distribution Center → **22**. It prompts once for
the tested commit, verified baseline ZIP, and output parent. The existing
build worker checks CI and still requires `BUILD RELEASE` before tool
downloads or EXE tests. The exact-file reviewer runs locally on only the
assets from that build. If the build is cancelled or the review fails, do
not use an older candidate as the result of this run.

After a successful review the command prints the `DPB-Guided-…` folder
and saves `Guided-Review.json` there (outside `ReleaseAssets`). To recheck it
without rebuilding, run `py -3.14 -m dbp self-release prepare --resume "FULL_DPB_GUIDED_FOLDER"`
or choose **Resume a completed guided review without rebuilding** under **22**.
Use the reviewed Windows source checkout matching the candidate version. This
verifies all four hashes against the saved local receipt and repeats exact-file
review at the recorded commit. Missing or changed files stop the operation.
Folders from builds that did not create a receipt cannot use guided resume;
use standalone local review for them. A receipt is not signed evidence or an
upload approval.

On Windows, add `--checks` to `self-release prepare` or to
`self-release prepare --resume "FULL_DPB_GUIDED_FOLDER"` to offer the remaining
local checks. The self-release menu also offers **Run remaining checks from a
completed guided review**. After the exact-file review, type `RUN LOCAL CHECKS`
to inspect selected private markers (including ZIP entries and the executable's
embedded Python modules), run a Microsoft Defender custom scan, and exercise
Copy setup and Cancel in a disposable profile. Resume does not rebuild; keep
the original Windows build-tools folder and only use a rehearsal you built and
trust. The four hashes are checked before each check and at the end. A failed or
cancelled check does not invalidate the earlier local review receipt, but none
of these checks grants upload approval. Privacy scanning is limited to selected
markers, not proof that a file contains no private information. Defender uses
your Windows settings; this command does not change them.


The guided flow does not run packaged acceptance or privacy/Defender checks,
or create a draft. Follow the remaining checks below before any separate
upload. The standalone worker command remains available:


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

Before uploading a draft, run the new portable EXE from a fresh extraction on
Windows as a standard user. Check `--help`, `--licenses`, and the interactive
version banner. In the packaged EXE, run **24 → 3** on a reviewed disposable
console fixture with a valid alias and choose a separate output folder.
Confirm the SDK signature check succeeds and the unsigned MSIX, SHA-256,
and verification report match the staged files. Test against disposable data;
no VM, package install, or signing is needed for this check. Source CI does not
substitute for this packaged EXE check.

For v0.4.7, also test the version-copy prompt in a separate Windows user profile
or an isolated session with a temporary `LOCALAPPDATA`. Seed an older release
with a GitHub tag, a Scoop manifest, and a saved review status. In the packaged
EXE, use **25 → Add an application or version**, enter the same app and a new
version, then preview the copy. Cancel once and confirm that nothing was saved.
Repeat and type `COPY SETUP`; check that the new release shows the new channel
versions, no attachments, and no prior checks or review status. Do not use live
submissions or run a network check for this fixture.

All 181 outer runtime entries must still match the pinned reference. The embedded
Python module list must add exactly the 12 reviewed modules and remove none. Starting with
v0.4.4, the release tool accepts the exact Apache-2.0 application license,
requires NOTICE with unchanged prior-release attribution, and preserves every
reviewed upstream license file. It checks the copy of those notices embedded in
the EXE separately from the runtime inventory and tests the `--licenses` output
under a temporary profile. Local review and GitHub draft preview check the ZIP
copies against source. Do not reuse an older MIT draft as an Apache release.

For v0.5.0 the packager preserves the 11 pinned v0.4.7 license files and
requires six exact additional texts from the reviewed source commit. The
prior attribution is now in NOTICE rather than a separate file. The same
consolidated notices are written to the portable ZIP and embedded in the EXE.
The displayed UTF-8 text must match the embedded notice bundle in full.
These checks do not establish permission to redistribute linked Microsoft code;
keep the Microsoft x64 runtime separate and resolve that review before release.

Sources for the supplemental notice texts:

- [Expat-COPYING.txt](https://raw.githubusercontent.com/python/cpython/v3.14.10/Modules/expat/COPYING)
- [mpdecimal-4.0.0-COPYRIGHT.txt](https://raw.githubusercontent.com/python/cpython-source-deps/mpdecimal-4.0.0/COPYRIGHT.txt)
- [OpenSSL-3.5.9-AUTHORS.md](https://raw.githubusercontent.com/openssl/openssl/45e844fa2a14ec92d146bd8f5778ac130b6625fb/AUTHORS.md)
- [XZ-5.2.5-COPYING.txt](https://raw.githubusercontent.com/python/cpython-source-deps/xz-5.2.5/COPYING)
- [zlib-1.3.2-LICENSE.txt](https://raw.githubusercontent.com/madler/zlib/v1.3.2/LICENSE)
- [zlib-ng-2.2.4-LICENSE.md](https://raw.githubusercontent.com/python/cpython-source-deps/a502e047655c31db29601def76ad6539acacf43d/LICENSE.md)

Don't substitute the older repository notice for the reviewed Windows notices.
Matching runtime inventory doesn't imply byte-for-byte reproducible builds.
If resuming, pass `--resume` with the local review folder. The build receipt,
EXE hash and embedded notices must match.

Check the exact `ReleaseAssets` files for private paths or metadata, then scan
them with Microsoft Defender or another trusted scanner. Stop if there's a detection, a changed hash, or a failed verification.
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
py -3.14 -I -B $draftTool --repo $work --assets $assets --version $version --commit $commit --public-destination
```

Confirm the destination and its expected visibility, new tag, source commit, four hashes, and release
notes. The preview changes nothing. An existing tag, draft, or release is a
stop, not a reason to overwrite.

For the public CLI repo, keep `--public-destination` on both preview and creation.
The utility rejects a repository whose identity or visibility does not match.
When ready to upload, repeat with `--create-draft` and confirm with
`CREATE PUBLIC REPO DRAFT v<version>` only after reviewing the assets and notes.
Confirm the draft remains unpublished and that all four hosted digests match.
If the command stops after upload approval, inspect the release before retrying.

## 4. Publish separately, then verify

Publishing the draft requires separate approval. Review the destination, correct
notes and tag, exact target commit, and four files. After publication, verify the
tag resolves to the tested commit. Download all four files without signing in
and compare their hashes against the reviewed files. Do not move, delete, or
replace an existing published tag as part of this workflow.

## 5. Update locally and verify ProjectShell

Install the reviewed updater from the CLI repository first; legacy copies still
target the old private repository. The current updater expects the CLI repo to be public by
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

## 6. GitHub Packages: v0.4.4 file bundle

In the DPB 0.4.4 profile, save the GitHub Container Registry channel with
identifier `nathanvarner27/distributionpackagebuilder-cli` and version `0.4.4`
(no `v`). From reviewed source containing this workflow, open Distribution
Center → **22 → 5**. Review the destination before typing
`UPLOAD ghcr.io/nathanvarner27/distributionpackagebuilder-cli:0.4.4`.
This queues an owner-only GitHub Actions workflow on `main`; it uses GitHub's
workflow token, not a personal token. The workflow is not triggered by a push,
pull request, tag or release, and it checks the exact tag commit, four files,
and OCI manifest digest before upload. It neither rebuilds the release nor
uses the older ZIP/EXE/MSIX publishing route.

DPB reads both owner package inventories before dispatch. If no package exists,
the workflow can copy the verified manifest by digest without assigning a tag.
Before assigning the version, it must read that exact digest and obtain an
authenticated tag inventory showing the version is unused. An existing version
or an unreadable final inventory stops the workflow. Do not rerun while a tag
or an untagged upload may need investigation. After a confirmed upload,
GitHub Actions verifies the tag and the four files through authenticated
readback. Do not rerun after an uncertain upload: inspect the package first.
The workflow does not change package visibility. To confirm public distribution
separately, check GitHub package settings and verify anonymous digest and file
readback before reporting it public in Distribution Center. The OCI artifact
holds files and is not a runnable container or a Microsoft Store submission.

## 7. GitHub Packages: v0.4.5 file bundle

For the DPB 0.4.5 profile, use Distribution Center → **22 → 5** from the
reviewed source checkout. Type
`UPLOAD ghcr.io/nathanvarner27/distributionpackagebuilder-cli:0.4.5` only after
checking the displayed version. The manual workflow uses the four public
v0.4.5 GitHub Release files and their pinned hashes. It requires the existing
package and the previous 0.4.4 tag, checks that 0.4.5 is unused before assigning
it to the reviewed digest, and reads all four files back by digest. It does not
change visibility, add a `latest` tag, or alter 0.4.4. Verify the new tag and files
anonymously before reporting public availability.

## 8. GitHub Packages: v0.4.6 file bundle

After this workflow is reviewed and on `main`, select DPB 0.4.6 in
Distribution Center → **22 → 5**. The exact, separate approval is
`UPLOAD ghcr.io/nathanvarner27/distributionpackagebuilder-cli:0.4.6`.
No push, pull request, tag, or release triggers the upload.

The owner-only workflow checks the public GitHub repository and exact
release commit, downloads the four already published assets, verifies their
pinned hashes, and checks the deterministic OCI manifest digest. It requires
the existing, anonymously readable 0.4.5 tag and refuses an occupied 0.4.6 tag.
After staging by digest, it checks the tag again, assigns only 0.4.6, and
verifies the digest and four file hashes through authenticated readback.
The new version tag must also resolve anonymously. Package visibility and
earlier tags are not changed. Do not rerun after a possible upload without
inspecting the tag and staged digest first.


## 9. GitHub Packages: v0.4.7 file bundle

After this workflow is reviewed and on `main`, select DPB 0.4.7 in a
reviewed source checkout and open Distribution Center → **22 → 5**.
The exact, separate approval is
`UPLOAD ghcr.io/nathanvarner27/distributionpackagebuilder-cli:0.4.7`.
The released v0.4.7 executable predates this upload workflow; use the reviewed
source checkout or the corresponding manual Actions workflow on `main`.

This owner-only workflow pins the public v0.4.7 tag, commit, four release
files, and resulting OCI digest. It requires the existing public v0.4.6 digest
and verifies that v0.4.7 is unused before staging and again before assigning
the tag. It verifies the uploaded files by digest and confirms anonymous
tag resolution. There is no rebuild, automatic trigger, `latest` update,
or visibility change. If staging or tag assignment may already have happened,
inspect the exact digest and tag before retrying.
