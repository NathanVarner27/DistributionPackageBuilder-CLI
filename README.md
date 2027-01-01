# Distribution Package Builder

**Get from a local project folder to a release someone else can review, verify, and ship.**

Distribution Package Builder (DPB) is a local-first release preparation tool with numbered terminal menus. It helps you inspect a project, build supported artifacts, verify checksums, and keep files, listing details, and distribution status together for each version. It is designed for people who need a repeatable release process without handing over the decision to publish.

[**Download v0.6.0 for Windows (ZIP, requires Python)**](https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases/download/v0.6.0/DPB-0.6.0-Windows-Python.zip) · [Release notes and downloads](https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases/tag/v0.6.0)

## Install or update on Windows

1. Have Python **3.12, 3.13, or 3.14** installed. The standard ZIP does not include Python, an installer, or a standalone EXE.
2. Download the ZIP and compare its SHA-256 with the [published checksum](https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases/download/v0.6.0/DPB-0.6.0-Windows-Python.sha256.txt).
3. Extract the ZIP into a **new folder** and open the included DPB launcher. Use the separate Review Tools launcher for Market Readiness, Privacy & Security, licenses, or a handoff to Distribution Center. Keep your previous copy until you have checked the new one.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '.\DPB-0.6.0-Windows-Python.zip'
```

Upgrading from an older version? The GitHub ZIP is a separate copy, not an in-place upgrade of a Store or package-manager installation. Use the channel-specific instructions below. The v0.6.0 packages require an existing Python installation, including when upgrading from a build that previously bundled Python.

For desktop package managers that require an EXE entry point, a separate [WinGet-ready app-only ZIP](https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases/download/v0.6.0/DPB-0.6.0-Windows-Python-WinGet.zip) adds a small launcher that uses the Windows .NET Framework and existing Python; it is not a standalone bundled runtime. SHA-256: `1825bc7a701cdde7a94fb838094e400d5c7d66bb1ae9ee6cee65af764ec8bd24`. [Launcher source](https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases/download/v0.6.0/DPB-0.6.0-WinGet-Launcher-Source.zip).

### What's new in v0.5.0

- **Update Everywhere and Publish Everywhere:** Preview the order of linked channels and rehearse a pause and resume offline. The rehearsal does not publish or submit anything.
- **GitHub signing:** Check signatures on a local commit and annotated release tag before a release handoff.
- **Microsoft Store tools:** Create a shortcut to a confirmed live listing or save its Microsoft-signed Web Installer. The shortcut is not an installer.
- **Channel-specific source copies:** Set version and channel labels for a separate source folder or ZIP without modifying your checkout.
- **Market Readiness and Privacy & Security:** Review exact local artifacts, licenses and privacy findings. A local review is not a provider certification or a release approval.

<!-- DPB RELEASE NOTES v0.6.0 BEGIN -->
### What's new in v0.6.0

- **WinGet preflight:** review the current official manifest schema, privacy-policy applicability and exact installer file before preparing a manifest. An unavailable or incompatible validator is a blocker, not approval.
- **Release documentation layout:** choose one ongoing README with explicitly marked version sections (default) or separate version notes for each application. Distribution Center prepares a reviewed copy; existing notes are not removed or overwritten.
- **Optional local SSH-signed tags:** in Settings → Privacy & Security → Local SSH signing, choose masked input (default) or visible typing, and optionally save a verified key's passphrase in Windows Credential Manager. Saving requires explicit approval, and a stored passphrase remains accessible to programs running as your Windows account. DPB does not intercept external Git/GPG prompts, push a tag, or publish a release.
- **Other distribution metadata:** Store readiness checks require a reviewed privacy-policy URL, and the Chocolatey recipe identifies its package source. These checks do not constitute provider approval.

<!-- DPB RELEASE NOTES v0.6.0 END -->

<!-- DPB RELEASE NOTES v0.7.0 BEGIN -->
### What’s new in v0.7.0 (release candidate)

Update Everywhere and Publish Everywhere still begin with an offline preview;
the new **Start or resume LIVE release coordination** option is separate. This feature is included in the v0.7.0 candidate, not the already-published v0.6.0 release.
Pin the reviewed source repository, signed commit, per-channel exact version
and attached independently checked files. A local checkpoint distinguishes
command accepted, externally reported submission, pending moderation, public
listing and matching provider-declared hashes. It never treats a rehearsal as
publication. GitHub Releases (draft, then explicit publication), GHCR, Chocolatey,
PyPI wheels, npm and NuGet have narrowly gated native execution routes. They
require a fresh exact-source GitHub attestation for every file, enabled current
Windows Defender scanning on copies, unchanged bytes, explicit provider-owner
inventory review, existing provider authentication and per-action typed approval.
For a reviewed existing GHCR package, DPB can dispatch an exact owner-gated
GitHub Actions workflow on verified `main` instead of needing a local registry
token or changing the package's OCI layout. Review the complete workflow first;
DPB checks the workflow commit and byte hash, authenticated package tag inventory,
then sends the exact `approval=UPLOAD <ref>` and `owner_inventory=existing-package`
inputs. A dispatch is queued, not published. For Chocolatey and NuGet, a separate
signed recipe-build main commit and exact signer workflow can be approved when
its package attestation differs from the signed application release source.
The legacy remote publication suspension is unchanged. A failed or uncertain
operation is not retried automatically. Scoop, WinGet, Scoop Extras, Microsoft
Store, and SourceForge require the authenticated provider/PR handoff, with a
recorded submission receipt and actual public checks; a local file delivery is
an exact-copy operation, not a public listing. The new adapters require separate
provider credentialed acceptance on a legitimate new release. The v0.7.0 candidate was superseded before publication by v0.7.1; its signed tag is preserved.

<!-- DPB RELEASE NOTES v0.7.0 END -->

<!-- DPB RELEASE NOTES v0.7.1 BEGIN -->
### What’s new in v0.7.1

- **Live GitHub draft creation:** GitHub CLI rejects `--notes-from-tag` with an explicit `--repo`. DPB now reads the annotation from the authenticated, verified signed tag payload and passes exact UTF-8 notes via a separate local file. The notes file is not a release asset. The signed tag, exact-source attestations, Defender scans, owner inventory, draft-only first operation and no-overwrite protections remain required.
- A failed v0.7.0 checkpoint and signed tag are retained; use a fresh reviewed queue for v0.7.1. Actual public publication remains separately approved and verified.

<!-- DPB RELEASE NOTES v0.7.1 END -->

### Install from Microsoft Store (Windows x64)

Open [Distribution Package Builder in Microsoft Store](https://apps.microsoft.com/detail/9NP5FTG4996Z) and select **Get** or **Install**. The official Store catalog confirms **v0.6.0.0, x64** is publicly available under the existing package identity. The new package requires existing Python 3.12–3.14 and Windows .NET Framework. To check the Store-installed copy in PowerShell, run `dpbstore.exe --help` and `dpbstore.exe --runtime-check` to verify its source files. Check the Store for the currently available version.

### Install or update with Scoop (Windows x64)

Install a supported Python **3.12, 3.13, or 3.14** before installing or upgrading to DPB v0.6.0. Unlike v0.4.7, the Scoop download is the Python-required ZIP, not a standalone EXE. Scoop does not install Python for this package.

```powershell
scoop bucket add dpb https://github.com/NathanVarner27/DistributionPackageBuilder-CLI
scoop install dpb/dpb
dpb --runtime-check
```

If DPB is already installed, run `scoop update` to refresh the bucket, then `scoop update dpb` and `dpb --runtime-check`. If the launcher cannot find Python, see **READ-ME.txt** in the installed folder for supported locations and how to use a known Python path. This is the project's own [Scoop bucket](bucket/dpb.json), not Scoop Extras. Remove the Scoop copy with `scoop uninstall dpb`.

### Chocolatey and WinGet (Windows x64)

Chocolatey v0.5.0 is approved; v0.6.0 has been submitted to Chocolatey and the existing WinGet PR now targets v0.6.0. Provider approval and public availability are separate. Check the linked listing or PR before relying on ordinary catalog installation. Both need an existing Python 3.12, 3.13, or 3.14. WinGet also uses Windows .NET Framework for the app-only launcher. Neither includes a Python runtime.

- [Chocolatey: `dpb.portable`](https://community.chocolatey.org/packages/dpb.portable/0.5.0). Version 0.5.0 is the last confirmed approved version. After v0.6.0 approval, use `choco install dpb.portable --version=0.6.0` or `choco upgrade dpb.portable --version=0.6.0`.
- [WinGet: `NathanVarner.DistributionPackageBuilder`](https://github.com/microsoft/winget-pkgs/pull/500781). After the manifest is accepted and the catalog refreshes, use `winget install --id NathanVarner.DistributionPackageBuilder --exact --version 0.6.0`.

Use `dpb --runtime-check` from the selected package manager's launcher; if multiple package managers are installed, check which `dpb` command your terminal resolves.

## What you can do

| Task | What DPB does |
| --- | --- |
| **Inspect a project** | Run a read-only repository assessment and preview packaging options. Prepare proposal files in an isolated Git worktree for review. |
| **Prepare local packages** | Build a source ZIP or an npm tarball from an eligible project. Package a prepared Windows build as a ZIP, review a prebuilt standalone EXE, build a portable Windows x64 EXE from supported Python console source, or prepare an unsigned MSIX from reviewed staging with the Windows SDK. |
| **Review files and downloads** | Verify local artifacts against trusted SHA-256 hashes, inspect EXE metadata, and separately verify the bytes of a public GitHub Release download. |
| **Manage release details** | Keep a profile for each application and exact version. Save listing metadata, attach local deliverables, and log submission outcomes separately from evidence found in public channels. |
| **Check distribution status** | Check one configured public channel or compare supported public channels with their previously saved results. Check a version explicitly; a missing listing is not proof of rejection. |
| **Review a publishing handoff** | Prepare GitHub Actions proposals and preview supported GitHub draft releases. Separate guarded GitHub and registry operations require the applicable credentials and explicit approval. An unpublished draft is not a public release. |

### A repeatable release workflow

In **Distribution Center**, add your channels with **3**, prepare or attach files with **4–5**, and verify file integrity with **10** or **15**. Use **6** or **16** for public status checks. Export a review folder, spreadsheet, or share copy when someone else needs to pick up the release. For DPB’s own release process, use the [maintainer runbook](docs/DPB-RELEASE-RUNBOOK.md). Some maintainer workflows require a reviewed source checkout; they are not available from the portable EXE alone.

## Export formats

| Output | Format and use |
| --- | --- |
| **Package artifacts** | Source or Windows distribution `.zip`; eligible npm `.tgz`; reviewed or built Windows `.exe`; unsigned `.msix`. The output depends on the workflow and inputs. |
| **Integrity and build evidence** | SHA-256 checksums, `.manifest.json` artifact records, and build or inspection reports. Examples include `Build-Review.json`, `EXE-Audit.json`, and `MSIX-Verification.json`. |
| **Release status and settings** | `Distribution-Status.txt` and `Distribution-Status.csv`. With channels configured, `Distribution-Settings.csv` provides a reusable settings template. Option **21** previews CSV imports and can export Markdown feedback. Keep settings and internal review copies private. |
| **Listing and handoff materials** | `Listing-Metadata.txt`, channel instructions, and optionally a folder of verified copies of attached files with a checksum list. Use this for a review handoff, not as proof of submission. |
| **Share-ready status and metadata** | GitHub Flavored Markdown, CommonMark, and Reddit Markdown (`.md`); Discord message text and Slack app/webhook *mrkdwn* (`.txt`); supporting status and metadata CSVs. Choose the public-share option to omit private submission records and local file counts. Review the content before sharing. |
| **Discovery and channel prep** | A static HTML discovery page (`index.html`), resized PNG artwork with a JSON verification report, and a local Scoop candidate manifest (`.json`) from a reviewed ZIP. The HTML is saved locally; DPB does not host the page. |

## Where to upload or submit your files

Start with one versioned download URL you control. Put the checksum next to the download. Catalogs such as WinGet and Scoop usually point to that download rather than hosting the binary themselves.

| Destination | What goes there |
| --- | --- |
| **[GitHub Releases](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository)** | Attach release files to a version tag: source ZIP, portable ZIP, Windows EXE, and `SHA256SUMS.txt`. Add release notes so users know which file to choose. |
| **[GitHub Packages](https://docs.github.com/en/packages/learn-github-packages/introduction-to-github-packages)** | Publish a package in the format the selected registry accepts. Use its npm registry for an npm package, or wrap ZIPs, EXEs, and checksum files into an OCI artifact for [GitHub Container Registry](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry). An OCI file bundle is not a runnable container. |
| **[WinGet](https://learn.microsoft.com/en-us/windows/package-manager/package/repository)** | Host the supported installer or portable ZIP at a public, versioned URL. Submit the YAML manifests, including the download URL and SHA-256, to `microsoft/winget-pkgs` for review. The pull request contains the manifests, not the binary. |
| **[Scoop](https://github.com/ScoopInstaller/Scoop/wiki/App-Manifests)** | Put the JSON manifest in your Scoop bucket and point it at the hosted ZIP or other supported download. Include the SHA-256. Submission to Scoop Extras is a separate review. |
| **[Chocolatey](https://docs.chocolatey.org/en-us/create/create-packages/)** | Build and test a Chocolatey-specific `.nupkg`, then submit it to the community repository or your private feed. A ZIP or EXE by itself is not a Chocolatey package. |
| **[Microsoft Store](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/upload-app-packages)** | Submit a Store-ready MSIX through Partner Center and provide the required listing assets. An unsigned local DPB candidate still needs to meet Store requirements and pass certification. Eligible EXE/MSI installers use a [separate submission route](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msi/app-package-requirements). |
| **[SourceForge](https://sourceforge.net/p/forge/documentation/Files/) or your own download site** | Publish versioned ZIPs, EXEs, and checksums in a release folder. For a discovery page, publish the exported `index.html` to a static host such as [GitHub Pages](https://docs.github.com/en/pages/getting-started-with-github-pages/about-github-pages) and link to the release files. |
| **[npm](https://docs.npmjs.com/creating-and-publishing-unscoped-public-packages), [PyPI](https://packaging.python.org/en/latest/tutorials/packaging-projects/), or [NuGet](https://learn.microsoft.com/en-us/nuget/nuget-org/publish-a-package)** | Use the ecosystem’s native format: an eligible npm `.tgz`, a Python wheel or source distribution for PyPI, or a NuGet `.nupkg`. DPB can track exact versions on all three, but a general source ZIP will not substitute for a registry package. |

Use public-share Markdown or text for announcements and reviewed PNG artwork for listings that request it. Keep settings CSVs, private review records, and raw build logs out of public uploads unless you have reviewed them for disclosure. This table describes where files can go, not what DPB automatically submits or where DPB itself is listed.

## Channel coverage and limits

Distribution Center can record or check supported information for GitHub Releases, GitHub Container Registry, WinGet, Chocolatey, custom Scoop buckets, Scoop Extras, SourceForge, PyPI, npm, and NuGet. It can also track standalone files and Microsoft Store information. **Microsoft Store certification and private provider decisions must be checked separately.** A public result is a point-in-time observation, not a background monitor or proof that a package installs.

DPB v0.6.0 is the [verified immutable GitHub Release](https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases/tag/v0.6.0). This project’s Scoop bucket points to that exact ZIP; the v0.6.0 GitHub Packages OCI file bundle was also read back publicly and verified. [GitHub Packages](https://github.com/users/NathanVarner27/packages/container/package/distributionpackagebuilder-cli), Chocolatey, WinGet and Microsoft Store may lag behind the GitHub release; verify each provider independently. **A channel mentioned in this README is not a claim that DPB is listed there, meets its requirements, or has been approved by it.** DPB is an independent project and is not affiliated with, sponsored by, or endorsed by GitHub, Microsoft, or any other named platform or community.

- Review source and dependencies before building. A build environment is not a security sandbox.
- Verify redistribution rights, signatures or signing requirements, and clean-machine install and uninstall behavior separately. A checksum confirms a match against a trusted value; it does not establish safety.
- Public checks contact the relevant service using the configured package identifier and version. Local exports are not automatically posted or sent.
- The Distribution Center entries marked **AI** are previews, not live writing, research, email, or posting tools.

## Who it is for

| If you work in… | You can use DPB to… |
| --- | --- |
| **Indie Windows software and game tools** | Ship a portable ZIP for an editor, modding utility, launcher, or companion CLI with an explicit version and checksum. |
| **Small development teams and consultancies** | Hand a client or teammate one review folder that shows which files belong to the release and what still needs doing. |
| **Open-source maintenance** | Give contributors a repeatable path from a local build to a reviewed draft, then check the published files and status. |
| **Classrooms, labs, and internal tool teams** | Package approved utilities for colleagues or learners and teach the difference between preparing an artifact, verifying it, and publishing it. |

Organizations can evaluate DPB for internal or commercial workflows under the included license terms. Training, setup, and release-preparation support are possible service models; this README does not advertise an existing paid plan or partner relationship.

## Run from source

If you are working **from a source checkout** instead of using a release download, use **`DistributionPackageBuilder.ps1`** as the main Windows entry point. From the checkout, run:

```powershell
.\DistributionPackageBuilder.ps1
```

The launcher needs Python 3.10 or newer. It opens the same DPB menu and forwards CLI arguments, such as `doctor` or `--licenses`. The old CMD shortcut still works for compatibility. Build and release helpers live under `scripts/`; you do not need to run them to open DPB.

For a direct Python invocation or to run from source on Linux:

```text
python -m dbp
python -m dbp doctor
python -m dbp --help
python -m dbp --licenses
```

Git, Node.js/npm, GitHub CLI, Windows build tools, and provider accounts are needed only for the workflows that use them. The portable Python-to-EXE workflow has narrower requirements: reviewed Python console source, a known launcher, and trusted CPython 3.14.10 x64 on Windows. It does not automatically bundle non-Python assets or install project dependencies. Linux supports source use with selected compatibility checks; Windows-specific packaging and launchers require Windows. Optional integrations such as NDlog may be unavailable in bundled runtimes.

### GitHub's Verified badge

`git push` uploads existing commits and tags; it does not sign them. Before
creating a commit or release tag you want GitHub to mark **Verified**, configure
a signing key in Git and add the public key to GitHub as a signing key. Then
use `git commit -S` and `git tag -s` for new objects. After pushing, check the
exact commit and tag on GitHub. Do not rewrite a published commit or replace a
release tag just to change its badge.

[Vigilant Mode](https://docs.github.com/en/authentication/managing-commit-signature-verification/displaying-verification-statuses-for-all-of-your-commits)
is an optional GitHub account setting under **SSH and GPG keys**. It displays
verification statuses, including for unsigned commits attributed to you, but
does not enable signing. Git signature verification is separate from signing a
Windows executable, installer, or MSIX. DPB's guidance does not modify your
signing settings or override your repository's signing rules. In development
versions with the local SSH signing option, DPB can create and verify one
reviewed local tag with an existing key; publishing remains separate.

Use `dbp` for new scripts. The older `gpb` command and Python import are compatibility aliases for the same project.

## Documentation

- [Distribution Center guide](DBP-DISTRIBUTION-CENTER.md)
- [Maintainer release runbook](docs/DPB-RELEASE-RUNBOOK.md)
- [Safety and limitations](docs/SAFETY_AND_LIMITATIONS.md)
- [v0.5.0 release notes and downloads](https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases/tag/v0.5.0)

## License

The DPB application is licensed under [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for prior-release attribution and [third-party notices](THIRD_PARTY_NOTICES.txt). The npm demonstration and bundled components retain their own terms. Use `--licenses` to read the notices bundled with your EXE.
