# Distribution Package Builder

**Get from a local project folder to a release someone else can review, verify, and ship.**

Distribution Package Builder (DPB) is a local-first release preparation tool with numbered terminal menus. It helps you inspect a project, build supported artifacts, verify checksums, and keep files, listing details, and distribution status together for each version. It is designed for people who need a repeatable release process without handing over the decision to publish.

[**Download v0.4.4 for Windows x64: portable ZIP**](https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases/download/v0.4.4/DistributionPackageBuilder-v0.4.4-Windows-x64-Portable.zip)

## Get started

1. Download the portable ZIP and compare its SHA-256 with `SHA256SUMS.txt` on the [v0.4.4 release page](https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases/tag/v0.4.4).
2. Extract the ZIP. Keep the quick-start and license notices with the executable. The portable EXE is **unsigned**, is not an installer, and requires the separately installed [Microsoft Visual C++ v14 x64 runtime](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist).
3. Launch the EXE. Choose **25 → Distribution Center**, then select or add your application and exact version. Choose **19** in Distribution Center for a walkthrough.

The release page also has a standalone EXE, the exact reviewed source ZIP, and checksums. [GitHub Packages](https://github.com/users/NathanVarner27/packages/container/package/distributionpackagebuilder-cli) mirrors those four files as a bundle; it is **not** a runnable container. GitHub Releases is the main download channel.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '.\DistributionPackageBuilder-v0.4.4-Windows-x64-Portable.zip'
```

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

## Channel coverage and limits

Distribution Center can record or check supported information for GitHub Releases, GitHub Container Registry, WinGet, Chocolatey, custom Scoop buckets, Scoop Extras, SourceForge, PyPI, npm, and NuGet. It can also track standalone files and Microsoft Store information. **Microsoft Store certification and private provider decisions must be checked separately.** A public result is a point-in-time observation, not a background monitor or proof that a package installs.

DPB v0.4.4 is distributed publicly on GitHub Releases and GitHub Packages. **A channel mentioned in this README is not a claim that DPB is listed there, meets its requirements, or has been approved by it.** DPB is an independent project and is not affiliated with, sponsored by, or endorsed by GitHub, Microsoft, or any other named platform or community.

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

Organizations can evaluate DPB for internal or commercial workflows under the included license terms. Training, setup, and release-preparation support are possible service models; this README does not advertise an existing paid plan, partner relationship, or store listing.

## Run from source

The core CLI requires Python 3.10 or newer. From a reviewed checkout, run `Start-DistributionPackageBuilder.cmd` on Windows or use:

```text
python -m dbp
python -m dbp doctor
python -m dbp --help
python -m dbp --licenses
```

Git, Node.js/npm, GitHub CLI, Windows build tools, and provider accounts are needed only for the workflows that use them. The portable Python-to-EXE workflow has narrower requirements: reviewed Python console source, a known launcher, and trusted CPython 3.14.10 x64 on Windows. It does not automatically bundle non-Python assets or install project dependencies. Linux supports source use with selected compatibility checks; Windows-specific packaging and launchers require Windows. Optional integrations such as NDlog may be unavailable in bundled runtimes.

Use `dbp` for new scripts. The older `gpb` command and Python import are compatibility aliases for the same project.

## Documentation

- [Distribution Center guide](DBP-DISTRIBUTION-CENTER.md)
- [Maintainer release runbook](docs/DPB-RELEASE-RUNBOOK.md)
- [Safety and limitations](docs/SAFETY_AND_LIMITATIONS.md)
- [v0.4.4 release notes](RELEASE_NOTES-v0.4.4.md)

## License

The DPB application is licensed under [Apache License 2.0](LICENSE). See [NOTICE](NOTICE), [prior MIT terms and attribution](LICENSE-MIT.txt), and [third-party notices](THIRD_PARTY_NOTICES.txt). The npm demonstration and bundled components retain their own terms. Use `--licenses` to read the notices bundled with the v0.4.4 EXE.
