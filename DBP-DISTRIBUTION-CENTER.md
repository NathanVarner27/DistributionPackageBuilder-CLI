# DBP Distribution Center

From DBP's main menu, choose **25. Distribution Center**, then select the application and exact version you want to work on.

If you are adding a release, enter its application name and exact version before using the numbered Distribution Center menu. Press Enter at either field to cancel. If the application name contains only digits, DBP asks you to confirm it before saving.

If the application already has a saved version, start blank or choose a version to copy. Review the proposed channel tags and versions, then type `COPY SETUP` to save locally. For tags or Scoop refs DBP cannot safely infer, enter the exact value or skip the channel. The new release starts without notes, attached files, channel URLs, submission or review details, or saved public checks. Review the copied listing text and fill in any version-specific details before running option 16.

- **Set up an individual channel:** Use option 3 to enter a public repository, package, or product identifier and its exact version.
- **Set up several channels from a file:** Use option 21 to open a DBP status or settings CSV. Review the proposed changes and what the file did not include. Export Markdown feedback without changing settings, or confirm `APPLY CSV` to fill in missing settings and export the feedback. Conflicting saved settings are kept. A status CSV may not contain all identifiers or listing details.
- **Keep a reusable copy:** Option 8 exports a status table plus `Distribution-Settings.csv`, which records exact channel settings and listing fields. Keep the settings file private. The import does not restore local file attachments or treat imported history as a new public check.
- **See what needs checking:** Option 1 groups saved public results into follow-up, pending review, public evidence, and files without a listing. It does not refresh results, change saved settings, or infer rejection from a missing listing.
- **Check a release:** Use option 6 for one public channel or option 16 to check supported channels and compare their public status with the last saved result. Option 16 checks only the configured package and version after you type `CHECK`. It reports status changes, first results, and incomplete checks. An incomplete check leaves the previous result in place. It does not check in the background, install packages, or read private approvals. Microsoft Store verification remains manual. A verified public listing does not verify download bytes or installation. Use option 15 for a GitHub download checksum and option 10 for a local file check. Option 7 is only for channels with a review process; private decisions are recorded as your reports.
- **Prepare and export:** Options 4 and 5 prepare or attach reviewed local files. Option 17 exports destination-specific formatting; choose a public share copy to omit private review records and local file counts, or **Downloads available now** to share only supported channels with a saved public result. These are saved checks, not new checks or installation tests. Option 18 has EXE audits, a discovery page export, and the optional Scoop Extras check.
- **Get help:** Option 19 explains the workflow. Options marked **(AI)** are previews only. They do not generate text, search, email, or post.

Main-menu option **23** provides artwork sizes and verification tools. Option **24** provides local MSIX preparation, restricted-capability guidance, and a privacy-policy worksheet. These menus do not sign, submit, or publish your files. To build a desktop MSIX, use **24 → 3** or **Distribution Center → 4 → 5**. Choose an existing local output folder outside the staging folder, such as a release folder you keep in Documents. After confirmation, DPB creates a separate output folder and prints the verified MSIX path and SHA-256. An unsigned, byte-verified package is not an installed or certified package.

## Build a portable Windows EXE from Python source

From Distribution Center, choose **4. Build or prepare local distribution files**, then **9. Build a portable Windows EXE from Python source**. Option 3 still prepares a prebuilt installer without rebuilding it.

The first builder is for reviewed Windows x64 Python console projects with a known `.py` launcher. Paste the full path to the source folder or use B to browse. Then enter only the launcher path inside that folder, such as main.py or app\main.py. If a path is wrong, correct it in the same step, or press Enter to go back. Then review the Windows file details. Use a trusted CPython 3.14.10 x64 executable. The builder copies only Python source to a separate folder. It does not automatically include non-Python assets, install project requirements, or read project build scripts. Test the actual commands and features your users need.

Before downloading build tools from PyPI or starting the build, the menu asks you to type **BUILD EXE**. A new environment is used for the pinned tools, and the original source is not modified. Only use source you trust; a build environment is not a security sandbox.

The result is an unsigned portable candidate using the separately installed [Microsoft Visual C++ v14 x64 runtime](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist). The output includes the EXE, a checksum file, a Windows quick-start and a local build report. Choose **TEST EXE** only if you want to run the candidate with `--help` under a temporary profile and restricted command search path. This is a smoke test, not a security scan or a clean-machine install test. Review runtime notices and redistribution requirements before sharing. Nothing is signed, installed or published by this menu.


## DPB self-release (option 22)

Select or add an application named **Distribution Package Builder** with the intended three-part version. Option 22 → 1 previews the six distribution channels. Type `PLAN DPB RELEASE` to add only missing local channel slots. This does not infer provider identities, change the project license, attach old assets, or submit anything. GitHub Releases uses the version with a `v` prefix; enter the Store identity and exact package version after creating DPB's own product in Partner Center. Use existing Distribution Center options for metadata, destinations, local preparation, evidence and public checks. Option 22 → 2 builds and verifies a local Windows candidate from the reviewed DPB source checkout (CPython 3.14.10 x64). Enter the exact main commit matching the active release version, verified baseline ZIP, and local output folder. The existing worker checks CI, verifies the baseline, asks before downloading pinned build tools, and checks the EXE help, runtime inventory, ZIP and SHA-256 manifest. The Apache release also checks the notice bundle embedded in the EXE and verifies that `--licenses` displays it. No draft upload, publication or install happens here. The installed portable EXE cannot yet run this source-build step.

Option 22 → 3 reviews the exact four local files before a GitHub draft. It compares the source ZIP with the selected commit, verifies the checksums and embedded EXE, and checks the packaged license and version headings. This local check performs no GitHub requests and creates no draft. Review CI, signing, release rights, and the intended public destination separately.

Option 22 → 4 previews or creates an unpublished draft in the official DPB CLI
repository. Run it from the reviewed Git source checkout, with Git and an
authenticated GitHub CLI. Choose the repo's expected visibility and either a
read-only preview or a mode that can offer draft creation. Enter the exact
tested main commit and DPB ReleaseAssets folder. The worker verifies the repo,
CI, source, checksums, license and notices, and blocks any existing tag, draft,
or release. Creating a draft requires typing the exact phrase shown after the
preview. It rechecks the destination and verifies all four hosted asset digests.
No menu choice publishes a release or changes repository visibility.

GitHub Packages upload is offered only when there is a reviewed workflow for the selected DPB version. A newer profile does not reuse an older workflow.
