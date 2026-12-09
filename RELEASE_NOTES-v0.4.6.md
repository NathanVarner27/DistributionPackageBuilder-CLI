# Distribution Package Builder v0.4.6

This update makes Windows package preparation and release review easier to complete without publishing by accident.

- **MSIX preparation:** DPB catches missing settings for console aliases before packing. It verifies the Microsoft SDK tool before use and saves the unsigned MSIX and verification report in a folder you choose. The report includes the package's SHA-256.
- **Self-release:** Correct an invalid commit or path at the same prompt. DPB explains when a build must run from source and offers a GitHub Packages upload only when the selected version has a reviewed workflow. This version does not include a v0.4.6 GitHub Packages upload workflow.
- **Sharing download links:** In Distribution Center, choose **17 → Downloads available now** after selecting an export format. The export uses saved public checks and leaves out pending listings, private review notes, and local paths. Refresh public checks before sharing if you need current results.

The Windows portable EXE is unsigned and requires the separately installed Microsoft Visual C++ v14 x64 runtime. Building an unsigned MSIX does not install it or certify it for the Microsoft Store.
