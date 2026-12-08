# Distribution Package Builder

Distribution Package Builder (DPB) is a local-first command-line tool for preparing
and verifying software distribution packages. Its numbered menus guide you through
repository inspection, packaging, and reviewed release operations.

## Download

[**Download the v0.4.4 Windows x64 portable ZIP**](https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases/download/v0.4.4/DistributionPackageBuilder-v0.4.4-Windows-x64-Portable.zip).

[GitHub Release](https://github.com/NathanVarner27/DistributionPackageBuilder-CLI/releases/tag/v0.4.4) lists the standalone EXE, source ZIP, and checksums.

- **Windows x64:** Start with the portable ZIP. It includes the EXE, quick-start
  instructions, and license notices. The standalone EXE is also available.
- **Source:** Use the uploaded source ZIP to get the exact reviewed release source.
- **Verify a download:** Compare its SHA-256 with `SHA256SUMS.txt` from the same
  release. For example, on Windows run
  `Get-FileHash -Algorithm SHA256 -LiteralPath '.\DistributionPackageBuilder-v0.4.4-Windows-x64-Portable.zip'`.

The Windows EXE is unsigned and is not an installer. It requires the separately
installed [Microsoft Visual C++ v14 x64 runtime](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist).
Extract the portable ZIP and open the EXE. Pass `--licenses` to display the bundled
notices. The release checks do not replace a clean-machine installation test.

## What it does

- Inspect repositories without modifying them.
- Prepare and verify local source ZIPs, eligible npm packages, and Windows packages.
- Use **option 25, Distribution Center**, to track release channels and start
  a release. Building a candidate does not publish it.
- Prepare GitHub Actions workflows and review supported GitHub Release and GHCR
  operations. Publication requires explicit approval.

Support for preparing a package does not mean DPB itself is listed in that channel.
The GitHub Release is the primary download. [GitHub Packages](https://github.com/users/NathanVarner27/packages/container/package/distributionpackagebuilder-cli) mirrors the same four files as an OCI bundle, not a runnable container.

## Run from source

Python 3.10 or later is required. On Windows, run `Start-DistributionPackageBuilder.cmd`
or open a terminal in the checkout and run:

```text
python -m dbp
python -m dbp doctor
python -m unittest discover -s tests -v
```

Linux is supported from source but not fully tested. CI runs selected Linux
compatibility and release-guard checks. Windows packaging and launchers require Windows.
Optional integrations, including NDlog, may be unavailable in bundled runtimes.

Use `dbp` for new scripts. The legacy `gpb` command and Python import remain compatibility aliases; they are not separate products.

## Documentation

- [Distribution Center guide](DBP-DISTRIBUTION-CENTER.md)
- [Maintainer release runbook](docs/DPB-RELEASE-RUNBOOK.md)
- [v0.4.4 release notes](RELEASE_NOTES-v0.4.4.md)
- [Historical GPB documentation](docs/legacy-v0.1.12/README.md)

## License

DPB is licensed under Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
[LICENSE-MIT.txt](LICENSE-MIT.txt) preserves the prior MIT terms and attribution.
The npm example and bundled dependencies retain their own terms. See
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) and the notices in the Windows portable ZIP.
