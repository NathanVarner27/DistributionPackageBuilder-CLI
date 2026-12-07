# Distribution Package Builder v0.4.4

- License the DPB application under Apache License 2.0. Preserve the original MIT attribution and the notices for separately licensed components.
- Include the application and bundled runtime license texts in the Windows portable ZIP and the standalone EXE. Run the EXE with `--licenses` to display them.
- Remove developer-specific folder defaults. Choose the repository or Catalogue folder explicitly; existing Catalogue links and configured tool folders remain supported.
- Use Distribution Center to prepare, review and stage an unpublished draft from a tested source checkout.

The Windows x64 EXE is unsigned and requires the separately installed Microsoft Visual C++ v14 x64 runtime. Linux is supported from source but not fully tested. This release does not change the license of older releases.
