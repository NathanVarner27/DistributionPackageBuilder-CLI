# Distribution Package Builder v0.4.5

- Run `DistributionPackageBuilder.ps1` to open the DPB menu from a Windows source checkout. It forwards CLI arguments and works when invoked from another folder.
- Build tools live under `scripts/`. Existing CMD launchers still work. The Windows portable download still opens with one EXE.
- The source ZIP is built from the cleaned release commit without retired launchers and superseded release notes. It keeps the project licenses, notices, and supported compatibility aliases.
- The README explains what to upload to a release host, what to send to a registry or catalog, and which files should stay private.

The Windows portable EXE is unsigned and requires the separately installed Microsoft Visual C++ v14 x64 runtime. This release does not replace any v0.4.4 assets.
