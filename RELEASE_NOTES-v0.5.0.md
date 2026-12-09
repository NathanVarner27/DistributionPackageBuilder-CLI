# Distribution Package Builder v0.5.0

DPB's own Windows release build and exact-file review now run in one guided
command from a reviewed source checkout. The workflow remains local-first:
building, reviewing, uploading a draft, and publishing are separate decisions.

- Run `py -3.14 -m dbp self-release prepare` to build a local candidate
  from the tested source and review the exact source ZIP, portable ZIP,
  standalone EXE, and checksum file.
- Use `--resume "FULL_DPB_GUIDED_FOLDER"` to recheck those four files against
  the saved local receipt and repeat the review without rebuilding.
- Add `--checks` to offer a selected private-marker scan, a Microsoft Defender
  scan, and a packaged Copy setup and Cancel test using disposable settings.
  These checks require a separate confirmation and stop if the reviewed files
  change. They do not sign, install, upload, or publish the candidate.

These maintainer commands require the reviewed Windows source checkout, not
the portable EXE alone. See the [release runbook](docs/DPB-RELEASE-RUNBOOK.md)
for the build prerequisites and approval steps. The portable EXE remains
unsigned and requires the separately installed Microsoft Visual C++ v14 x64
Redistributable.

This release does not add a live Catalogue or Local AI Engine integration.
