# DBP v0.2.0 Test Report

Native Windows candidate examination:

- Application: 680 tests, 675 passed, 5 skipped.
- Installer: 46 tests, 46 passed.
- Combined: 726 tests, 721 passed, 5 skipped.
- Failed tests: zero.

Distribution checks:

- Portable runtime and launcher: passed.
- Setup EXE lifecycle: passed.
- MSIX build and extraction: passed.
- Local test signature verification: passed.
- MSIX installation and standalone menu checks: passed.

Known limitation: a subprocess ResourceWarning was reported.
NDlog attachment in the bundled runtime is deferred.