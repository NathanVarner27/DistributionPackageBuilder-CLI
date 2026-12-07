# Distribution Builder Pilot v0.2.0

## Major changes

- Renamed GitHub Package Builder to Distribution Builder Pilot.
- Expanded Windows distribution preparation.
- Added artifact integrity and distribution lifecycle safeguards.
- Added installer verification and reversible removal support.
- Added repository preference migration.
- Added optional ecosystem integration interfaces.
- Preserved standalone operation and legacy entry points.

## Verification

- Application regression: 675 passed, 5 skipped.
- Installer regression: 46 passed.
- Portable ZIP and EXE lifecycle checks passed.
- MSIX generation, test signing, installation and menu checks passed.
- MSIX removal was not independently observed.
- Public publisher trust has not been established.

Further ecosystem integration is deferred until after the
standalone release.

## Release status

Candidate for a reviewed GitHub draft release.
Not yet approved for public redistribution.