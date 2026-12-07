# Distribution Package Builder

Version 0.4.3

Formerly Distribution Builder Pilot (DBP) and GitHub Package Builder (GPB). The dbp and gpb commands remain available.

DBP is a local-first, Windows-first, numbered command-line
application for inspecting software repositories, preparing
distribution packages and reviewing GitHub publication operations.

## Features

- Read-only repository assessment.
- Local source ZIP and npm package preparation.
- Windows ZIP, EXE and MSIX distribution workflows.
- Artifact integrity verification.
- GitHub Actions workflow preparation.
- Guarded GitHub release and GHCR operations.
- Explicit approval before supported publication operations.
- Optional external service integrations.

## Running from source

Python 3.10 or later is required.

**Linux: Supported from source, but not fully tested.** CI runs selected compatibility and draft-release checks only. Windows packaging and launcher workflows require Windows.

On Windows, run Start-DistributionPackageBuilder.cmd. Existing launchers still work.

Alternatively:

    python -m dbp

## Diagnostics

    python -m dbp doctor

## Tests

    python -m unittest discover -s tests -v

## Distribution formats

Windows x64 portable ZIP, standalone setup EXE and MSIX
release candidates have been built and tested.

The MSIX test signature is self-signed and does not establish
public publisher trust. Do not install an unfamiliar certificate.

## Known limitations

- NDlog attachment may be unavailable in bundled runtimes.
- External ecosystem services are optional.
- Dependency installation requires separate approval.
- A subprocess resource warning remains under investigation.
- Public redistribution and release security review are incomplete.

## License

MIT. See LICENSE and THIRD_PARTY_NOTICES.txt.

Historical GPB documentation is preserved in docs/legacy-v0.1.12.