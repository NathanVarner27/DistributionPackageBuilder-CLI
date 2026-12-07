# GitHub Package Builder — CLI v0.1.12 release readiness

## Verified functional areas

- Numbered standalone CLI, local repository inspection, source ZIP and npm tarball build, hashes/manifests, isolated Git worktrees, draft GitHub releases, read-only diagnostics, optional external AI bridge.
- Normal version-duplicate protection: GitHub run `44767546057` blocked a published version.
- Functional API install verification: GitHub run `44777509731` passed for an already-published fixture.
- First-publication denial protections: GitHub run `44993003215` rejected incorrect approvals and skipped registry/publish.
- Package contents regression: GitHub run `44994162016` passed after a newly found workflow-file leak was fixed with an npm `files` allowlist.
- Owner Windows testing of v0.1.10 found environment-specific Bash failures and a potential lifecycle-hook execution risk. v0.1.11 hardens both; Linux tests and native Windows acceptance must be reported separately.

## Still required before calling CLI v1.0 stable

1. **Windows acceptance:** install/overlay current release on a clean nonadmin machine, verify numbered menus and all artifact builders with real Python/Git/Node/npm/gh; check accessibility and complete documentation.
2. **Live generator acceptance:** generate fresh v0.1.12 normal/bootstrap workflow previews, audit exact bytes, and verify the new `GPB_PACK_CONTENT_BLOCK` gate on an isolated GitHub fixture. Existing workflows cannot be upgraded invisibly.
3. **Separate first publication decision:** only if owner explicitly authorizes, publish a disposable fixture package, verify registry metadata and installation in a clean consumer. Failure and permission paths must be recorded. Publication is not reversible as an ordinary test reset.
4. **Distribution acceptance:** verify a full source ZIP, overlay update ZIP, optional Windows unsigned EXE/installer and SHA-256; confirm clean extraction and startup, no secrets, and documentation/release notes consistency.
5. **Scope freeze:** decide whether v1.0 includes only the already implemented synchronous CommonJS/JSON API contract, with ESM/async/non-npm registries and NLAE/Toolkit integration deferred to post-v1.

## Proposed release progression

- **v0.1.11:** fail-closed lifecycle-hook guard and native Windows test-compatibility fix (owner acceptance completed: 123 tests, no failures, 5 skips).
- **v0.1.12:** LF newline parity fix for generated workflows; 125 development tests passed, owner Windows acceptance pending.
- **v1.0 release candidate:** freeze functional scope, complete Windows/packaging checks and the separate owner-approved end-to-end fixture publication/consumer check.
- **v1.0 stable:** sign off on safety, accessibility, docs, runtime/install compatibility and release deliverables. Version labels are decisions, not percentage-based estimates.

GPB is one CLI project, not the whole Nathan's Ecosystem; no suite completion percentage is inferred.
