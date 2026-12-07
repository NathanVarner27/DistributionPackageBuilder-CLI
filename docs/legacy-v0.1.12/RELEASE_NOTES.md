# GitHub Package Builder — v0.1.12 (deterministic workflow line endings)

- Fixed Windows-generated bootstrap and normal GitHub Actions previews writing CRLF instead of the LF bytes in the audited workflow renderer. Generated YAML now writes UTF-8 bytes deterministically without platform newline conversion; no content or publication-gate changes.
- GPB v0.1.11 preview `bootstrap-fixture-preview-021` and the GitHub-installed workflow were confirmed semantically identical: Git SHA-1 blob `786ccd2242d70bb76e16b73e6bb71289a5cd711a` for Windows CRLF matches LF original `0f9416c56af808cda0594816b1eb2428dd09d513` after newline normalization.
- Added regression checks for exact bootstrap and normal workflow bytes. Existing local plans remain review-only and are not automatically modified. A **new** preview directory is required if an exact blob parity check is desired.
- No GitHub action executed, no package was published by this development update. Windows acceptance completed November 22, 2026: 125 tests run, zero failures/errors, five expected POSIX-only skips; local bootstrap preview 022 matched the reviewed GitHub workflow Git blob. Live first publication remains untested and separately gated.

---

# GitHub Package Builder — v0.1.11 (Windows regression corrective update)

- Converts Linux-only generated Bash execution tests into explicit Windows skips; preserves full Bash coverage when tests run on Linux.
- Refuses to call npm pack or publish when a manifest declares packaging/installation lifecycle hooks. This addresses the observed npm 7.13.0 Windows attempt to invoke `prepack` despite `--ignore-scripts`.
- Adds equivalent fail-closed lifecycle guard to newly generated normal and bootstrap workflows before dependency installation, tests, or npm dry-run pack.
- Adds regression tests for blocked hooks, Node guard execution, and workflow ordering. **123/123 tests passed on Linux, 0 skipped.** No remote publishing has been executed.
- Windows acceptance **not yet verified** for v0.1.11; npm 7.13.0 and Git Bash execution require real Windows testing.

---

# GitHub Package Builder — v0.1.10

## Packaging safety and real-world regression fixes

- Added a **fail-closed npm archive contents gate** to both newly generated normal and first-publication GitHub Actions workflows. It examines the actual checkout with `npm pack --dry-run --json --ignore-scripts` before any publishing job; blocks `.github/`, Git metadata, dependency folders, environment/credential files and the absence of the declared entry point.
- Updated fixed-template workflow audits to require this new gate, so removing it from generated YAML invalidates review.
- Hardened local `.tgz` archive validation against Git metadata and dependency-folder inclusion.
- Updated Windows npm resolution to prefer the npm CLI installed alongside the active Node executable over an incompatible global npm shim.
- Added local Node-based regression, generated YAML parsing, and generated-shell smoke tests (119 total tests passed on development runner).
- Real-world evidence: private test-repo PR #2 merged as `c6826c5adad2da633de8aa47283d2c0d2f7c4f0a`; package-content and API CI passed on `main` in GitHub Actions run `44994162016`. Negative first-publication approval test run `44993003215` blocked publication.

**Not done:** Actual first npm publication, separate consumer installation, clean-owner Windows validation of this update, unsigned EXE/installer verification, release candidate acceptance. Existing GitHub workflows are unchanged; regenerate and review separately. Do not dispatch publication based solely on local tests.

---

# GitHub Package Builder — v0.1.9

## Release-readiness and usability update

- Prevents entering a numbered-menu choice or GitHub owner/repo when GPB requests a **local repository path**, and distinguishes bootstrap plan files from functional API contract files.
- Clarifies the main-menu vs Guided Actions submenu numbering: **main 12 = draft GitHub Release**, while **main 15 → submenu 12 = bootstrap preview**.
- Makes Guided Actions **submenu 13** a **compact review**, without flooding the terminal with full YAML (CLI `bootstrap show` still provides the full workflow).
- Adds Guided Actions **submenu 14**, plus `bootstrap validate --plan PATH`, for offline verification of exact plan/workflow SHA-256, Git HEAD, clean worktree, package identity, API contract, explicit confirmations and restricted permissions.
- Adds opt-in `bootstrap validate --plan PATH --check-remote` for read-only GitHub repo and package version diagnostics. Missing/unknown/404/not-listed statuses **never** grant publishing permission; observed existing versions block bootstrap.
- Optional PyYAML contributes extra structural parsing; no additional runtime package is required or silently installed.
- Preserves **v0.1.8 bootstrap plan v1** and **normal Actions plan v4** for existing saved previews; all GitHub Actions generator templates, release modes and token permissions are unchanged.

## Previous owner-verified milestones

- v0.1.7 duplicate-version live safety test: run `44767546057`, deliberately blocked existing `0.1.0`; test/publish jobs skipped.
- v0.1.8 Node 24 GitHub Actions verification: run `44777509731` succeeded after merging PR #3.
- v0.1.8 demonstration package `@nathanvarner27/gpb-bootstrap-fixture-20261120@0.1.0`: generated and audited locally with `BOOTSTRAP_AUDIT_PASSED`; no GitHub repository creation or first publication verified.

## Scope

This version does **not** create, push, or merge a repository, install workflows into GitHub, dispatch a bootstrap workflow, or publish a package. No live first-publication test has been authorized. Local validation is not a complete dependency or supply-chain security audit. Local Node/npm may be older than Actions runtime Node 24; upgrades must remain separate. Windows v0.1.9 installation verification is pending owner testing.
