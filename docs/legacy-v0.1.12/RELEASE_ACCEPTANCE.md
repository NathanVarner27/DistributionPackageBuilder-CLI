# GitHub Package Builder CLI v0.1.12 — Release acceptance record

**Version:** `0.1.12` (development/release candidate, NOT v1.0 stable).

## Verified

- Owner Windows (Nov 22, 2026): 125 `unittest` cases run, zero failures and errors, five expected Bash-only skips; `gpb doctor` reported `0.1.12` on Windows Python 3.12.3 with Git, GitHub CLI, Node.js 16.2.0 and bundled npm 7.13.0 working.
- Linux development (Python 3.13.5, Node 22.16.0): 125/125 tests passed with zero skips.
- The source ZIP, update overlay, and isolated Python wheel were validated separately during preparation.
- Bootstrap preview 022 on Windows passed local preflight and its byte-exact Git blob hash matched GitHub's reviewed private test fixture workflow, `0f9416c56af808cda0594816b1eb2428dd09d513`.
- Prior private test-fixture GitHub Actions run `45112246878`: non-publishing package-content and API checks passed.
- Prior invalid-attestation run `44993003215` failed before registry access or publishing, as designed.

## Still open before v1.0 stable

1. Test a clean, non-administrator Windows installation (including manual CLI interactions and any optional EXE, if provided).
2. Explicitly authorize and execute first publication of an isolated, disposable demo package, then verify installation in a clean consumer environment — **NOT authorized by this source push**.
3. Complete final distribution, accessibility, user-facing documentation, and release sign-off.

## Source push policy

A GitHub source push or Git tag is not an npm publication or GitHub Release. This repository's CI is read-only and cannot publish packages. Keep the initial repository private until the owner explicitly reviews and chooses public release visibility.
