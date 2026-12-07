> **v0.1.11 update:** Native Windows cannot execute POSIX-only test fixtures without Bash; those tests now explicitly skip on Windows and must be covered by Linux CI. Local npm builds and freshly generated workflows block packaging/installation lifecycle hooks before invoking npm. Existing GitHub workflows are not modified and publication still requires separate approval.

> **v0.1.10 update:** Newly generated normal/bootstrap workflows now include a read-only `npm pack --dry-run --json --ignore-scripts` file-list gate. It rejects GitHub workflows and secret-looking files in the package archive before publishing jobs can start. Existing live workflows are unchanged; create a new reviewed plan to add the protection. Live first publication remains separately gated.

# GPB v0.1.9 — First-Package Bootstrap: Required Owner Review

## Why bootstrap is different

The verified normal publish workflow requires a successful, complete GitHub npm registry version listing. A new package generally cannot satisfy that condition. The optional bootstrap is **a separate exception requiring explicit, informed owner authorization**. It never equates HTTP 404 with verified absence. Do not use it for an existing package.

## Approved boundaries

1. The owner chooses a genuinely new GitHub repository and lower-case npm scope/name, and verifies Git origin, root `package.json`, license, expected exports, repository metadata and `https://npm.pkg.github.com`. Never use a sample package that's already published.
2. GPB CLI **menu 15 → 9** creates the functional JSON assertion contract, and **15 → 12** creates an offline review-only bootstrap workflow and hash-bound plan in a new directory outside the repo. **15 → 13** shows a compact audit; **15 → 14** performs a local-only preflight. None of these actions submits, publishes or pushes.
3. Review the exact new workflow, package ownership/visibility and publisher's identity before putting the generated YAML on a separate Git review branch. Require a separate PR and deliberate merge to the default branch. GPB does not commit, push, merge or dispatch bootstrap workflows for the user.
4. If separately authorized to invoke the workflow, a GitHub Actions manual dispatch requires **three typed, exact values**: `confirm_repository`, `confirm_package`, and `confirm_bootstrap = I_ACCEPT_FIRST_PUBLICATION_RISK`. These are independent from generating the plan.
5. The read-only `review` job verifies the repository and default-branch context, all typed confirmations, exact npm package metadata, reviewed dependencies, project tests and actual CommonJS assertions.
6. `inspect-registry` queries npm as the workflow identity. Any successfully visible existing package listing (or 401/403/unexpected error) blocks. A 404 is explicitly flagged as **unverified**; its only exception is the owner's documented manual attestation, never an automated inference.
7. Only then can the `publish` job obtain `packages:write` and attempt `npm publish --ignore-scripts`. An immutable version cannot be overwritten. A 404 caused by insufficient access still cannot prove absence, and publication may fail safely.

## Important warnings

- Publication is externally visible according to package visibility and registry policy and cannot be undone by GPB. Do not test this with real/valuable software without full review.
- Use a standard Windows user for GPB; it does not need Administrator privileges.
- Never put a personal access token, `.npmrc`, or password into generated workflows or commit history. Use GitHub Actions `GITHUB_TOKEN` scoped to the workflow repository.
- If package access is not inherited, configure the workflow repository's approved Actions package access in GitHub separately.
- GitHub's `workflow_dispatch` can only run after the workflow file is in the default branch. **Do not trigger a bootstrap without separately approving the target package.**
- The normal publishing path remains stronger and should be used for subsequent package versions.
- The bootstrap auditor checks fixed GPB templates and cannot certify arbitrary package dependencies, scripts, or supply-chain security.

## Node and GitHub Actions

New workflows pin `actions/checkout` v6.0.2 and `actions/setup-node` v6.0.0 to full SHAs. They use a Node 24 action runtime and configure Node 22 for the npm project. On custom runners, ensure Node 24–compatible runner requirements are met. Older merged GitHub workflow files do not change when GPB is updated.

## v0.1.9 — Safer local workflow

The example below uses the owner's independently created disposable fixture, not the existing published library.

1. Main menu **1**: enter the **local folder** `C:\Example\GPB-Bootstrap-Test` (do not enter `NathanVarner27/gpb-bootstrap-test` here).
2. Verify the local `git remote -v` origin and root `package.json` `repository` field match `https://github.com/NathanVarner27/gpb-bootstrap-test.git`. Setting this local URL does **not** create a GitHub repository.
3. Main menu **15** → submenu **12**: enter GitHub identity `NathanVarner27/gpb-bootstrap-test`, a functional contract such as `C:\Example\GPB-Output\gpb-api-test-015.json`, and a **new** preview output directory outside the project.
4. Submenu **13**: enter `C:\Example\GPB-Output\bootstrap-fixture-preview-018\gpb-bootstrap-plan.json` to see compact checks without a large YAML dump.
5. Submenu **14**: enter the **same plan path** for deeper offline preflight. It rejects modified Git state or tampered preview files. It does not execute any package code.

To optionally check GitHub remotely (read-only; requires authenticated `gh`):

```powershell
python -m gpb bootstrap validate --plan "C:\Example\GPB-Output\bootstrap-fixture-preview-018\gpb-bootstrap-plan.json" --check-remote
```

`EXISTS` prohibits bootstrap. `NOT_LISTED` and `UNKNOWN` are **not authorization**; a missing or inaccessible remote repository and ambiguous registry 404 require independent human review. Local checks never authorize publication either.

No generated bootstrap workflow is auto-installed in GitHub. This procedure stops before repository creation, GitHub push, workflow dispatch and any package publication.
