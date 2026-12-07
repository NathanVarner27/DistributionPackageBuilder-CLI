# GitHub Package Builder (GPB) — CLI v0.1.12

Standalone, Windows-first, numbered Python CLI. **No AI engine is bundled or required.** This update builds on the verified v0.1.6 Windows and GitHub integration baseline and retains four safety/usability gates: duplicate-version detection, declarative **functional API testing**, workflow permissions auditing, and local repository-selection persistence.

## Install on Windows

1. Close all GPB windows.
2. Extract `GitHubPackageBuilder_CLI_v0.1.12_UPDATE.zip` into `C:\Example\GitHubPackageBuilder` with **overwrite** enabled. The ZIP updates application files, tests and documentation; it does not delete your repos or output files.
3. Launch from PowerShell:

```powershell
Set-Location "C:\Example\GitHubPackageBuilder"
.\Start-GitHubPackageBuilder.cmd
```

A standard Windows user is recommended. Python 3.10+ required; Git for worktrees, Node/npm for npm builds, GitHub CLI (`gh`) for remote actions. Your old global npm may be incompatible with Node 16; GPB will continue using its existing safe npm launcher for local builds.


## v0.1.12: Deterministic GitHub workflow bytes on Windows

- New bootstrap and guided publishing workflow previews are written with UTF-8 LF line endings on every platform. This eliminates a real Windows CRLF versus GitHub LF Git blob mismatch while preserving identical YAML semantics and approval gates.
- Already-approved v0.1.11 previews remain immutable; create a **fresh empty preview folder** if you need exact byte equality with the live GitHub workflow. Updating GPB never changes live GitHub files or authorizes package publication.
- Development verification: 125 tests passed on Linux. Native Windows owner acceptance on November 22, 2026: 125 tests run, 0 failures, 5 expected Windows-only skips. First-publication/consumer-installation testing is still pending.

## v0.1.11: Windows regression compatibility and lifecycle safety

- The v0.1.10 Windows regression run produced 12 errors and 2 skips. Bash-dependent tests now report explicit skips on native Windows rather than throwing `WinError 2`; Linux/Bash execution remains a separate required CI gate.
- The old npm 7.13.0 toolchain on Windows attempted to execute `prepack` despite `--ignore-scripts`. GPB now *blocks* packaging/install/publish lifecycle hook names in package.json before invoking local npm or generated CI installation/packing. Ordinary `test`, `lint`, and `build` scripts remain allowed; `pretest`/`posttest` hooks are blocked because the generated workflow explicitly invokes `npm test`. Review and approve the actual project test script before running any GitHub Actions workflow.
- GPB does not silently modify a package's scripts. Repositories relying on packaging lifecycle hooks must prepare their distributable files separately and remove those hooks from the reviewed packaging manifest before using GPB's guarded build.
- Older already-generated GitHub workflows are unchanged. Generate and independently review fresh workflow YAML to use the new lifecycle gate; this update does not authorize first publication.

## v0.1.10: Verify actual publish files and use a compatible Windows npm

- **Both newly generated publishing workflows** now run `npm pack --dry-run --json --ignore-scripts` on the exact GitHub checkout **before a package-write job**. The gate checks package identity, the package entry point and rejects unexpected `.github/` files, private environment/configuration files, Git metadata, `node_modules`, and key/credential-looking files. A failed gate blocks publication with `GPB_PACK_CONTENT_BLOCK`.
- This is based on a real private fixture finding: after workflows were added, an npm dry-run initially included `.github/workflows/` in the package. The fixture now sets an explicit `package.json` `files` allowlist for `src/index.js`; GitHub CI rechecked the final package successfully on `main` in run `44994162016`.
- **Windows npm launcher:** If an AppData/global npm shim is newer than the machine's Node.js, GPB prefers the `npm-cli.js` bundled alongside the active Node executable. This avoids the observed `TypeError: args.at is not a function` under Node 16.2 + incompatible global npm.
- **Existing GitHub workflows and saved v0.1.9 bootstrap plans do not update automatically.** To gain the new gate, generate a *fresh* v0.1.10 preview and explicitly review a new GitHub PR. Never overwrite old plans or treat them as publication approval.
- No npm package has been published during v0.1.10 development. The fixture's original invalid-confirmation test `44993003215` intentionally failed in `review`, with downstream registry and publishing jobs skipped. An actual first publication still requires distinct owner authorization.

### Recommended npm package allowlist

Use the `files` property in `package.json` to state precisely which library code should be released, for example:

```json
"files": ["src/index.js"]
```

npm always includes the package metadata; development workflows and tests need not ship with a library. Verify the preview with `npm pack --dry-run --json --ignore-scripts` **after** `.github/` files are present. This is a defensive file-list audit, not a complete dependency or secrets scanner.

## v0.1.9: Clearer prompts and offline first-publication preflight

**Purpose:** Avoid confusing a local folder with a GitHub `owner/repository` name, or a functional API contract with the saved bootstrap plan. No publication behavior was relaxed or added.

- **Main menu 1** accepts a local repository **folder path**, such as `C:\Example\GPB-Bootstrap-Test`. Do not enter `NathanVarner27/gpb-bootstrap-test` here.
- **Main menu 12** creates a **draft GitHub Release**, not a bootstrap workflow. For bootstrap, select **main menu 15**, then **submenu 12**.
- **Submenu 12** generates a new `gpb-bootstrap-plan.json` and `gpb-bootstrap-package.yml` locally. Supply an exact `owner/repo`, an existing functional API test contract, and an unused output directory outside the repository.
- **Submenu 13** audits an existing `gpb-bootstrap-plan.json`, and shows **compact** results and the workflow file path (rather than dumping the entire YAML). The command-line `bootstrap show` still prints all workflow text when needed.
- **Submenu 14** performs a more extensive **local-only** preflight. It verifies the reviewed plan against the current Git HEAD, clean working tree, package metadata, contract digest, generated workflow bytes, pinned actions, and restrictions. It does not run code, call GitHub, push, commit or publish.
- The command-line `bootstrap validate --plan PATH --check-remote` adds **explicitly requested read-only GitHub checks**. `EXISTS` blocks first-publication bootstrap. `NOT_LISTED`, HTTP 404, or `UNKNOWN` never authorizes publication.
- Optional PyYAML installation enables an extra syntax/job-graph parsing check. If absent, GPB reports that fact, and still verifies exact generator-produced bytes without installing packages.

Example (PowerShell, existing saved preview):

```powershell
python -m gpb bootstrap validate --plan "C:\Example\GPB-Output\bootstrap-fixture-preview-018\gpb-bootstrap-plan.json"
```

**Required local metadata:** Your local Git `origin` and `package.json` `repository` must both refer to the intended GitHub owner/repository. The remote GitHub repository may not yet exist for an offline preview; merely configuring `origin` never creates it.

## v0.1.8: Separately reviewed first publication and Node 24 Actions runtime

- The **normal publish workflow remains fail closed**: a complete authenticated version listing is mandatory, and an unknown result never authorizes publication. Live negative test [44767546057](https://github.com/NathanVarner27/gpb-release-test/actions/runs/44767546057) blocked already-published `0.1.0`; test/publish jobs were skipped.
- New **first-publication bootstrap preview** is a SEPARATE workflow `gpb-bootstrap-package.yml`. It never runs when you install GPB or create the preview. It uses exact repository/package/first-publication attestations, verifies project tests and declared CommonJS function behavior, refuses already-readable package listings or 401/403 errors, and reserves `packages:write` to the final publish job. A registry 404 is NOT proof of absence; the owner deliberately accepts that uncertainty only through this separately reviewed bootstrap path.
- **Do not bootstrap `@nathanvarner27/gpb-test-library@0.1.0`: it already exists.** Use a new approved repository with a genuinely new name and fully reviewed package. Publication requires later PR review/merge and manual GitHub workflow dispatch, none performed by GPB's bootstrap preview.
- Newly generated normal workflows and bootstrap workflows use SHA-pinned **actions/checkout v6.0.2** and **actions/setup-node v6.0.0** (Node 24 action runtime) while continuing to set **Node 22** for project/npm execution. Existing workflow YAML already in GitHub is **not automatically updated**.
- Doctor (main menu 13) reports GitHub Actions runtime separately from your computer's Node version and, when available, whether authenticated `gh` reports `read:packages`. It never returns tokens.

### Read-only bootstrap preview: numbered CLI

1. In main menu **1**, select a Git repository containing a new scoped npm package. In menu **15 → 9**, prepare a functional JSON contract against its exports.
2. Choose **15 → 12**, enter `owner/repo`, the API-contract path, and a **fresh output directory OUTSIDE the repository**. GPB generates exactly one workflow plus a hash-bound review plan.
3. Choose **15 → 13**, supplying `gpb-bootstrap-plan.json`, to see a compact audit (or **15 → 14** for offline preflight); do not copy to a live repository until review and package-ownership checks are completed.
4. A subsequent manual Git branch, draft PR, review, and approval are required before any GitHub workflow is installed. GPB does **not** offer a bootstrap-dispatch action.

Equivalent non-interactive preview (source remains untouched):

```powershell
Set-Location "C:\Example\GitHubPackageBuilder"
python -m gpb --repo "D:\PATH\TO\NEW_REPOSITORY" bootstrap preview `
  --owner-repo "owner/new-repository" `
  --api-test "C:\Example\GPB-Output\new-api-test.json" `
  --out "C:\Example\GPB-Output\bootstrap-preview-018"

python -m gpb bootstrap audit `
  --plan "C:\Example\GPB-Output\bootstrap-preview-018\gpb-bootstrap-plan.json"
```

**First publication is a deliberate exception**, not a workaround to failed authentication. Review scope and registry visibility through GitHub, enable the package's repository access, and confirm the name is not already owned before proceeding. The package registry's immutable version enforcement still applies.

## Guided Actions (main menu 15)

| Submenu | Function |
|---|---|
| 1 | Generate **two** safe publishing/verification workflows + hashed review plan (no commit/push) |
| 2 | Review exact YAML and warnings (read-only) |
| 3 | Prepare isolated Git review worktree (no commit) |
| 4 | Commit exactly generated workflow files locally |
| 5 | Push approved review branch, without merging |
| 6 | Explicitly dispatch installed GitHub workflow after version and permission gates |
| 7 | Inspect workflow runs and status (read-only) |
| 8 | Check separate AI engine readiness; no engine required |
| **9** | **Create an API test contract** in a new local JSON file (no project changes) |
| **10** | **Check whether the package version already exists** via `gh` (read-only) |
| **11** | **Audit generated workflow permissions**, triggers and pinned actions (read-only) |
| **12** | Generate a **separate review-only FIRST-PUBLICATION bootstrap** workflow; never publish automatically |
| **13** | Compact audit of a saved first-publication plan (read-only) |
| **14** | Offline validation of the saved plan, source hashes, clean Git tree and workflow safeguards |
| 0 | Return to main menu |

**Navigation:** GPB displays which submenu you're in; `0` goes back. After you select a repository with main menu 1, GPB remembers its path in a small local settings JSON file for the next session. No tokens or credentials are saved.

### Functional API contract: required for new Actions previews

Create one with **15 → 9**. Example answers for the `@nathanvarner27/gpb-test-library` sample:

```text
New API assertion JSON path: C:\Example\GPB-Output\gpb-api-test-015.json
Exported CommonJS function: add
JSON arguments: [2,3]
Expected JSON result: 5
```

The resulting file is *data only*, e.g.:

```json
{
  "schema": "gpb-functional-api-v1",
  "tests": [
    {"export": "add", "args": [2, 3], "expected": 5}
  ]
}
```

The preview embeds the approved assertions safely as encoded JSON. CI verifies that an **actual exported function** returns the expected result. It runs the assertion against the project in the read-only test job and against a separately installed npm package in the verification workflow. Bad results fail CI. The current contract supports synchronous **CommonJS** named function exports and JSON inputs/expected outputs; ES modules, async functions, custom class instances, and semantic API discovery are **not yet implemented**. User must supply meaningful test cases; GPB will not invent them.

For **15 → 1**, supply `NathanVarner27/gpb-release-test`, the JSON contract path above, and a new output folder (for example `C:\Example\GPB-Output\actions-preview-015`). Prior plan formats v1/v2/v3 cannot be reused for newly pinned v0.1.8 workflows; generate a new v4 plan. **Do not overwrite or reuse** the earlier `actions-preview-014` and `actions-worktree-014` folders.

### Duplicate version safeguards

- Submenu **10** checks the GitHub Packages API through authenticated `gh`. Results are `EXISTS`, `NOT_LISTED`, or `UNKNOWN`. A 404, missing permissions, or inaccessible private package returns **UNKNOWN**, never an assertion of absence.
- GPB refuses to trigger its generated publishing workflow when an already-published version is confirmed. It won't dispatch old legacy `publish-package.yml` through its guarded menu because that older workflow lacks the new gates.
- The **local** GitHub API version lookup uses the unscoped GitHub REST package identifier (`gpb-test-library`) while preserving the complete npm identifier (`@nathanvarner27/gpb-test-library`) for publication and `npm view`. You need `gh` authentication with `read:packages`; a 404 or other lookup error is **UNKNOWN**, never proof of availability.
- The **generated** publishing workflow queries the full visible npm registry version list **before any project tests**. It refuses any 404, 403, network/JSON error or empty list with `GPB_REGISTRY_UNVERIFIED`; known versions fail with `GPB_DUPLICATE_BLOCK`. Only a successful listing that omits the target version advances to tests. Local workflow dispatch also refuses `UNKNOWN`. It serializes concurrent publishing requests for the same package/version. The registry itself is the final protection against duplicate writes.
- Legacy local npm publishing (main menu 14) now refuses an existing version **or an inconclusive preflight**. The recommended route remains GitHub Actions with `GITHUB_TOKEN` (no local npm password).
- **Normal-publish limitation:** First-time publication with no existing registry listing remains blocked by the conservative NORMAL preflight. Use the separately reviewed bootstrap preview (menu 15 → 12), never bypass normal publish checks or treat E404 as proof of absence. For packages already visible to the authenticated token, to publish a new version, manually update `package.json`, test/commit/push the version, generate a **fresh** plan, review and merge a PR, then explicitly dispatch the new workflow. GPB does not silently bump versions or mutate source files.

### Permission checks

Generated YAML passes a targeted **fail-closed audit**: manual dispatch only; top-level `contents: read`; test job read-only; registry preflight `packages: read`; only publishing job receives `packages: write`; verify workflow read-only; no broad write permissions; supported Actions references pinned to full commit SHAs; required duplicate-version and functional API checks present. Workflows are reaudited before review-branch push. For a generated publish workflow, GPB also attempts to read and audit both live files in the remote default branch before dispatch.

**Important:** This is a GPB-specific structural policy check, not a comprehensive security review or arbitrary YAML linter. Review scripts and dependencies before any remote execution; GitHub Actions test jobs run repository code. Check GitHub's package visibility and permissions before publishing.

## Verified integration and v0.1.7 migration

The earlier v0.1.6 workflow was verified on the user's Windows machine: a private draft PR was reviewed and squash-merged, followed by successful GitHub Actions verification-only run `44468642331`. The published `@nathanvarner27/gpb-test-library@0.1.0` was installed from the registry and its `add(2,3)=5` contract passed. No second package version was published.

**v0.1.7 patch scope:** Harden the generated *publishing* workflow's duplicate check, which in v0.1.6 treated npm E404 as possible absence. A successful npm version-list query is now mandatory before testing or granting write access. All errors block. A missing package has no verified prior version list and cannot use normal publish flow yet.

**Existing repositories:** GPB intentionally does not overwrite already-installed workflows. To update the installed demo workflow, use `GPB_v0.1.8_Node24_Actions_Upgrade.zip`, which contains TWO replacement workflows with updated Node 24–based action pins. Review both in a new isolated worktree and draft PR; never overwrite `main` directly. Existing v0.1.7 duplicate protection is preserved.

**No automatic remote actions:** The GPB update ZIP changes only the local tool; the separate workflow replacement ZIP also does not push or publish. Do not invoke the live publishing workflow until the replacement is reviewed and merged, and you intentionally authorize a controlled negative test for already-published `0.1.0`.

## Command-line (noninteractive)

```powershell
py -3 -m gpb doctor
py -3 -m gpb --repo "C:\Example\GPB-Release-Test" actions version-check --owner-repo "NathanVarner27/gpb-release-test"
py -3 -m gpb --repo "C:\Example\GPB-Release-Test" actions preview --owner-repo "NathanVarner27/gpb-release-test" --api-test "C:\Example\GPB-Output\gpb-api-test-015.json" --out "C:\Example\GPB-Output\actions-preview-017"
py -3 -m gpb actions audit --plan "C:\Example\GPB-Output\actions-preview-015\gpb-actions-plan.json"
```

New `actions` previews require `--api-test`. Approval flags are still required for worktree creation/commit/push/dispatch. The `--repo` flag belongs before the `actions` subcommand.

## Limits / transparency

- The v0.1.7 registry preflight was verified live: run `44767546057` returned `GPB_DUPLICATE_BLOCK`, with `test` and `publish` skipped. The v0.1.6 verification-only workflow succeeded remotely in run `44468642331`. The v0.1.8 bootstrap is newly built and has **not** performed a live first publication.
- Registry permissions and versions can change between checks. A successful local preflight alone does not guarantee publication or guarantee protection from external concurrent publishing; registry-side checks remain essential.
- No built-in AI. The separate `gpb-ai-v1` adapter is optional and remains under user's configured engine directory.
- Other package formats (NuGet/Maven/Gradle/PyPI/OCI) and automatic AI-based library extraction remain future work.
- No packaged Windows EXE is included; this ZIP contains a Python CLI and Windows launchers.

See `docs/GITHUB_ACTIONS_GUIDE.md`, `docs/SAFETY_AND_LIMITATIONS.md`, and `TEST_REPORT.md` for more detail.
