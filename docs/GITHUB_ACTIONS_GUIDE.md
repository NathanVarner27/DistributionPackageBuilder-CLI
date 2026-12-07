> **v0.1.11 update:** Native Windows cannot execute POSIX-only test fixtures without Bash; those tests now explicitly skip on Windows and must be covered by Linux CI. Local npm builds and freshly generated workflows block packaging/installation lifecycle hooks before invoking npm. Existing GitHub workflows are not modified and publication still requires separate approval.

> **v0.1.10 update:** Newly generated normal/bootstrap workflows now include a read-only `npm pack --dry-run --json --ignore-scripts` file-list gate. It rejects GitHub workflows and secret-looking files in the package archive before publishing jobs can start. Existing live workflows are unchanged; create a new reviewed plan to add the protection. Live first publication remains separately gated.

# GPB v0.1.8 — Guided GitHub Actions and Safety Gates

> **v0.1.8 update:** A separate human-approved first-publication bootstrap preview is now available in Guided Actions menu **12/13**, with documentation in `docs/BOOTSTRAP_GUIDE.md`. Normal publication remains fail closed. SHA-pinned Node 24–based GitHub Actions are used only for newly generated workflows (Actions plan v4). The previous live duplicate-block test succeeded (run `44767546057`). Existing GitHub workflow files are not automatically upgraded.

The numbered workflow remains: **preview → show/audit → isolated worktree → local commit → push review branch → human PR review/merge → explicit dispatch → inspect run**. None of these are automatic; GitHub publishing only happens inside the explicitly dispatched workflow after all checks succeed.

## Added prerequisites

A v0.1.7 **functional API test contract** must be created or provided, with schema `gpb-functional-api-v1`, 1–12 assertions, and export names/JSON arguments/expected JSON values. Use submenu `15 → 9`; see `README.md` for example. It is stored outside the repository and embedded in generated workflows as non-executable base64 JSON data. GPB supports synchronous named CommonJS function exports; not arbitrary code execution via the contract.

## Security boundaries

1. Local preview is offline and never asserts a version is absent. Its plan binds Git HEAD, package.json, contract JSON, exact workflow hashes and permission audit. Old v1/v2/v3 workflow plans are not accepted for new generation; v0.1.8 uses `gpb-actions-plan-v4`.
2. Workflow auditor rejects auto-publishing triggers, broad token permissions, missing gates and unpinned action references. `packages:write` is limited to the publishing job; test and preflight jobs cannot write packages.
3. Package duplicate status is read through `gh api` using the unscoped REST identifier (for example `gpb-test-library`), while npm commands use the full `@scope/name`. `EXISTS` and `UNKNOWN` both block generated publishing dispatch. `NOT_LISTED` remains advisory. The generated preflight queries `npm view @scope/name versions --json` with the workflow token, requires a successful, nonempty, parseable listing, then blocks a matching version. Every HTTP/registry error (including 404) fails closed; missing package bootstrap is not currently supported. A concurrency key serializes same-version dispatches. Registry policy remains authoritative.
4. Test job runs project tests and approved CommonJS API assertions **without package-write permission**. Read-only independent verification installs the published version into a new temporary project and executes the same expected function outputs.
5. Before remote generated publish dispatch, GPB reads and audits the live workflow YAML, confirms the expected package/version, and verifies the remote default branch matches local HEAD. Legacy user-written publishing files are not automatically trusted for dispatch.
6. Only two explicitly generated YAML files are staged in the isolated worktree; a separate `PUSH REVIEW` approval can push a review branch. GPB never auto-opens/merges a PR, overwrites existing workflows, upgrades Node, downloads an AI engine, or stores credentials.

## Safe test on your machine

For new repositories, use fresh preview/worktree locations; v0.1.7 refuses overwrites. For existing demo files already merged in PR #1, use the separately packaged one-file workflow upgrade in a new isolated worktree. Choose repo `C:\Example\GPB-Release-Test`; make a JSON contract with exported function `add`, args `[2,3]`, expected `5`. In menu 15 run `9`, `10`, `1`, `2`, `11`, `3`, `4`. **Review before any push or dispatch.** Version `@nathanvarner27/gpb-test-library@0.1.0` has already been published, and should not be triggered again.

## Why there are two duplicate checks

Local status queries can be `UNKNOWN` because GitHub package API visibility depends on authentication and access to private packages. Server-side `npm view` within GitHub Actions has a workflow-scoped `GITHUB_TOKEN`. That second check refuses an existing version and errors unless the requested version is absent according to the registry response. First-time package publication remains blocked in the NORMAL workflow without a positive version-listing response. The separate v0.1.8 owner-reviewed bootstrap preview generates a higher-risk workflow requiring three exact human confirmations; see `BOOTSTRAP_GUIDE.md`. The final publish operation itself is constrained by registry immutability. No single preflight eliminates race conditions or permission issues.

## Scope limits

The auditor validates GPB's generated workflow policy and pinned actions, **not arbitrary third-party workflow syntax**. A malicious dependency or npm test script is still possible: human review is required. The earlier v0.1.6 *verify-only* workflow passed remotely (run 44468642331). The v0.1.7 **publishing preflight** passed its live duplicate-version negative test (run 44767546057): the publish job was skipped. Bootstrap is not yet live-tested.
