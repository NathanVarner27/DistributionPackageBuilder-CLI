"""Guided GitHub Actions publishing: local preview -> isolated review -> guarded dispatch.

No token handling, automated merges, or unapproved remote mutations.
All shell commands use an argv list. Local planning does not contact GitHub.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .core import GPBError, call, validate_repo, strict_output_path, analyze
from .gitops import _assert_git_clean, _remote_matches
from .safety import functional_contract, permission_audit, package_version_status
from .package_audit import npm_pack_audit_js, npm_lifecycle_guard_js, reject_packaging_lifecycle_hooks

SCHEMA = 'gpb-actions-plan-v4'
PUBLISH_FILE = 'gpb-publish-package.yml'
VERIFY_FILE = 'gpb-verify-package.yml'
GENERATED = (PUBLISH_FILE, VERIFY_FILE)
WORKFLOW_DIR = '.github/workflows'
REGISTRY = 'https://npm.pkg.github.com'
# Verified upstream Node 24 action-runtime commits (checkout v6.0.2, setup-node v6.0.0).
CHECKOUT_SHA = 'de0fac2e4500dabe0009e67214ff5f5447ce83dd'
SETUP_NODE_SHA = '2028fbc5c25fe9cf00d9f06a71cc4710d4507903'


def _package(repo: Path, owner_repo: str) -> tuple[str, str]:
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', owner_repo):
        raise GPBError('Use GitHub owner/repository format.')
    if not _remote_matches(repo, owner_repo):
        raise GPBError('Selected repository origin does not match GitHub owner/repository.')
    assessment, files = analyze(repo)
    if assessment.blocked_files:
        raise GPBError('Possible secrets detected. Workflow generation blocked.')
    if 'npm' not in assessment.formats or Path('package.json') not in files:
        raise GPBError('GitHub Actions npm publishing needs a Git-tracked root package.json.')
    try:
        pkg = json.loads((repo / 'package.json').read_text(encoding='utf-8-sig'))
    except (OSError, ValueError) as e:
        raise GPBError('Invalid package.json.') from e
    reject_packaging_lifecycle_hooks(pkg)
    name, version = pkg.get('name'), pkg.get('version')
    if pkg.get('private') is True:
        raise GPBError('package.json private=true prohibits publishing.')
    if not isinstance(name, str) or not re.fullmatch(r'@[a-z0-9._-]+/[a-z0-9._-]+', name):
        raise GPBError('Publishing requires lowercase scoped npm package name.')
    if name.split('/')[0].lower() != '@' + owner_repo.split('/')[0].lower():
        raise GPBError('npm package scope does not match GitHub owner.')
    if not isinstance(version, str) or not re.fullmatch(r'\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?', version):
        raise GPBError('Invalid semantic package version.')
    pc = pkg.get('publishConfig')
    if not isinstance(pc, dict) or str(pc.get('registry', '')).rstrip('/') != REGISTRY:
        raise GPBError('Set publishConfig.registry to https://npm.pkg.github.com in package.json.')
    link = pkg.get('repository')
    if isinstance(link, dict):
        link = link.get('url', '')
    link = str(link or '').removesuffix('.git').rstrip('/')
    if link not in ('https://github.com/' + owner_repo, 'git+https://github.com/' + owner_repo,
                    'git@github.com:' + owner_repo, 'git+ssh://git@github.com/' + owner_repo):
        raise GPBError('package.json repository field must match GitHub origin.')
    return name, version


def render(name: str, version: str, contract: dict) -> dict[str, str]:
    """Deterministic manually triggered, permission-audited npm workflows.

    Functional expectations are JSON-only, embedded as base64 data, never evaluated as code.
    """
    from .safety import contract_b64, api_test_node_code, permission_audit, registry_preflight_node_code
    scope = name.split('/')[0]
    exact = f'{name}@{version}'
    payload = contract_b64(contract)
    local_js = api_test_node_code(name)
    # The checkout job uses require('./') instead of a registry package.
    local_js = local_js.replace(f"require('{name}')", "require('./')")
    installed_js = api_test_node_code(name)
    js_local_block = '\n'.join('          ' + line for line in local_js.splitlines())
    js_installed_block = '\n'.join('          ' + line for line in installed_js.splitlines())
    js_registry_block = '\n'.join('          ' + line for line in registry_preflight_node_code().splitlines())
    js_pack_block = '\n'.join('          ' + line for line in npm_pack_audit_js().splitlines())
    js_lifecycle_block = '\n'.join('          ' + line for line in npm_lifecycle_guard_js().splitlines())
    # Pin approved actions to immutable SHA, rather than trusting mutable version tags.
    checkout = 'actions/checkout@' + CHECKOUT_SHA
    setup = 'actions/setup-node@' + SETUP_NODE_SHA
    publish = '''name: GPB - Publish npm Package

on:
  workflow_dispatch:
    inputs:
      confirm_package:
        description: 'Enter exact package@version to authorize publication'
        required: true
        type: string

permissions:
  contents: read

concurrency:
  group: gpb-publish-${{ github.repository }}-__EXACT__
  cancel-in-progress: false

jobs:
  test:
    needs: check-version
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - name: Check exact package approval
        shell: bash
        env:
          GPB_APPROVED_PACKAGE: ${{ inputs.confirm_package }}
        run: test "$GPB_APPROVED_PACKAGE" = '__EXACT__'
      - name: Checkout repository
        uses: __CHECKOUT__
        with:
          persist-credentials: false
      - name: Set up Node.js
        uses: __SETUP__
        with:
          node-version: '22'
          registry-url: '__REGISTRY__'
          scope: '__SCOPE__'
      - name: Check pinned package identity
        shell: bash
        run: |
          node -e "const p=require('./package.json'); if(p.name!=='__NAME__' || p.version!=='__VERSION__' || p.private===true) process.exit(1)"
      - name: Reject npm packaging lifecycle hooks before invoking npm
        shell: bash
        run: |
          node - <<'GPB_LIFECYCLE_GUARD'
__LIFECYCLE_JS__
          GPB_LIFECYCLE_GUARD
      - name: Install dependencies without lifecycle scripts
        shell: bash
        run: |
          if [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; then
            npm ci --ignore-scripts --no-audit --no-fund
          else
            npm install --ignore-scripts --no-audit --no-fund
          fi
      - name: Run reviewed project tests
        run: npm test --if-present
      - name: Verify actual CommonJS API behavior
        shell: bash
        env:
          GPB_API_TEST_B64: '__CONTRACT__'
        run: |
          node - <<'GPB_API_TEST'
__LOCAL_JS__
          GPB_API_TEST
      - name: Check actual npm archive contents (no publishing)
        shell: bash
        run: |
          set -euo pipefail
          npm pack --dry-run --json --ignore-scripts > "$RUNNER_TEMP/gpb-pack-review.json"
          node - "$RUNNER_TEMP/gpb-pack-review.json" '__NAME__' '__VERSION__' <<'GPB_PACK_AUDIT'
__PACK_JS__
          GPB_PACK_AUDIT

  check-version:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: read
    steps:
      - name: Set up Node.js
        uses: __SETUP__
        with:
          node-version: '22'
          registry-url: '__REGISTRY__'
          scope: '__SCOPE__'
      - name: Require complete authenticated version listing (fail closed)
        shell: bash
        env:
          NODE_AUTH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          GPB_EXPECTED_VERSION: '__VERSION__'
        run: |
          set -euo pipefail
          if ! npm view '__NAME__' versions --json --registry '__REGISTRY__' > "$RUNNER_TEMP/gpb-versions.json" 2> "$RUNNER_TEMP/gpb-versions.stderr"; then
            echo '::error::GPB_REGISTRY_UNVERIFIED: registry refused the complete version listing; no publication authorized.'
            exit 1
          fi
          node - "$RUNNER_TEMP/gpb-versions.json" <<'GPB_CHECK_VERSION'
__REGISTRY_JS__
          GPB_CHECK_VERSION

  publish:
    needs: test
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
    steps:
      - name: Checkout approved repository
        uses: __CHECKOUT__
        with:
          persist-credentials: false
      - name: Set up Node.js
        uses: __SETUP__
        with:
          node-version: '22'
          registry-url: '__REGISTRY__'
          scope: '__SCOPE__'
      - name: Recheck pinned package identity
        shell: bash
        run: |
          node -e "const p=require('./package.json'); if(p.name!=='__NAME__' || p.version!=='__VERSION__' || p.private===true) process.exit(1)"
      - name: Publish package (no lifecycle scripts)
        run: npm publish --ignore-scripts
        env:
          NODE_AUTH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
'''
    verify = '''name: GPB - Verify npm Installation and API

on:
  workflow_dispatch:

permissions:
  contents: read
  packages: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Set up Node.js
        uses: __SETUP__
        with:
          node-version: '22'
          registry-url: '__REGISTRY__'
          scope: '__SCOPE__'
      - name: Install pinned package in a clean project
        shell: bash
        env:
          NODE_AUTH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          GPB_API_TEST_B64: '__CONTRACT__'
        run: |
          mkdir -p "$RUNNER_TEMP/gpb-consumer"
          cd "$RUNNER_TEMP/gpb-consumer"
          npm init -y
          npm install --ignore-scripts --no-audit --no-fund '__EXACT__'
          npm ls --depth=0 '__NAME__'
          node -e "const p=require('./node_modules/__NAME__/package.json'); if(p.name!=='__NAME__' || p.version!=='__VERSION__') process.exit(1)"
          node - <<'GPB_API_TEST'
__INSTALLED_JS__
          GPB_API_TEST
'''
    substitutions = {'__EXACT__': exact, '__NAME__': name, '__VERSION__': version, '__REGISTRY__': REGISTRY,
                     '__SCOPE__': scope, '__CONTRACT__': payload, '__CHECKOUT__': checkout, '__SETUP__': setup,
                     '__LOCAL_JS__': js_local_block, '__INSTALLED_JS__': js_installed_block, '__REGISTRY_JS__': js_registry_block,
                     '__PACK_JS__': js_pack_block, '__LIFECYCLE_JS__': js_lifecycle_block}
    for key, value in substitutions.items():
        publish = publish.replace(key, value)
        verify = verify.replace(key, value)
    files = {PUBLISH_FILE: publish, VERIFY_FILE: verify}
    permission_audit(files)
    return files


def _head(repo: Path) -> str:
    r = call(['git', '-C', str(repo), 'rev-parse', 'HEAD'])
    if r.returncode or not re.fullmatch(r'[0-9a-f]{40,64}', r.stdout.strip()):
        raise GPBError('Cannot read Git HEAD.')
    return r.stdout.strip()


def preview_actions(repo: str | Path, owner_repo: str, output: str | Path, api_test: str | Path | None = None) -> dict:
    root = validate_repo(repo)
    _assert_git_clean(root)
    name, version = _package(root, owner_repo)
    dest = strict_output_path(root, output)
    if root.is_relative_to(dest):
        raise GPBError('Output cannot contain source repository.')
    if not api_test:
        raise GPBError('Functional API test contract required. Create one using Guided Actions menu 9. '
                       'It must verify an actual exported CommonJS function.')
    api_contract = functional_contract(api_test)
    contract_path = Path(api_test).expanduser().resolve(strict=True)
    paths = render(name, version, api_contract)
    audit = permission_audit(paths)
    for filename in GENERATED:
        if (root / WORKFLOW_DIR / filename).exists():
            raise GPBError(f'Workflow already exists in repository: {filename}; refusing overwrite.')
    plan_path = dest / 'gpb-actions-plan.json'
    folder = dest / 'workflows'
    if plan_path.exists() or folder.exists():
        raise GPBError('Preview files already exist; choose a new empty output directory.')
    folder.mkdir()
    try:
        for filename, content in paths.items():
            (folder / filename).write_bytes(content.encode('utf-8'))  # Deterministic LF bytes
        plan = {
            'schema': SCHEMA, 'status': 'PREVIEW_ONLY', 'created_utc': datetime.now(timezone.utc).isoformat(),
            'repository': str(root), 'github_repository': owner_repo, 'head_sha': _head(root),
            'package': name, 'version': version,
            'api_test_path': str(contract_path),
            'api_test_sha256': hashlib.sha256(contract_path.read_bytes()).hexdigest(),
            'permission_audit': audit,
            'package_json_sha256': hashlib.sha256((root/'package.json').read_bytes()).hexdigest(),
            'files': {n: hashlib.sha256(t.encode('utf-8')).hexdigest() for n, t in paths.items()},
            'workflows': [f'{WORKFLOW_DIR}/{n}' for n in GENERATED],
            'warnings': [
                'Publish is a live, immutable-version operation. A successful workflow run cannot undo a published version.',
                'Generated workflows do not run on push; the publish workflow requires the exact package@version input.',
                'Review repository scripts and dependencies before manually approving CI execution.',
                'Publishing requires a pushed commit on the default branch and package write permission.',
                'Functional API assertions are limited to declared synchronous CommonJS exports.',
                'Do not dispatch a publish workflow for an already published version.',
                'Normal publish remains blocked without a complete version listing. For a first publication, generate a separate owner-reviewed bootstrap workflow.'
            ]}
        plan_path.write_bytes((json.dumps(plan, indent=2) + '\n').encode('utf-8'))
    except BaseException:
        for n in GENERATED:
            (folder / n).unlink(missing_ok=True)
        folder.rmdir()
        plan_path.unlink(missing_ok=True)
        raise
    return {'status': 'PREVIEW_READY_NOT_INSTALLED', 'plan': str(plan_path),
            'workflows': [str(folder / n) for n in GENERATED],
            'package': name, 'version': version, 'repository': owner_repo,
            'next': 'Review workflow files, then prepare an isolated worktree; no Git changes occurred.'}


def _validated_plan(plan_path: str | Path) -> tuple[dict, Path]:
    p = Path(plan_path).expanduser().resolve(strict=True)
    if not p.is_file() or p.stat().st_size > 128_000:
        raise GPBError('Invalid or oversized workflow plan.')
    try:
        data = json.loads(p.read_text(encoding='utf-8'))
    except (ValueError, OSError) as e:
        raise GPBError('Invalid workflow plan JSON.') from e
    if not isinstance(data, dict) or data.get('schema') != SCHEMA:
        raise GPBError('Unsupported workflow plan.')
    try:
        repo = validate_repo(data['repository'])
        name, version = _package(repo, data['github_repository'])
        if data['package'] != name or data['version'] != version:
            raise GPBError('Package identity changed; generate a fresh preview.')
        if data['package_json_sha256'] != hashlib.sha256((repo/'package.json').read_bytes()).hexdigest():
            raise GPBError('package.json changed; generate a fresh preview.')
        if data['head_sha'] != _head(repo):
            raise GPBError('Git HEAD changed; generate a fresh preview.')
        contract_path = Path(data['api_test_path']).expanduser().resolve(strict=True)
        api_contract = functional_contract(contract_path)
        if hashlib.sha256(contract_path.read_bytes()).hexdigest() != data['api_test_sha256']:
            raise GPBError('Functional API test contract changed; generate a fresh preview.')
        paths = render(name, version, api_contract)
        audit = permission_audit(paths)
        if data.get('permission_audit') != audit:
            raise GPBError('Saved workflow permissions differ from audited output.')
        if data['files'] != {n: hashlib.sha256(content.encode()).hexdigest() for n, content in paths.items()}:
            raise GPBError('Workflow plan hashes do not match generated content.')
        for filename, content in paths.items():
            file = p.parent / 'workflows' / filename
            if not file.is_file() or file.is_symlink() or file.read_text(encoding='utf-8') != content:
                raise GPBError('Workflow preview was modified; regenerate it.')
    except (KeyError, TypeError, AttributeError) as e:
        raise GPBError('Malformed workflow plan.') from e
    return data, p


def show_actions_preview(plan_path: str | Path) -> dict:
    """Revalidate source and generated bytes before showing the exact proposed content."""
    data, _ = _validated_plan(plan_path)
    return {'status': 'PREVIEW_ONLY', 'package':data['package'], 'version':data['version'],
            'repository':data['github_repository'], 'workflows':render(data['package'],data['version'],
                functional_contract(data['api_test_path'])), 'permission_audit':data['permission_audit'],
            'warnings':data['warnings'], 'note':'Read-only display; no repository changes or remote calls.'}


def prepare_actions_worktree(plan_path: str | Path, target: str | Path, branch: str | None = None) -> dict:
    data, _ = _validated_plan(plan_path)
    root = validate_repo(data['repository'])
    _assert_git_clean(root)
    dest = Path(target).expanduser().resolve()
    if dest == root or dest.is_relative_to(root) or root.is_relative_to(dest):
        raise GPBError('Review worktree must be outside source repository.')
    if dest.exists():
        raise GPBError('Review worktree already exists; refusing overwrite.')
    branch = branch or ('gpb/actions-' + datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S'))
    if not re.fullmatch(r'gpb/actions-[A-Za-z0-9._-]{3,60}', branch) or '..' in branch:
        raise GPBError('Branch must start with gpb/actions- and use safe characters.')
    for filename in GENERATED:
        if (root / WORKFLOW_DIR / filename).exists():
            raise GPBError('A generated workflow already exists in selected repository.')
    dest.parent.mkdir(parents=True, exist_ok=True)
    r = call(['git', '-C', str(root), 'worktree', 'add', '-b', branch, str(dest), 'HEAD'], timeout=75)
    if r.returncode:
        raise GPBError('Could not create isolated worktree: ' + r.stderr[-800:])
    paths = render(data['package'], data['version'], functional_contract(data['api_test_path']))
    folder = dest / WORKFLOW_DIR
    folder.mkdir(parents=True, exist_ok=True)
    for filename in GENERATED:
        if (folder / filename).exists():
            raise GPBError('Generated workflow already exists in review worktree; refusing overwrite.')
    for filename, content in paths.items():
        (folder/filename).write_bytes(content.encode('utf-8'))  # Deterministic LF bytes
    return {'status': 'WORKTREE_PREPARED_NOT_COMMITTED', 'worktree': str(dest), 'branch': branch,
            'proposal_files': [f'{WORKFLOW_DIR}/{n}' for n in GENERATED],
            'original_branch_unchanged': True, 'pushed': False,
            'next': 'Review generated files, commit allowlisted files, then push and open a PR for review.'}


def commit_actions_worktree(worktree: str | Path, plan_path: str | Path, message: str = 'ci: add GPB guided package workflows') -> dict:
    data, _ = _validated_plan(plan_path)
    target = validate_repo(worktree)
    if not 0 < len(message.strip()) <= 160:
        raise GPBError('Commit message must be 1–160 characters.')
    current_branch = call(['git', '-C', str(target), 'branch', '--show-current'])
    if current_branch.returncode or not current_branch.stdout.strip().startswith('gpb/actions-'):
        raise GPBError('Only a dedicated gpb/actions-* worktree can be committed.')
    parent_sha = call(['git', '-C', str(target), 'rev-parse', 'HEAD'])
    if parent_sha.returncode or parent_sha.stdout.strip() != data['head_sha']:
        raise GPBError('Review worktree changed since preview; regenerate plan.')
    allowed = {f'{WORKFLOW_DIR}/{n}' for n in GENERATED}
    status = call(['git', '-C', str(target), 'status', '--porcelain', '--untracked-files=all'])
    if status.returncode:
        raise GPBError('Unable to inspect Git status.')
    changed = {line[3:].replace('\\', '/') for line in status.stdout.splitlines() if len(line) > 3}
    if changed != allowed:
        raise GPBError('Unexpected changes in worktree; only generated workflow files can be committed.')
    if any(not line.startswith('?? ') for line in status.stdout.splitlines()):
        raise GPBError('Generated workflows must be new untracked files; refusing changes to existing content.')
    paths = render(data['package'], data['version'], functional_contract(data['api_test_path']))
    for filename, content in paths.items():
        file = target / WORKFLOW_DIR / filename
        if file.is_symlink() or not file.is_file() or file.read_text(encoding='utf-8') != content:
            raise GPBError('Worktree workflow content differs from approved preview.')
    added = call(['git', '-C', str(target), 'add', '--', *sorted(allowed)])
    if added.returncode:
        raise GPBError('Unable to stage generated workflows: ' + added.stderr[-500:])
    cached = call(['git', '-C', str(target), 'diff', '--cached', '--name-only'])
    if cached.returncode or set(cached.stdout.splitlines()) != allowed:
        raise GPBError('Unexpected Git staging changes; review worktree manually.')
    c = call(['git', '-C', str(target), 'commit', '-m', message], timeout=75)
    if c.returncode:
        raise GPBError('Git commit failed: ' + c.stderr[-700:])
    return {'status': 'ACTIONS_COMMITTED_LOCAL_ONLY', 'worktree': str(target),
            'commit': _head(target), 'branch': current_branch.stdout.strip(),
            'pushed': False, 'merged': False, 'published': False,
            'next': 'Push review branch and merge to default branch after review, then run workflow manually.'}


def push_actions_review(worktree: str | Path, owner_repo: str, confirm_branch: str) -> dict:
    from .distribution_safety import require_release_gate
    require_release_gate()
    target = validate_repo(worktree)
    _assert_git_clean(target)
    if not _remote_matches(target, owner_repo):
        raise GPBError('GitHub owner/repository does not match worktree origin.')
    branch = call(['git', '-C', str(target), 'branch', '--show-current'])
    name = branch.stdout.strip()
    if not name.startswith('gpb/actions-') or name != confirm_branch:
        raise GPBError('Exact dedicated review-branch confirmation mismatch.')
    files = call(['git', '-C', str(target), 'show', '--pretty=format:', '--name-only', 'HEAD'])
    allowed = {f'{WORKFLOW_DIR}/{n}' for n in GENERATED}
    if files.returncode or set(filter(None, files.stdout.splitlines())) != allowed:
        raise GPBError('Review commit must contain only generated GitHub Actions files.')
    # Check the exact committed workflow bytes as well as the changed file allowlist.
    installed = {n: (target / WORKFLOW_DIR / n).read_text(encoding='utf-8') for n in GENERATED}
    permission_audit(installed)
    push = call(['git', '-C', str(target), 'push', '-u', 'origin', name], timeout=100)
    if push.returncode:
        raise GPBError('Unable to push review branch: ' + push.stderr[-800:])
    # Opening PR is a separate explicit step; never auto-merge or push main.
    return {'status': 'REVIEW_BRANCH_PUSHED', 'branch': name, 'repository': owner_repo,
            'pull_request_created': False, 'main_modified': False,
            'next': 'Open a pull request for the branch in GitHub. Merge only after review.'}


def _remote_default(repo: Path, owner_repo: str) -> str:
    result = call(['gh', 'repo', 'view', owner_repo, '--json', 'defaultBranchRef', '--jq', '.defaultBranchRef.name'], timeout=40)
    if result.returncode or not re.fullmatch(r'[A-Za-z0-9._/-]+', result.stdout.strip()):
        raise GPBError('Cannot determine remote default branch with GitHub CLI: ' + result.stderr[-400:])
    return result.stdout.strip()


def _remote_head(repo: Path, owner_repo: str, branch: str) -> str:
    r = call(['gh', 'api', f'repos/{owner_repo}/commits/{branch}', '--jq', '.sha'], timeout=40)
    if r.returncode or not re.fullmatch(r'[a-f0-9]{40,64}', r.stdout.strip()):
        raise GPBError('Cannot verify remote branch SHA: ' + r.stderr[-450:])
    return r.stdout.strip()




def _remote_workflow_contents(owner_repo: str, filename: str) -> str:
    """Read workflow as plain YAML, including GitHub's occasional base64 JSON reply."""
    url = f'repos/{owner_repo}/contents/.github/workflows/{filename}'
    result = call(['gh', 'api', url, '-H', 'Accept: application/vnd.github.raw+json'], timeout=40)
    if result.returncode:
        raise GPBError('Cannot inspect remote workflow; no dispatch permission is granted.')
    content = result.stdout
    if content.lstrip().startswith('{'):
        try:
            data = json.loads(content)
            if not isinstance(data, dict) or data.get('encoding') != 'base64':
                raise ValueError('Unexpected GitHub file API response')
            content = base64.b64decode(data['content'], validate=False).decode('utf-8')
        except (ValueError, UnicodeError, KeyError, TypeError) as exc:
            raise GPBError('Cannot verify remote workflow contents.') from exc
    if len(content.encode('utf-8')) > 60_000:
        raise GPBError('Remote workflow is too large to audit.')
    return content


def trigger_workflow(repo: str | Path, owner_repo: str, workflow: str,
                     confirm_name_version: str, *, approve: bool = False) -> dict:
    """Explicit dispatch. Return only DISPATCHED; a separate status check confirms success."""
    from .distribution_safety import require_release_gate
    require_release_gate()
    if not approve:
        raise GPBError('Remote workflow trigger requires explicit approval.')
    root = validate_repo(repo)
    _assert_git_clean(root)
    name, version = _package(root, owner_repo)
    expected = f'{name}@{version}'
    if confirm_name_version != expected:
        raise GPBError('Exact package@version confirmation mismatch.')
    allowed = {PUBLISH_FILE, VERIFY_FILE, 'publish-package.yml', 'verify-package.yml'}
    if workflow not in allowed:
        raise GPBError('Only supported publishing and installation verification workflows may be triggered.')
    if workflow == 'publish-package.yml':
        raise GPBError('Legacy publishing workflow lacks GPB duplicate-version audit; dispatch manually after review.')
    if workflow == PUBLISH_FILE:
        check = package_version_status(owner_repo, name, version)
        if check['status'] == 'EXISTS':
            raise GPBError('GPB_DUPLICATE_BLOCK: version already published. Increment package.json version before regenerating workflows.')
        if check['status'] != 'NOT_LISTED':
            raise GPBError('GPB_REGISTRY_UNVERIFIED: cannot confirm that the package version is not listed. '
                           'Fix package read access before requesting publication.')
        # The remote workflow independently repeats a strict authenticated listing and
        # refuses all errors, including ambiguous 404s, before obtaining write permissions.
    branch = _remote_default(root, owner_repo)
    if _remote_head(root, owner_repo, branch) != _head(root):
        raise GPBError('Local checkout does not match remote default branch; pull/inspect changes before dispatch.')
    if workflow == PUBLISH_FILE:
        publish_text = _remote_workflow_contents(owner_repo, PUBLISH_FILE)
        verify_text = _remote_workflow_contents(owner_repo, VERIFY_FILE)
        permission_audit({PUBLISH_FILE: publish_text, VERIFY_FILE: verify_text})
        if f"'{expected}'" not in publish_text or f"'{expected}'" not in verify_text:
            raise GPBError('Remote package/version does not match the approved repository package.')
    check = call(['gh', 'workflow', 'view', workflow, '--repo', owner_repo], timeout=40)
    if check.returncode:
        raise GPBError('Workflow is not installed on GitHub default branch: ' + check.stderr[-500:])
    cmd = ['gh', 'workflow', 'run', workflow, '--repo', owner_repo, '--ref', branch]
    if workflow == PUBLISH_FILE:
        cmd += ['-f', f'confirm_package={expected}']
    result = call(cmd, timeout=70)
    if result.returncode:
        raise GPBError('Workflow dispatch failed: ' + result.stderr[-800:])
    return {'status': 'WORKFLOW_DISPATCHED_UNVERIFIED', 'workflow': workflow,
            'repository': owner_repo, 'ref': branch, 'package': expected,
            'output': result.stdout.strip()[-1000:], 'published': 'UNKNOWN',
            'next': 'Read the workflow run status and review its publish/install steps.'}


def workflow_status(repo: str | Path, owner_repo: str, workflow: str, *, run_id: int | None = None) -> dict:
    root = validate_repo(repo)
    if not _remote_matches(root, owner_repo):
        raise GPBError('GitHub repository mismatch.')
    if workflow not in {PUBLISH_FILE, VERIFY_FILE, 'publish-package.yml', 'verify-package.yml'}:
        raise GPBError('Unsupported workflow filename.')
    if run_id is not None:
        if not 0 < int(run_id) < 10**16:
            raise GPBError('Invalid run ID.')
        args = ['gh','run','view',str(run_id),'--repo',owner_repo,
                '--json','databaseId,status,conclusion,url,jobs']
    else:
        args = ['gh','run','list','--repo',owner_repo,'--workflow',workflow,
                '--limit','5','--json','databaseId,status,conclusion,url,createdAt,headSha']
    result = call(args, timeout=60)
    if result.returncode:
        raise GPBError('Unable to retrieve workflow status: ' + result.stderr[-700:])
    try:
        runs = json.loads(result.stdout)
    except ValueError as e:
        raise GPBError('GitHub CLI returned invalid workflow status JSON.') from e
    return {'status': 'GITHUB_RUN_STATUS', 'workflow':workflow, 'repository': owner_repo,
            'run': runs, 'note':'A success conclusion verifies the workflow run, not independent API compatibility.'}
