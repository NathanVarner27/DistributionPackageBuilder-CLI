"""Separate, review-only first-publication workflow generator.

Initial publishing necessarily differs from the normal fail-closed registry-listing
workflow. A registry 404 is NEVER interpreted as proof of nonexistence. The
bootstrap workflow requires explicit human attestation and remains offline
until its author separately reviews, commits, merges and dispatches it.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .actions import CHECKOUT_SHA, SETUP_NODE_SHA, REGISTRY, _package, _head
from .core import GPBError, validate_repo, strict_output_path
from .gitops import _assert_git_clean
from .safety import functional_contract, contract_b64, api_test_node_code
from .package_audit import npm_pack_audit_js, npm_lifecycle_guard_js

SCHEMA = 'gpb-bootstrap-plan-v1'
BOOTSTRAP_FILE = 'gpb-bootstrap-package.yml'
MANUAL_ATTESTATION = 'I_ACCEPT_FIRST_PUBLICATION_RISK'


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _workflow(name: str, version: str, owner_repo: str, contract: dict) -> str:
    """Build a single manually triggered bootstrap workflow; no external access."""
    exact = f'{name}@{version}'
    scope = name.split('/')[0]
    js = api_test_node_code(name).replace(f"require('{name}')", "require('./')")
    test_js = '\n'.join('          ' + x for x in js.splitlines())
    pack_js = '\n'.join('          ' + x for x in npm_pack_audit_js().splitlines())
    lifecycle_js = '\n'.join('          ' + x for x in npm_lifecycle_guard_js().splitlines())
    # No workflow-level write grants. Neither inspect nor test has packages:write.
    template = '''name: GPB - First Package Bootstrap (OWNER APPROVAL REQUIRED)

on:
  workflow_dispatch:
    inputs:
      confirm_package:
        description: 'Type the exact package@version to publish for the FIRST time'
        required: true
        type: string
      confirm_repository:
        description: 'Type the exact GitHub owner/repository'
        required: true
        type: string
      confirm_bootstrap:
        description: 'Type I_ACCEPT_FIRST_PUBLICATION_RISK to acknowledge irreversible publication and unknown registry visibility'
        required: true
        type: string

permissions:
  contents: read

concurrency:
  group: gpb-bootstrap-${{ github.repository }}-__EXACT__
  cancel-in-progress: false

jobs:
  review:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - name: Require exact independent owner attestations on default branch
        shell: bash
        env:
          GPB_CONFIRM_PACKAGE: ${{ inputs.confirm_package }}
          GPB_CONFIRM_REPOSITORY: ${{ inputs.confirm_repository }}
          GPB_CONFIRM_BOOTSTRAP: ${{ inputs.confirm_bootstrap }}
          GPB_DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}
        run: |
          set -euo pipefail
          test "$GITHUB_REPOSITORY" = '__REPOSITORY__'
          test "$GITHUB_REF" = "refs/heads/$GPB_DEFAULT_BRANCH"
          test "$GPB_CONFIRM_REPOSITORY" = '__REPOSITORY__'
          test "$GPB_CONFIRM_PACKAGE" = '__EXACT__'
          test "$GPB_CONFIRM_BOOTSTRAP" = 'I_ACCEPT_FIRST_PUBLICATION_RISK'
      - name: Checkout reviewed repository
        uses: __CHECKOUT__
        with:
          persist-credentials: false
      - name: Set up Node.js (Node 24 action runtime)
        uses: __SETUP__
        with:
          node-version: '22'
          registry-url: '__REGISTRY__'
          scope: '__SCOPE__'
      - name: Confirm exact package metadata
        shell: bash
        run: |
          node -e "const p=require('./package.json'); if(p.name!=='__NAME__' || p.version!=='__VERSION__' || p.private===true || p.publishConfig?.registry!=='__REGISTRY__') process.exit(1)"
      - name: Reject npm packaging lifecycle hooks before invoking npm
        shell: bash
        run: |
          node - <<'GPB_LIFECYCLE_GUARD'
__LIFECYCLE_JS__
          GPB_LIFECYCLE_GUARD
      - name: Install reviewed dependencies without lifecycle scripts
        shell: bash
        run: |
          set -euo pipefail
          if [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; then
            npm ci --ignore-scripts --no-audit --no-fund
          else
            npm install --ignore-scripts --no-audit --no-fund
          fi
      - name: Run reviewed tests
        run: npm test --if-present
      - name: Check actual CommonJS API behavior
        shell: bash
        env:
          GPB_API_TEST_B64: '__CONTRACT__'
        run: |
          node - <<'GPB_BOOTSTRAP_API_TEST'
__TEST_JS__
          GPB_BOOTSTRAP_API_TEST
      - name: Check actual npm archive contents (no publishing)
        shell: bash
        run: |
          set -euo pipefail
          npm pack --dry-run --json --ignore-scripts > "$RUNNER_TEMP/gpb-pack-review.json"
          node - "$RUNNER_TEMP/gpb-pack-review.json" '__NAME__' '__VERSION__' <<'GPB_PACK_AUDIT'
__PACK_JS__
          GPB_PACK_AUDIT

  inspect-registry:
    needs: review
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
      - name: Reject known existing packages; unknown requires owner's explicit override
        shell: bash
        env:
          NODE_AUTH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          set -euo pipefail
          if npm view '__NAME__' versions --json --registry '__REGISTRY__' > "$RUNNER_TEMP/gpb-bootstrap-list.json" 2> "$RUNNER_TEMP/gpb-bootstrap-error.txt"; then
            echo '::error::GPB_BOOTSTRAP_EXISTING_PACKAGE: a version listing exists. Use the normal publishing workflow instead.'
            exit 1
          fi
          if grep -qE 'E401|E403|401 Unauthorized|403 Forbidden' "$RUNNER_TEMP/gpb-bootstrap-error.txt"; then
            echo '::error::GPB_BOOTSTRAP_AUTH_FAILURE: authorization denied; publication blocked.'
            exit 1
          fi
          if ! grep -qE 'E404|404 Not Found' "$RUNNER_TEMP/gpb-bootstrap-error.txt"; then
            echo '::error::GPB_BOOTSTRAP_UNEXPECTED_REGISTRY_ERROR: publication blocked.'
            exit 1
          fi
          echo '::warning::GPB_BOOTSTRAP_UNVERIFIED: 404 is NOT proof of package absence. Continuing ONLY because the owner explicitly attested to first publication and reviewed this bootstrap workflow.'

  publish:
    needs: inspect-registry
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
    steps:
      - name: Checkout explicitly approved repository
        uses: __CHECKOUT__
        with:
          persist-credentials: false
      - name: Set up Node.js
        uses: __SETUP__
        with:
          node-version: '22'
          registry-url: '__REGISTRY__'
          scope: '__SCOPE__'
      - name: Recheck exact package identity
        shell: bash
        run: |
          node -e "const p=require('./package.json'); if(p.name!=='__NAME__' || p.version!=='__VERSION__' || p.private===true) process.exit(1)"
      - name: Publish owner-approved first version (no lifecycle scripts)
        run: npm publish --ignore-scripts
        env:
          NODE_AUTH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
'''
    replace = {
        '__REPOSITORY__':owner_repo, '__EXACT__':exact, '__NAME__':name,
        '__VERSION__':version, '__REGISTRY__':REGISTRY, '__SCOPE__':scope,
        '__CHECKOUT__':'actions/checkout@'+CHECKOUT_SHA,
        '__SETUP__':'actions/setup-node@'+SETUP_NODE_SHA,
        '__CONTRACT__':contract_b64(contract), '__TEST_JS__':test_js,
        '__PACK_JS__':pack_js, '__LIFECYCLE_JS__':lifecycle_js,
    }
    for k, v in replace.items():
        template=template.replace(k,v)
    bootstrap_audit(template)
    return template


def bootstrap_audit(yaml: str) -> dict:
    """Narrow policy audit of the exact GPB bootstrap template; not a generic scanner."""
    if not isinstance(yaml,str) or len(yaml)>60000:
        raise GPBError('Invalid bootstrap workflow size.')
    required = [
        'on:\n  workflow_dispatch:', 'confirm_package:', 'confirm_repository:',
        'confirm_bootstrap:', MANUAL_ATTESTATION, 'GPB_BOOTSTRAP_UNVERIFIED',
        'GPB_BOOTSTRAP_EXISTING_PACKAGE', 'GPB_BOOTSTRAP_AUTH_FAILURE',
        'GPB_BOOTSTRAP_UNEXPECTED_REGISTRY_ERROR', 'npm publish --ignore-scripts',
        'GPB_API_TEST_B64', 'assert.deepStrictEqual', 'persist-credentials: false',
        'npm pack --dry-run --json --ignore-scripts', 'GPB_PACK_CONTENT_BLOCK',
        'GPB_LIFECYCLE_BLOCK', 'GPB_LIFECYCLE_GUARD',
        'test "$GITHUB_REF" = "refs/heads/$GPB_DEFAULT_BRANCH"',
        '  inspect-registry:\n    needs: review', '  publish:\n    needs: inspect-registry',
    ]
    for x in required:
        if x not in yaml:
            raise GPBError('Bootstrap workflow missing mandatory gate: '+x)
    if not re.search(r'(?m)^permissions:\s*\n  contents: read', yaml):
        raise GPBError('Bootstrap permissions must default to read-only.')
    if len(re.findall(r'(?m)^\s*packages: write\s*$',yaml))!=1:
        raise GPBError('Only final bootstrap publishing job may write packages.')
    for job in ('review','inspect-registry'):
        match=re.search(rf'(?ms)^  {job}:\n(.*?)(?=^  [a-z][\w-]*:\n|\Z)',yaml)
        if not match or 'packages: write' in match.group(1):
            raise GPBError('Nonpublishing bootstrap job cannot write packages.')
    for kw in ('pull_request_target:', 'repository_dispatch:', '\n  push:', '\n  schedule:',
               'id-token: write', 'contents: write', 'secrets.PAT','secrets.NPM_TOKEN'):
        if kw in yaml:
            raise GPBError('Unsafe bootstrap trigger or permission: '+kw)
    refs=re.findall(r'(?m)^\s*(?:- )?uses:\s*(\S+)',yaml)
    expected={'actions/checkout@'+CHECKOUT_SHA,'actions/setup-node@'+SETUP_NODE_SHA}
    if not refs or set(refs)!=expected:
        raise GPBError('Bootstrap must use only audited full-SHA actions.')
    return {'status':'BOOTSTRAP_AUDIT_PASSED','manual_only':True,
            'review_required':True,'attestations':3,'package_write_jobs':['publish'],
            'registry_404_proves_absence':False,'actions_pinned':True}


def bootstrap_preview(repo: str|Path, owner_repo: str, output: str|Path, api_test: str|Path) -> dict:
    root=validate_repo(repo)
    _assert_git_clean(root)
    name, version = _package(root,owner_repo)
    contract=functional_contract(api_test)
    contract_path=Path(api_test).expanduser().resolve(strict=True)
    dest=strict_output_path(root,output)
    if root.is_relative_to(dest) or any(dest.iterdir()):
        raise GPBError('Choose a fresh output directory outside the repository.')
    yaml=_workflow(name,version,owner_repo,contract)
    plan={
        'schema':SCHEMA,'created_utc':datetime.now(timezone.utc).isoformat(),
        'status':'BOOTSTRAP_REVIEW_ONLY','repository':str(root),
        'github_repository':owner_repo,'head_sha':_head(root),
        'package':name,'version':version,'api_test_path':str(contract_path),
        'api_test_sha256':_digest(contract_path.read_bytes()),
        'package_json_sha256':_digest((root/'package.json').read_bytes()),
        'workflow_file':BOOTSTRAP_FILE,'workflow_sha256':_digest(yaml.encode()),
        'audit':bootstrap_audit(yaml),
        'warnings':[
            'FIRST-TIME PUBLICATION IS IRREVERSIBLE and may publish a package even when registry visibility is ambiguous.',
            'An HTTP 404 does NOT prove package absence. The owner must independently review the name, scope, registry and permissions.',
            'This bundle performs no git commit, push, workflow dispatch, or publication.',
            'A second, deliberate PR/merge and manual workflow dispatch with three exact confirmations is required.',
            'Confirm package permissions and repository Actions access on GitHub before a live dispatch.',
            'Do not use this first-publication workflow for any existing package or published version.',
        ]}
    dest.mkdir(parents=True,exist_ok=True)
    (dest/BOOTSTRAP_FILE).write_bytes(yaml.encode('utf-8'))  # Always LF on Windows and POSIX
    plan_path=dest/'gpb-bootstrap-plan.json'
    plan_path.write_bytes((json.dumps(plan,indent=2)+'\n').encode('utf-8'))
    return {'status':'BOOTSTRAP_REVIEW_ONLY','plan':str(plan_path),
            'workflow':str(dest/BOOTSTRAP_FILE),'package':name,'version':version,
            'github_repository':owner_repo,'published':False,'pushed':False,
            'note':'Requires owner review and THREE manual confirmations after separately approved PR/merge.'}


def bootstrap_show(plan_path: str|Path)->dict:
    p=Path(plan_path).expanduser().resolve(strict=True)
    if not p.is_file() or p.stat().st_size>128000:
        raise GPBError('Invalid bootstrap plan file.')
    try:
        plan=json.loads(p.read_text(encoding='utf-8'))
        if plan['schema']!=SCHEMA:
            raise GPBError('Unsupported bootstrap plan version.')
        root=validate_repo(plan['repository'])
        name,version=_package(root,plan['github_repository'])
        contract_path=Path(plan['api_test_path']).expanduser().resolve(strict=True)
        contract=functional_contract(contract_path)
        yaml=_workflow(name,version,plan['github_repository'],contract)
        if (name,version)!=(plan['package'],plan['version']):
            raise GPBError('Bootstrap package identity changed.')
        if plan['head_sha']!=_head(root) or plan['package_json_sha256']!=_digest((root/'package.json').read_bytes()):
            raise GPBError('Repository changed since bootstrap planning.')
        if plan['api_test_sha256']!=_digest(contract_path.read_bytes()):
            raise GPBError('API test contract changed since bootstrap planning.')
        f=p.parent/BOOTSTRAP_FILE
        if f.is_symlink() or not f.is_file() or f.read_text(encoding='utf-8')!=yaml or plan['workflow_sha256']!=_digest(yaml.encode()):
            raise GPBError('Bootstrap preview differs from reviewed hashes.')
        if plan['audit']!=bootstrap_audit(yaml):
            raise GPBError('Bootstrap audit changed since preview.')
    except (KeyError,TypeError,ValueError,OSError) as exc:
        raise GPBError('Invalid bootstrap plan or missing source file.') from exc
    return {'status':'BOOTSTRAP_REVIEW_ONLY','package':name,'version':version,
            'github_repository':plan['github_repository'],'audit':plan['audit'],
            'warnings':plan['warnings'],'workflow':yaml,
            'note':'Read-only preview; never treat HTTP 404 as proof of absence.'}


def bootstrap_validate(plan_path: str | Path, *, check_remote: bool = False) -> dict:
    """Explicit, nonpublishing preflight of a saved first-publication preview.

    Offline by default. Recreates the exact expected YAML from source, verifies
    HEAD, package metadata, API contract and SHA-256 checks, then performs a
    narrow template security audit. Optional --check-remote only makes read-only
    GitHub CLI requests; absence or HTTP 404 is never publication approval.
    """
    shown = bootstrap_show(plan_path)  # fail closed on stale/tampered sources
    p = Path(plan_path).expanduser().resolve(strict=True)
    plan = json.loads(p.read_text(encoding='utf-8'))
    owner_repo = shown['github_repository']
    checks = {
        'git_head_and_package_metadata': 'VERIFIED',
        'git_working_tree': 'CLEAN' if _working_tree_clean(plan['repository']) else 'MODIFIED_UNCOMMITTED',
        'functional_contract_digest': 'VERIFIED',
        'workflow_exact_bytes_and_sha256': 'VERIFIED',
        'manual_review_and_three_attestations': 'VERIFIED',
        'default_branch_gate': 'VERIFIED',
        'package_write_scope': 'FINAL_PUBLISH_JOB_ONLY',
        'pinned_action_shas': 'VERIFIED',
        'registry_404_proves_absence': False,
    }
    if checks['git_working_tree'] != 'CLEAN':
        raise GPBError('Repository has uncommitted changes since bootstrap preview; commit and create a fresh preview.')
    # YAML parsing is an additional optional local check, never an implied
    # dependency: no installing packages, no network and no executing workflow.
    try:
        import yaml as yaml_module
    except ImportError:
        checks['yaml_parser'] = 'NOT_INSTALLED (optional PyYAML; exact reviewed template verified)'
    else:
        try:
            parsed = yaml_module.load(shown['workflow'], Loader=yaml_module.BaseLoader)
            if (not isinstance(parsed, dict) or
                set(parsed['jobs']) != {'review','inspect-registry','publish'} or
                set(parsed['on']) != {'workflow_dispatch'} or
                parsed['jobs']['publish']['needs'] != 'inspect-registry'):
                raise ValueError('Unexpected jobs, trigger or dependency order')
        except (KeyError, TypeError, ValueError) as exc:
            raise GPBError('Bootstrap YAML parser rejected the reviewed workflow.') from exc
        checks['yaml_parser'] = 'PARSED_AND_JOB_GRAPH_VERIFIED'
    result = {
        'status': 'LOCAL_BOOTSTRAP_PREFLIGHT_PASSED',
        'plan': str(p),
        'package': shown['package'],
        'version': shown['version'],
        'github_repository': owner_repo,
        'checks': checks,
        'remote_repository': {'status': 'NOT_CHECKED'},
        'package_registry': {'status': 'NOT_CHECKED'},
        'authorized_to_publish': False,
        'pushed': False,
        'published': False,
        'next': 'This is a local review only. Never publish without separate owner approval and live GitHub checks.',
    }
    if check_remote:
        from .core import call
        from .safety import package_version_status
        # gh api is strictly read-only; no gh auth refresh and no repo creation.
        try:
            remote = call(['gh','api',f'repos/{owner_repo}','--jq','.full_name'], timeout=30)
        except GPBError:
            remote = None
        if remote is not None and remote.returncode == 0 and remote.stdout.strip().lower() == owner_repo.lower():
            result['remote_repository'] = {'status':'EXISTS_AND_READABLE'}
        else:
            result['remote_repository'] = {'status':'UNVERIFIED',
                'note':'Repository may not exist or credentials may lack access; never infer either from 404.'}
        result['package_registry'] = package_version_status(owner_repo, shown['package'], shown['version'])
        if result['package_registry']['status'] == 'EXISTS':
            result['status'] = 'PREFLIGHT_BLOCKED_ALREADY_PUBLISHED'
            result['next'] = 'Package version already exists; never use first-publication bootstrap.'
        elif result['package_registry']['status'] == 'NOT_LISTED':
            result['next'] = ('Authenticated listing did not show this version, but this is NOT proof '
                              'that the package is unpublished. Separate live review/approval remains required.')
        else:
            result['next'] = ('Registry status UNKNOWN: no first-publication authorization. '
                              'Review scope, access and identity independently.')
    return result


def _working_tree_clean(repo: str | Path) -> bool:
    from .core import call
    result = call(['git','-C',str(repo),'status','--porcelain','--untracked-files=normal'],timeout=20)
    if result.returncode:
        raise GPBError('Cannot determine Git working tree status for bootstrap preflight.')
    return not result.stdout.strip()
