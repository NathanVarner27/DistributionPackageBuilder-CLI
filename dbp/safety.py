"""GPB safety gates: declarative API tests, explicit permissions, registry duplicate checks.

No YAML/JS arbitrary execution locally. No credential persistence. Registry errors are UNKNOWN,
not proof that a package has never been published.
"""
from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from urllib.parse import quote

from .core import GPBError, call

CONTRACT_SCHEMA = 'gpb-functional-api-v1'
_RESERVED = {'__proto__', 'constructor', 'prototype'}
_EXPORT = re.compile(r'[A-Za-z_$][A-Za-z0-9_$]{0,79}\Z')


def functional_contract(path: str | Path) -> dict:
    """Load compact, code-free CommonJS function assertions from an explicit JSON file."""
    p = Path(path).expanduser().resolve(strict=True)
    if not p.is_file() or p.is_symlink() or p.stat().st_size > 16_384:
        raise GPBError('Functional test contract must be a regular JSON file under 16 KiB.')
    try:
        content = json.loads(p.read_text(encoding='utf-8-sig'))
    except (ValueError, OSError) as exc:
        raise GPBError('Invalid functional API test JSON.') from exc
    if not isinstance(content, dict) or set(content) != {'schema', 'tests'} or content.get('schema') != CONTRACT_SCHEMA:
        raise GPBError('Functional API contract requires schema and tests only (gpb-functional-api-v1).')
    items = content['tests']
    if not isinstance(items, list) or not 1 <= len(items) <= 12:
        raise GPBError('Specify 1–12 functional API assertions.')
    for item in items:
        if not isinstance(item, dict) or set(item) != {'export', 'args', 'expected'}:
            raise GPBError('Each API assertion needs export, args, and expected.')
        symbol = item['export']
        if not isinstance(symbol, str) or not _EXPORT.fullmatch(symbol) or symbol in _RESERVED:
            raise GPBError('Unsupported export name. Use a regular named CommonJS function.')
        if not isinstance(item['args'], list) or len(item['args']) > 15:
            raise GPBError('API args must be a JSON array with at most 15 arguments.')
    # Strict JSON re-encoding also rejects NaN, Infinity, objects with non-JSON values.
    try:
        serialized = json.dumps(content, sort_keys=True, separators=(',', ':'), allow_nan=False)
    except (ValueError, TypeError) as exc:
        raise GPBError('Functional API contract must contain finite JSON data only.') from exc
    if len(serialized.encode('utf-8')) > 12_000:
        raise GPBError('Functional API contract is too large.')
    return json.loads(serialized)


def make_contract(path: str | Path, export: str, args: str, expected: str) -> dict:
    """Interactive wizard's create-only operation; does not modify source repos."""
    try:
        argv = json.loads(args)
        want = json.loads(expected)
    except ValueError as exc:
        raise GPBError('Arguments and expected result must be valid JSON.') from exc
    payload = {'schema': CONTRACT_SCHEMA, 'tests': [{'export': export, 'args': argv, 'expected': want}]}
    target = Path(path).expanduser().resolve()
    if target.exists() or target.suffix.lower() != '.json':
        raise GPBError('Choose a new .json filename; existing files will never be overwritten.')
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2) + '\n', encoding='utf-8')
    try:
        functional_contract(target)
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return {'status': 'FUNCTIONAL_TEST_CONTRACT_CREATED', 'path': str(target), 'tests': 1,
            'note': 'Review expected function behavior; this file has not executed code.'}


def contract_b64(contract: dict) -> str:
    return base64.b64encode(json.dumps(contract, sort_keys=True, separators=(',', ':')).encode()).decode('ascii')


def api_test_node_code(module: str) -> str:
    """Static JavaScript, no code from the assertion contract is executed as JavaScript source."""
    if not re.fullmatch(r'@[a-z0-9._-]+/[a-z0-9._-]+', module):
        raise GPBError('Invalid npm module name for functional test.')
    return ("const assert=require('node:assert/strict');\n"
            "const spec=JSON.parse(Buffer.from(process.env.GPB_API_TEST_B64,'base64').toString('utf8'));\n"
            f"const api=require('{module}');\n"
            "for(const t of spec.tests){\n"
            "  assert.equal(typeof api[t.export], 'function', 'Missing export: '+t.export);\n"
            "  assert.deepStrictEqual(api[t.export](...t.args),t.expected,'Unexpected result: '+t.export);\n"
            "}\n"
            "console.log('PASS: '+spec.tests.length+' actual exported API assertion(s)');")


def registry_preflight_node_code() -> str:
    """Validate a successful *complete* npm versions listing; never trust E404 as absence.

    Runs only in generated GitHub Actions, not when GPB is generating a preview.
    """
    return ("const fs=require('node:fs');\n"
            "let listing;\n"
            "try { listing=JSON.parse(fs.readFileSync(process.argv[2],'utf8')); }\n"
            "catch { console.error('::error::GPB_REGISTRY_UNVERIFIED: invalid version listing'); process.exit(1); }\n"
            "const versions=typeof listing==='string'?[listing]:listing;\n"
            "if(!Array.isArray(versions) || versions.length===0 ||\n"
            "   !versions.every(v=>typeof v==='string' && /^[0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$/.test(v))){\n"
            "  console.error('::error::GPB_REGISTRY_UNVERIFIED: missing/incomplete version listing'); process.exit(1);\n"
            "}\n"
            "if(versions.includes(process.env.GPB_EXPECTED_VERSION)){\n"
            "  console.error('::error::GPB_DUPLICATE_BLOCK: exact package version is already published'); process.exit(1);\n"
            "}\n"
            "console.log('GPB_VERSION_NOT_LISTED: authenticated registry listing confirms version not present');")


def permission_audit(files: dict[str, str]) -> dict:
    """Fail closed on unapproved publishing triggers, unsafe token permissions or action refs.

    This targeted structural audit is intentionally NOT a generic YAML parser. It evaluates the
    fixed GPB templates; independent tests also parse generated YAML using PyYAML where available.
    """
    if set(files) != {'gpb-publish-package.yml', 'gpb-verify-package.yml'}:
        raise GPBError('Permission audit requires exactly the two generated workflow filenames.')
    for filename, content in files.items():
        if not isinstance(content, str) or len(content) > 60_000:
            raise GPBError('Invalid or oversized workflow in permission audit.')
        for keyword in ('pull_request_target:', 'repository_dispatch:', '\n  push:', '\n  schedule:',
                        'workflow_run:', 'id-token: write', 'contents: write', 'actions: write',
                        'secrets.PAT', 'secrets.NPM_TOKEN'):
            if keyword in content:
                raise GPBError(f'Forbidden workflow permission/trigger in {filename}: {keyword}')
        if not re.search(r'(?m)^on:\s*\n  workflow_dispatch:', content):
            raise GPBError('Workflow must be manually dispatched only.')
        if not re.search(r'(?m)^permissions:\s*\n  contents: read', content):
            raise GPBError('Top-level token permissions must restrict repository contents to read.')
        if not re.search(r'(?m)^jobs:', content):
            raise GPBError('Workflow jobs section missing.')
        for action_ref in re.findall(r'(?m)^\s*(?:- )?uses:\s*(\S+)', content):
            if not re.fullmatch(r'actions/(?:checkout|setup-node)@[a-f0-9]{40}', action_ref):
                raise GPBError('Every third-party or first-party GitHub action must use an approved full commit SHA.')
    pub = files['gpb-publish-package.yml']
    ver = files['gpb-verify-package.yml']
    for label, block in [('test', '      contents: read'), ('check-version', '      packages: read'),
                         ('publish', '      packages: write')]:
        match = re.search(rf'(?ms)^  {re.escape(label)}:\n(.*?)(?=^  [a-z][\w-]*:\n|\Z)', pub)
        if not match or block not in match.group(1):
            raise GPBError(f'Job {label} has missing required permissions.')
        if label != 'publish' and 'packages: write' in match.group(1):
            raise GPBError('Package write permissions must be isolated to publish job.')
    if len(re.findall(r'(?m)^\s*packages: write\s*$', pub)) != 1:
        raise GPBError('Exactly one packages: write permission allowed.')
    if 'packages: write' in ver or 'packages: read' not in ver:
        raise GPBError('Verification workflow must have read-only package permission.')
    # Job ordering is an enforceable gate: refuse duplicate versions before tests,
    # and never reach package-write privileges unless tests then succeed.
    if not re.search(r'(?m)^  test:\n    needs: check-version\n', pub) or not re.search(r'(?m)^  publish:\n    needs: test\n', pub):
        raise GPBError('Version check must precede tests; publish must depend on tests.')
    if re.search(r'(?m)^  check-version:\n    needs:', pub):
        raise GPBError('Version checking cannot depend on another job.')
    if 'E404' in pub or '404 Not Found' in pub:
        raise GPBError('HTTP 404 must never authorize publishing.')
    if not re.search(r"npm view '[^'\n]+' versions --json --registry '[^'\n]+'",pub):
        raise GPBError('Workflow must query the complete version listing, not a single version.')
    for text in ('GPB_DUPLICATE_BLOCK', 'GPB_REGISTRY_UNVERIFIED', 'GPB_VERSION_NOT_LISTED',
                 'npm view', ' versions --json ', 'concurrency:', 'cancel-in-progress: false',
                 'GPB_API_TEST_B64', 'assert.deepStrictEqual',
                 'npm pack --dry-run --json --ignore-scripts', 'GPB_PACK_CONTENT_BLOCK',
                 'GPB_LIFECYCLE_BLOCK', 'GPB_LIFECYCLE_GUARD'):
        if text not in (pub + ver):
            raise GPBError(f'Required publishing/API safety gate missing: {text}')
    return {'status': 'WORKFLOW_PERMISSIONS_VERIFIED', 'files': sorted(files),
            'package_write_jobs': ['publish'], 'manual_only': True,
            'actions_pinned': True, 'functional_api_assertions': True,
            'duplicate_version_gate': True}


def package_version_status(owner_repo: str, package: str, version: str) -> dict:
    """Read-only remote advisory. UNKNOWN is never equivalent to ABSENT.

    Queries the authenticated user's private package endpoint or an organization's endpoint.
    Missing GitHub CLI permissions / 404 / malformed replies are UNKNOWN, not a green light.
    """
    owner = owner_repo.split('/')[0]
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', owner_repo):
        raise GPBError('Expected GitHub owner/repository.')
    if not re.fullmatch(r'@[a-z0-9._-]+/[a-z0-9._-]+', package) or not re.fullmatch(r'\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?', version):
        raise GPBError('Invalid package identity for remote version check.')
    if package.split('/')[0][1:].lower() != owner.lower():
        raise GPBError('Package scope does not match GitHub owner.')
    # GitHub Packages has two distinct identifiers for a scoped npm package:
    #   npm registry:       @owner/package-name
    #   GitHub REST package: package-name
    # GitHub REST returns HTTP 404 for the percent-encoded full scoped npm name,
    # even when the package is visible as package-name in user/packages listings.
    rest_package_name = package.rsplit('/', 1)[1]
    encoded_rest_name = quote(rest_package_name, safe='')
    try:
        who = call(['gh', 'api', 'user', '--jq', '.login'], timeout=30)
        kind = call(['gh', 'api', f'users/{owner}', '--jq', '.type'], timeout=30)
    except GPBError:
        return {'status': 'UNKNOWN', 'reason': 'GitHub CLI unavailable or timed out.'}
    if kind.returncode:
        return {'status': 'UNKNOWN', 'reason': 'Could not identify package owner through GitHub API.'}
    owner_type = kind.stdout.strip()
    if owner_type == 'User' and not who.returncode and who.stdout.strip().lower() == owner.lower():
        path = 'user/packages/npm/' + encoded_rest_name + '/versions'
    elif owner_type == 'Organization':
        path = f'orgs/{owner}/packages/npm/' + encoded_rest_name + '/versions'
    else:
        return {'status': 'UNKNOWN', 'reason': 'Authenticated GitHub CLI is not the package owner.'}
    try:
        result = call(['gh', 'api', path + '?per_page=100', '--paginate', '--slurp', '-X', 'GET'], timeout=70)
    except GPBError:
        return {'status': 'UNKNOWN', 'reason': 'Cannot reach GitHub package registry through GitHub CLI.'}
    if result.returncode:
        http_match = re.search(r'HTTP[ /]+(401|403|404|429|5\d\d)\b', result.stderr or '')
        return {'status': 'UNKNOWN',
                'reason': ('GitHub package version query failed; check read:packages and the REST package identifier.'
                           ' UNKNOWN never authorizes publishing.'),
                'http_status': int(http_match.group(1)) if http_match else None,
                'rest_package_name': rest_package_name}
    try:
        pages = json.loads(result.stdout)
        records = [entry for page in pages for entry in page] if isinstance(pages, list) else []
        if any(not isinstance(item, dict) for item in records):
            raise ValueError('Bad package version payload')
    except (ValueError, TypeError):
        return {'status': 'UNKNOWN', 'reason': 'GitHub returned an unrecognized package version listing.'}
    exists = any(item.get('name') == version for item in records)
    return {'status': 'EXISTS' if exists else 'NOT_LISTED', 'package': package, 'version': version,
            'rest_package_name': rest_package_name, 'count_visible': len(records), 'note': ('Version already exists; never republish.' if exists else
            'Version was not listed; remote workflow still rechecks at publishing time.')}
