"""Guarded npm -> GitHub Packages publisher. Offline preview by default."""
from __future__ import annotations
import json
import re
import shutil
import tarfile
from pathlib import Path
from .core import GPBError, call, npm_command, validate_repo
from .builders import verify_artifact
from .package_audit import reject_packaging_lifecycle_hooks
from .gitops import _remote_matches
from .safety import package_version_status

REGISTRY = 'https://npm.pkg.github.com/'


def npm_publish_preview(repo: str | Path, artifact_manifest: str | Path, owner_repo: str) -> dict:
    root = validate_repo(repo)
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', owner_repo):
        raise GPBError('GitHub target must be owner/repository.')
    verified = verify_artifact(artifact_manifest)
    if verified['format'] != 'npm-tgz':
        raise GPBError('Only a verified npm-tgz artifact can be published to GitHub npm Packages.')
    archive = Path(verified['artifact'])
    if archive.stat().st_size >= 256 * 1024 * 1024:
        raise GPBError('GitHub npm package exceeds 256 MiB limit.')
    try:
        with tarfile.open(archive, 'r:gz') as tar:
            item = tar.getmember('package/package.json')
            if not item.isfile() or item.size > 1_000_000:
                raise GPBError('Unsafe package.json inside npm artifact.')
            file = tar.extractfile(item)
            if file is None:
                raise GPBError('Cannot read npm package.json from artifact.')
            meta = json.loads(file.read().decode('utf-8'))
    except (tarfile.TarError, UnicodeError, ValueError, KeyError) as exc:
        raise GPBError('Invalid npm archive or package manifest.') from exc
    reject_packaging_lifecycle_hooks(meta)
    name, version = meta.get('name'), meta.get('version')
    scope = owner_repo.split('/')[0].lower()
    if not isinstance(name, str) or not re.fullmatch(r'@[a-z0-9._-]+/[a-z0-9._-]+', name):
        raise GPBError('GitHub npm Packages requires lowercase scoped package names.')
    if not name.startswith('@' + scope + '/'):
        raise GPBError('Package scope does not match requested GitHub account.')
    if not isinstance(version, str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?',version):
        raise GPBError('A valid semantic package version is required.')
    if meta.get('private') is True:
        raise GPBError('npm private=true blocks registry publishing.')
    repo_field = meta.get('repository')
    if isinstance(repo_field, dict):
        repo_field = repo_field.get('url','')
    repo_link = str(repo_field or '').removesuffix('.git').rstrip('/')
    expected_url = 'https://github.com/' + owner_repo
    allowed_urls = {expected_url, 'git+https://github.com/'+owner_repo, 'git@github.com:'+owner_repo,
                    'git+ssh://git@github.com/'+owner_repo}
    if repo_link not in allowed_urls:
        raise GPBError('package.json repository field must match target GitHub repository to prevent mislinking.')
    if not _remote_matches(root, owner_repo):
        raise GPBError('Local repository origin does not match target GitHub repository.')
    return {'status':'READY_FOR_AUTH_CHECK', 'source':str(root),
            'package': name, 'version':version, 'repository':owner_repo,
            'registry':REGISTRY, 'artifact':str(archive), 'sha256':verified['sha256'],
            'note':'Publication will be permanent for this version. Credentials must be configured in npm.'}


def publish_npm(repo: str | Path, manifest: str | Path, owner_repo: str,
                confirm_name_and_version: str) -> dict:
    from .distribution_safety import require_release_gate
    require_release_gate()
    preview = npm_publish_preview(repo, manifest, owner_repo)
    expected = f'{preview["package"]}@{preview["version"]}'
    if confirm_name_and_version != expected:
        raise GPBError('Exact package@version confirmation mismatch. Publication blocked.')
    remote = package_version_status(owner_repo, preview['package'], preview['version'])
    if remote['status'] == 'EXISTS':
        raise GPBError('GPB_DUPLICATE_BLOCK: that npm package version already exists on GitHub Packages.')
    if remote['status'] != 'NOT_LISTED':
        raise GPBError('Cannot prove this version is unpublished through GitHub CLI; local publishing is blocked. '
                       'Use the guarded GitHub Actions workflow instead.')
    args = npm_command() + ['publish', preview['artifact'], '--ignore-scripts', '--registry', REGISTRY]
    dryrun = call(args + ['--dry-run'], cwd=Path(repo), timeout=120)
    if dryrun.returncode:
        raise GPBError('npm publish dry-run failed; no publication attempted: ' + dryrun.stderr[-800:])
    result = call(args, cwd=Path(repo), timeout=180)
    if result.returncode:
        raise GPBError('npm package publish failed: ' + result.stderr[-800:])
    return {'status':'NPM_PUBLISH_COMMAND_SUCCEEDED', 'package':expected, 'registry':REGISTRY,
            'note':'Check GitHub Packages for final server-side visibility and installability.'}
