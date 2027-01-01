"""Read-only checks of the exact local Git commit and release tag."""
from pathlib import Path
import re
import subprocess

from .distribution_center import CenterError, ask, choose, prompt_path, require
from .github_signing import GITHUB_SIGNING_NOTE

FULL_ID = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})\Z', re.I)
TAG = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,80}\Z')


def git(repo, *args):
    try:
        return subprocess.run(['git', '--no-replace-objects', '-C', str(repo), *args],
                              capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CenterError('Git could not complete the local signature check.') from exc


def output(result):
    return result.stdout.decode('utf-8', errors='replace').strip()


def local_id(repo, ref):
    result = git(repo, 'rev-parse', '--verify', '--end-of-options', ref)
    ident = output(result)
    return ident.lower() if result.returncode == 0 and FULL_ID.fullmatch(ident) else None


def local_status(repo, kind, ident):
    raw = git(repo, 'cat-file', kind, ident)
    if raw.returncode != 0:
        return 'Unavailable'
    if kind == 'commit':
        header = raw.stdout.partition(b'\n\n')[0]
        signed = any(line.startswith((b'gpgsig ', b'gpgsig-sha256 ')) for line in header.splitlines())
    else:
        signed = any(line.startswith((b'-----BEGIN PGP SIGNATURE-----', b'-----BEGIN SSH SIGNATURE-----',
                                      b'-----BEGIN SIGNED MESSAGE-----')) for line in raw.stdout.splitlines())
    if not signed:
        return 'Unsigned'
    result = git(repo, 'verify-' + kind, ident)
    return 'Verified locally' if result.returncode == 0 else 'Signature not verified locally'


def inspect(repo, tag, source='HEAD'):
    root = Path(repo).resolve()
    require(root.is_dir(), 'Choose an existing Git repository folder.')
    require(source == 'HEAD' or bool(FULL_ID.fullmatch(source)), 'Enter HEAD or a full Git commit ID.')
    require(bool(TAG.fullmatch(tag)), 'Enter a release tag name such as v0.5.0.')
    commit = local_id(root, source + '^{commit}')
    require(commit is not None and (source == 'HEAD' or source.lower() == commit),
            'The exact local source commit could not be resolved.')
    ref = 'refs/tags/' + tag
    require(git(root, 'check-ref-format', ref).returncode == 0, 'Invalid Git release tag.')
    tag_id = local_id(root, ref)
    target = local_id(root, ref + '^{commit}') if tag_id else None
    if not tag_id:
        tag_status = 'Missing'
    elif target != commit:
        tag_status = 'Does not point to the reviewed commit'
    elif tag_id == target:
        tag_status = 'Unsigned (lightweight tag)'
    else:
        tag_status = local_status(root, 'tag', tag_id)
    setting = git(root, 'config', '--get', 'user.signingkey')
    fmt = git(root, 'config', '--get', 'gpg.format')
    fmt = output(fmt) if fmt.returncode == 0 else 'openpgp (Git default)'
    if fmt not in ('ssh', 'x509', 'openpgp', 'openpgp (Git default)'):
        fmt = 'Unknown'
    return {'commit': commit, 'commit_status': local_status(root, 'commit', commit),
            'tag': tag, 'tag_id': tag_id, 'tag_status': tag_status,
            'signing_format': fmt, 'key_configured': setting.returncode == 0 and bool(output(setting))}


def menu(default_repo=None):
    print(GITHUB_SIGNING_NOTE)
    print('For DPB-managed SSH tag signing and optional local passphrase storage, use Settings > Privacy & Security > Local SSH signing and passphrases.')
    print('Run this only on a Git checkout you trust. No files, keys or GitHub settings are changed.')
    if default_repo and Path(default_repo).is_dir():
        print('Selected Git folder: ' + str(default_repo))
        selected = choose([('selected', 'Use selected Git folder'), ('choose', 'Choose another Git folder')])
        if selected is None:
            return
        repo = default_repo if selected == 'selected' else prompt_path('Git checkout folder', directory=True)
    else:
        repo = prompt_path('Git checkout folder', directory=True)
    if not repo:
        return
    tag = ask('Exact local release tag (Enter cancels): ')
    if not tag:
        return
    source = ask('Reviewed source commit ID (Enter for HEAD): ') or 'HEAD'
    mode = choose([('warning', 'Review and warn only (default for releases)'),
                   ('strict', 'Require both signatures for this check')])
    if mode is None:
        return
    result = inspect(repo, tag, source)
    print(f"Signing format: {result['signing_format']}; explicit key configured: "
          + ('yes' if result['key_configured'] else 'no'))
    print(f"Commit {result['commit']}: {result['commit_status']}")
    print(f"Tag {result['tag']}: {result['tag_status']}")
    if result['tag_id']:
        print('Tag object: ' + result['tag_id'])
    if result['tag_status'] == result['commit_status'] == 'Verified locally':
        print('PASS: Both local signatures verified. GitHub verification was not checked.')
    elif mode == 'strict':
        print('BLOCKED: Strict mode requires both local signatures to verify.')
    else:
        print('WARNING: One or both local signatures did not verify. Review before publishing.')
    print('No push, upload or release took place.')
