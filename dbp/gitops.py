"""Isolated Git worktree proposal and explicit commit; draft Releases only."""
from __future__ import annotations
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from .core import GPBError, analyze, call, validate_repo
from .builders import verify_artifact


def _assert_git_clean(repo: Path):
    for args, reason in [(['git','-C',str(repo),'rev-parse','--show-toplevel'], 'not a Git repository'),
                         (['git','-C',str(repo),'status','--porcelain'], 'cannot check Git status')]:
        res = call(args, timeout=30)
        if res.returncode:
            raise GPBError(reason + ': ' + res.stderr[-300:])
        if args[3] == 'rev-parse' and Path(res.stdout.strip()).resolve() != repo:
            raise GPBError('Selected directory must be the Git repository root.')
        if args[3] == 'status' and res.stdout.strip():
            raise GPBError('Repository must be clean before preparing an isolated worktree.')


def prepare_worktree(repo: str | Path, worktree: str | Path, branch: str | None = None) -> dict:
    root = validate_repo(repo)
    if not shutil.which('git'):
        raise GPBError('git executable not found.')
    _assert_git_clean(root)
    assessment, _ = analyze(root)
    if assessment.blocked_files:
        raise GPBError('Secrets suspected; resolve blocked files before proceeding.')
    target = Path(worktree).expanduser().resolve()
    if target == root or target.is_relative_to(root) or root.is_relative_to(target):
        raise GPBError('Worktree cannot be inside or contain the source repository.')
    if target.exists():
        raise GPBError('Worktree path already exists; refusing overwrite.')
    if branch is None:
        branch = 'gpb/package-' + datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
    if not re.fullmatch(r'gpb/[A-Za-z0-9._/-]{3,90}', branch) or '..' in branch or branch.endswith('/'):
        raise GPBError('Branch must begin with gpb/ and contain only safe characters.')
    target.parent.mkdir(parents=True, exist_ok=True)
    res = call(['git','-C',str(root),'worktree','add','-b',branch,str(target),'HEAD'], timeout=75)
    if res.returncode:
        raise GPBError('Unable to prepare worktree: ' + res.stderr[-700:])
    folder = target / 'packaging'
    folder.mkdir(parents=True, exist_ok=True)
    sanitized_assessment = assessment.as_dict()
    sanitized_assessment['root'] = '[local path omitted]'
    plan = {'schema':'gpb-git-plan-v1', 'branch':branch,
            'assessment':sanitized_assessment, 'status':'review-required',
            'intent':'Documentation only; no package published or extracted automatically.'}
    (folder / 'gpb-package-plan.json').write_text(json.dumps(plan, indent=2) + '\n', encoding='utf-8')
    (folder / 'GITHUB_PACKAGE_BUILDER.md').write_text(
        '# Distribution Package Builder plan\n\n'
        f'Generated for `{assessment.name}` by a **local, non-AI** scan.\n\n'
        'This is a proposal, not a ready-to-publish library. Review package boundaries, '
        'third-party licensing, public APIs, tests, and dependencies before publication.\n\n'
        'Suggested targets:\n' + '\n'.join(f'- {x["target"]}: {x["reason"]}' for x in assessment.recommend) + '\n',
        encoding='utf-8')
    return {'branch':branch, 'worktree':str(target), 'proposed_files':[
            'packaging/gpb-package-plan.json', 'packaging/GITHUB_PACKAGE_BUILDER.md'],
            'status':'PREPARED_NOT_COMMITTED'}


def commit_worktree(worktree: str | Path, message: str) -> dict:
    target = validate_repo(worktree)
    if not (target / 'packaging' / 'gpb-package-plan.json').is_file():
        raise GPBError('This worktree does not contain a GPB packaging plan.')
    if not message.strip() or len(message) > 160:
        raise GPBError('Supply a short non-empty commit message (<=160 characters).')
    # Explicit allowlist: do not stage unrelated changes or any executable files.
    for part in ('packaging/gpb-package-plan.json', 'packaging/GITHUB_PACKAGE_BUILDER.md'):
        if (target / part).is_symlink():
            raise GPBError('Refusing symlink in proposed files.')
    result = call(['git', '-C', str(target), 'add', '--',
                   'packaging/gpb-package-plan.json', 'packaging/GITHUB_PACKAGE_BUILDER.md'])
    if result.returncode:
        raise GPBError('Git staging failed: ' + result.stderr[-700:])
    changes = call(['git', '-C', str(target), 'diff', '--cached', '--name-only'])
    allowed = {'packaging/gpb-package-plan.json', 'packaging/GITHUB_PACKAGE_BUILDER.md'}
    staged = {p for p in changes.stdout.splitlines() if p}
    if not staged or not staged.issubset(allowed):
        raise GPBError('Unexpected staged changes; commit blocked. Review Git index manually.')
    res = call(['git', '-C', str(target), 'commit', '-m', message], timeout=50)
    if res.returncode:
        raise GPBError('Git commit failed (check Git identity/settings): ' + res.stderr[-700:])
    sha = call(['git','-C',str(target),'rev-parse','HEAD'])
    return {'status':'COMMITTED_LOCAL_ONLY', 'sha':sha.stdout.strip(), 'worktree':str(target),
            'published':False, 'pushed':False}


def _remote_matches(repo: Path, owner_repo: str) -> bool:
    result = call(['git','-C',str(repo),'remote','get-url','origin'])
    if result.returncode:
        return False
    url = result.stdout.strip().removesuffix('.git').rstrip('/')
    return url == f'https://github.com/{owner_repo}' or url == f'git@github.com:{owner_repo}' or url == f'ssh://git@github.com/{owner_repo}'


def create_draft_release(repo: str | Path, manifest_file: str | Path,
                         owner_repo: str, tag: str, notes_file: str | Path) -> dict:
    from .distribution_safety import require_release_gate
    require_release_gate()
    root = validate_repo(repo)
    _assert_git_clean(root)
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', owner_repo):
        raise GPBError('Owner/repository must be formatted as owner/repository.')
    if not re.fullmatch(r'v?[0-9][A-Za-z0-9._+-]{0,60}', tag):
        raise GPBError('Unsafe or unsupported release tag.')
    if not _remote_matches(root, owner_repo):
        raise GPBError('origin remote does not match the explicitly selected GitHub repository.')
    if not shutil.which('gh'):
        raise GPBError('GitHub CLI (gh) not found.')
    notes = Path(notes_file).expanduser().resolve(strict=True)
    if not notes.is_file() or notes.stat().st_size > 128_000:
        raise GPBError('Release notes must be a small local file.')
    artifact = Path(verify_artifact(manifest_file)['artifact'])
    # --verify-tag ensures this cannot silently create a tag on the wrong commit.
    # --draft ensures the Release is not publicly published.
    res = call(['gh','release','create', tag, str(artifact), '--repo', owner_repo,
                '--verify-tag', '--draft', '--title', tag, '--notes-file',str(notes)], cwd=root, timeout=180)
    if res.returncode:
        raise GPBError('Draft release failed: ' + res.stderr[-800:])
    return {'status':'DRAFT_RELEASE_CREATED', 'url':res.stdout.strip(),
            'artifact':str(artifact), 'tag':tag, 'repo':owner_repo,
            'public_release_published':False}
