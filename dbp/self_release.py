"""Launch DPB release tools from the trusted source menu."""
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

from .distribution_center import CenterError, ask, choose, prompt_path, require
from .static_tools import regular


WORKER_DIR = 'scripts/release_prep'
WORKER = 'Prepare-DistributionPackageBuilderRelease.py'
WORKER_FILES = (WORKER, 'release_assets.py', 'inventory_probe.py')
DRAFT_DIR = 'scripts/draft_release'
DRAFT_WORKER = 'Prepare-DistributionPackageBuilderDraft.py'


def supported_build_python():
    return (not getattr(sys, 'frozen', False) and sys.platform == 'win32'
            and sys.implementation.name == 'cpython'
            and sys.version_info[:3] == (3, 14, 10)
            and platform.machine().lower() in ('amd64', 'x86_64')
            and sys.maxsize > 2**32)


def read_git_blob(git, repo, commit, path):
    result = subprocess.run([git, '-C', str(repo), 'show', f'{commit}:{path}'],
                            capture_output=True, timeout=20)
    require(result.returncode == 0, f'Could not read {path} at the selected commit. Use a fetched main commit.')
    return result.stdout


def checked_worker_files(git, repo, commit, version, directory=WORKER_DIR, names=WORKER_FILES):
    import tomllib

    require(re.fullmatch(r'[0-9a-f]{40}', commit), 'Enter the full lowercase Git commit SHA.')
    try:
        data = tomllib.loads(read_git_blob(git, repo, commit, 'pyproject.toml').decode('utf-8'))
        require(data['project']['version'] == version,
                'Commit version does not match the selected DPB release profile.')
    except (KeyError, TypeError, UnicodeDecodeError, tomllib.TOMLDecodeError) as err:
        raise CenterError('Could not verify the release version at that commit.') from err
    files = {}
    for name in names:
        path = f'{directory}/{name}'
        pinned = read_git_blob(git, repo, commit, path)
        local = repo / path
        regular(local)
        require(pinned.replace(b'\r\n', b'\n') == local.read_bytes().replace(b'\r\n', b'\n'),
                'Release build tools differ from the selected commit. Open the matching reviewed DPB source.')
        files[name] = pinned
    return files


def launch_worker(files, repo, commit, baseline, output):
    # Run only the reviewed worker files. Do not import anything else from the checkout.
    with tempfile.TemporaryDirectory(prefix='DPB-ReleaseTools-') as temp:
        tools = Path(temp)
        for name in WORKER_FILES:
            (tools / name).write_bytes(files[name])
        result = subprocess.run([
            sys.executable, '-I', '-B', str(tools / WORKER),
            '--repo', str(repo), '--commit', commit,
            '--baseline', str(baseline), '--output', str(output),
        ], cwd=repo)
    require(result.returncode == 0, 'Local release preparation stopped. Review the output. Nothing was uploaded.')


def build_local_release(version):
    if not supported_build_python():
        print('Start DPB from its reviewed source checkout using CPython 3.14.10 x64 on Windows. '
              'The installed portable EXE cannot run this build step.')
        return
    repo = Path(__file__).resolve().parent.parent
    require((repo / '.git').exists(), 'Open the reviewed DPB Git checkout to build a release.')
    git = shutil.which('git.exe')
    require(git, 'Git must already be available.')
    print(f'DPB release source: {repo}')
    commit = ask('Full tested main commit (Enter to go back): ')
    if not commit:
        return
    try:
        files = checked_worker_files(git, repo, commit, version)
    except subprocess.TimeoutExpired as err:
        raise CenterError('Git did not finish checking the release inputs.') from err
    baseline = prompt_path('Verified baseline portable ZIP')
    if baseline is None:
        return
    output = prompt_path('Existing parent folder for local release candidates', directory=True)
    if output is None:
        return
    require(baseline.is_absolute() and output.is_absolute(), 'Use full local paths.')
    regular(baseline)
    output = output.resolve(strict=True)
    require(output.is_dir() and not output.is_relative_to(repo),
            'Choose an existing output folder outside the source repository.')
    print(f'Local DPB {version} build from {commit}. CI verification contacts GitHub.')
    print('The worker asks separately before downloading pinned build tools. No upload or install.')
    if ask('Type VERIFY BUILD to start release preflight: ') != 'VERIFY BUILD':
        print('Cancelled. The release build did not start.')
        return
    launch_worker(files, repo, commit, baseline, output)


def _draft_worker_inputs(version, *, hosted=False):
    if getattr(sys, 'frozen', False) or sys.version_info < (3, 11):
        print('Open the reviewed DPB source checkout with Python 3.11 or newer for this release step.')
        return None
    repo = Path(__file__).resolve().parent.parent
    require((repo / '.git').exists(), 'Open the reviewed DPB Git checkout to review release assets.')
    git = shutil.which('git')
    require(git, 'Git must already be available.')
    prompt = ('Full tested main commit (Enter to go back): ' if hosted
              else 'Full local release source commit (Enter to go back): ')
    commit = ask(prompt)
    if not commit:
        return
    try:
        files = checked_worker_files(git, repo, commit, version, DRAFT_DIR, (DRAFT_WORKER,))
    except subprocess.TimeoutExpired as err:
        raise CenterError('Git did not finish checking the release inputs.') from err
    assets = prompt_path('ReleaseAssets folder to check', directory=True)
    if assets is None:
        return
    require(assets.is_absolute() and assets.is_dir(), 'Choose an existing full local path to ReleaseAssets.')
    return repo, commit, assets, files


def _run_draft_worker(inputs, version, flags):
    repo, commit, assets, files = inputs
    with tempfile.TemporaryDirectory(prefix='DPB-DraftTools-') as temp:
        script = Path(temp) / DRAFT_WORKER
        script.write_bytes(files[DRAFT_WORKER])
        result = subprocess.run([
            sys.executable, '-I', '-B', str(script), '--repo', str(repo),
            '--assets', str(assets), '--version', version, '--commit', commit, *flags,
        ], cwd=repo)
    return result.returncode


def review_local_release(version):
    inputs = _draft_worker_inputs(version)
    if inputs is None:
        return
    print('Reviewing local files only. No GitHub authentication or uploads.')
    require(_run_draft_worker(inputs, version, ('--local-review',)) == 0,
            'Local release review failed. See the output. Nothing was uploaded.')


def github_draft_release(version):
    if getattr(sys, 'frozen', False) or sys.version_info < (3, 11):
        print('Open the reviewed DPB source checkout with Python 3.11 or newer for this release step.')
        return
    print('GitHub draft | DistributionPackageBuilder-CLI')
    print('Preview is read-only. Creating a draft needs a separate typed approval. This never publishes.')
    mode = choose([('preview-private', 'Preview a draft in the private repository (read-only)'),
                   ('create-private', 'Preview and offer draft creation in the private repository'),
                   ('preview-public', 'Preview a draft in the public repository (read-only)'),
                   ('create-public', 'Preview and offer draft creation in the public repository')])
    if mode is None:
        return
    inputs = _draft_worker_inputs(version, hosted=True)
    if inputs is None:
        return
    flags = ('--public-destination',) if mode.endswith('-public') else ()
    if mode.startswith('create-'):
        flags += ('--create-draft',)
    if _run_draft_worker(inputs, version, flags) != 0:
        if '--create-draft' in flags:
            raise CenterError('GitHub draft operation stopped. If you approved an upload, inspect GitHub before retrying.')
        raise CenterError('GitHub draft preview stopped. Nothing was uploaded.')
