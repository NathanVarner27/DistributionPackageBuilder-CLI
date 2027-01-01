"""Launch DPB release tools from the trusted source menu."""
import json
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from .distribution_center import CenterError, ask, choose, prompt_path, require
from .github_signing import GITHUB_SIGNING_NOTE
from .static_tools import regular, sha


WORKER_DIR = 'scripts/release_prep'
WORKER = 'Prepare-DistributionPackageBuilderRelease.py'
WORKER_FILES = (WORKER, 'release_assets.py', 'inventory_probe.py')
DRAFT_DIR = 'scripts/draft_release'
DRAFT_WORKER = 'Prepare-DistributionPackageBuilderDraft.py'
GUIDED_RECEIPT = 'Guided-Review.json'
GUIDED_SCHEMA = 'dpb-guided-review-v1'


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


def _enter_commit(git, repo, version, prompt, directory=WORKER_DIR, names=WORKER_FILES):
    while True:
        commit = ask(prompt)
        if not commit:
            return None
        try:
            return commit, checked_worker_files(git, repo, commit, version, directory, names)
        except subprocess.TimeoutExpired as err:
            raise CenterError('Git did not finish checking the release inputs.') from err
        except (OSError, ValueError) as err:
            why = str(err) if isinstance(err, ValueError) else 'Could not read the selected release tools.'
            print(f'{why} Try again, or press Enter to go back.')


def _enter_local_path(label, *, directory=False, outside=None):
    while True:
        try:
            path = prompt_path(label, directory=directory)
            if path is None:
                return None
            require(path.is_absolute(), 'Paste the full local path, including the drive on Windows.')
            require(not str(path).startswith(('\\\\', '//')), 'Choose a local path, not a network share.')
            if not directory:
                require(path.suffix.lower() == '.zip', 'Choose a portable baseline ZIP file.')
                regular(path)
            resolved = path.resolve(strict=True)
            require(not str(resolved).startswith(('\\\\', '//')), 'Choose a local path, not a network share.')
            if directory:
                require(resolved.is_dir(), 'Choose an existing folder, not a file.')
                require(outside is None or not resolved.is_relative_to(outside),
                        'Choose an existing output folder outside the source repository.')
            return resolved
        except (OSError, RuntimeError, ValueError) as err:
            why = str(err) if isinstance(err, ValueError) else ('Choose an existing, accessible folder.'
                                                                if directory else 'Choose an existing, accessible ZIP file.')
            print(f'{why} Try again, or press Enter to go back.')


def _build_inputs(version):
    if not supported_build_python():
        print('Start DPB from its reviewed source checkout using CPython 3.14.10 x64 on Windows. '
              'The installed portable EXE cannot run this build step.')
        return
    repo = Path(__file__).resolve().parent.parent
    require((repo / '.git').exists(), 'Open the reviewed DPB Git checkout to build a release.')
    git = shutil.which('git.exe')
    require(git, 'Git must already be available.')
    print(f'DPB release source: {repo}')
    selection = _enter_commit(git, repo, version, 'Full tested main commit (Enter to go back): ')
    if selection is None:
        return
    commit, files = selection
    baseline = _enter_local_path('Verified baseline portable ZIP')
    if baseline is None:
        return
    output = _enter_local_path('Existing parent folder for local release candidates', directory=True, outside=repo)
    if output is None:
        return
    return repo, git, commit, files, baseline, output


def build_app_only_release(version):
    """Prepare current DPB Python-required ZIPs from an exact trusted source commit."""
    checkout = _review_checkout()
    if checkout is None:
        return
    repo, git = checkout
    worker = 'Prepare-DPB-AppOnlyRelease.py'
    selected = _enter_commit(git, repo, version, 'Full reviewed DPB source commit (Enter cancels): ',
                             WORKER_DIR, (worker,))
    if selected is None:
        return
    commit, files = selected
    baseline = _enter_local_path('Exact public DPB 0.5.0 WinGet-ready ZIP')
    if baseline is None:
        return
    launcher_source = _enter_local_path('Exact public DPB 0.5.0 launcher source ZIP')
    if launcher_source is None:
        return
    output = _enter_local_path('Existing output parent outside the source checkout', directory=True, outside=repo)
    if output is None:
        return
    print('Build Python-required ZIPs from the exact commit; reuse only the pinned reviewed launcher. '
          'No downloads, signing, installation or publication.')
    if ask('Type BUILD APP ONLY (Enter cancels): ') != 'BUILD APP ONLY':
        print('Cancelled. Nothing was built.')
        return
    with tempfile.TemporaryDirectory(prefix='DPB-AppOnlyTools-') as temp:
        path = Path(temp) / worker
        path.write_bytes(files[worker])
        result = subprocess.run([sys.executable, '-I', '-B', str(path), '--repo', str(repo),
                                 '--commit', commit, '--version', version, '--baseline', str(baseline),
                                 '--launcher-source', str(launcher_source), '--output', str(output)], cwd=repo)
    require(result.returncode == 0, 'App-only release build stopped; nothing uploaded.')


def build_local_release(version):
    inputs = _build_inputs(version)
    if inputs is None:
        return
    repo, _, commit, files, baseline, output = inputs
    print(f'Local DPB {version} build from {commit}. CI verification contacts GitHub.')
    print('The worker asks separately before downloading pinned build tools. No upload or install.')
    if ask('Type VERIFY BUILD to start release preflight: ') != 'VERIFY BUILD':
        print('Cancelled. The release build did not start.')
        return
    launch_worker(files, repo, commit, baseline, output)


def _review_checkout():
    if getattr(sys, 'frozen', False) or sys.version_info < (3, 11):
        print('Open the reviewed DPB source checkout with Python 3.11 or newer for this release step.')
        return None
    repo = Path(__file__).resolve().parent.parent
    require((repo / '.git').exists(), 'Open the reviewed DPB Git checkout to review release assets.')
    git = shutil.which('git')
    require(git, 'Git must already be available.')
    return repo, git


def _draft_worker_inputs(version, *, hosted=False, checkout=None):
    checkout = _review_checkout() if checkout is None else checkout
    if checkout is None:
        return None
    repo, git = checkout
    prompt = ('Full tested main commit (Enter to go back): ' if hosted
              else 'Full local release source commit (Enter to go back): ')
    selection = _enter_commit(git, repo, version, prompt, DRAFT_DIR, (DRAFT_WORKER,))
    if selection is None:
        return None
    commit, files = selection
    assets = _enter_local_path('ReleaseAssets folder to check', directory=True)
    if assets is None:
        return None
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


def _ordinary_directory(path):
    info = path.lstat()
    return stat.S_ISDIR(info.st_mode) and not getattr(info, 'st_file_attributes', 0) & 0x400


def _guided_assets(run_dir, *, has_receipt=False):
    # This is a dedicated per-run directory. Never search
    # the user's output directory or parse a filesystem path from worker logs.
    require(_ordinary_directory(run_dir), 'The guided output folder was redirected. Stop and review.')
    children = [path for path in run_dir.iterdir() if not has_receipt or path.name != GUIDED_RECEIPT]
    if not children:
        return None
    require(len(children) == 1 and children[0].name.startswith('DPB-Release-Review-')
            and _ordinary_directory(children[0]), 'Unexpected build output. Stop and review.')
    assets = children[0] / 'ReleaseAssets'
    # The existing builder exits successfully on cancellation, but publishes no
    # local ReleaseAssets directory. Do not run a review or report success.
    if not assets.exists() and not assets.is_symlink():
        return None
    require(_ordinary_directory(assets), 'ReleaseAssets was redirected. Stop and review.')
    return assets


def _guided_names(version):
    require(re.fullmatch(r'(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}', version),
            'Expected an exact three-part DPB version.')
    return (f'Distribution-Package-Builder-v{version}-Windows-x64.exe',
            f'DistributionPackageBuilder-v{version}-Source.zip',
            f'DistributionPackageBuilder-v{version}-Windows-x64-Portable.zip',
            'SHA256SUMS.txt')


def _guided_hashes(assets, version):
    names = _guided_names(version)
    require(_ordinary_directory(assets), 'ReleaseAssets was redirected. Stop and review.')
    require({path.name for path in assets.iterdir()} == set(names),
            'Expected exactly the four reviewed release files.')
    result = {}
    for name in names:
        path = assets / name
        size = regular(path).st_size
        limit = 65_536 if name == 'SHA256SUMS.txt' else 125 * 1024**2
        require(0 < size <= limit, f'Unexpected file size: {name}.')
        result[name] = sha(path)
    return result


def _guided_review(repo, commit, assets, review_files, version):
    print('Running exact-file review locally, without contacting GitHub.')
    require(_run_draft_worker((repo, commit, assets, review_files), version, ('--local-review',)) == 0,
            'Exact-file review failed. Do not upload these files.')


def _guided_remaining():
    print('Still to do: packaged acceptance, private-marker review, and Defender scan. Nothing was uploaded.')


def _run_guided_checks(repo, run_dir, assets, version, expected, *, git, commit):
    from .guided_checks import scan_defender, scan_private, smoke_candidate

    require(sys.platform == 'win32', 'These additional checks require Windows.')
    print('This uses the retained build tools, runs Microsoft Defender, and runs the reviewed EXE with disposable settings.')
    print('Only select a guided folder you built and trust. Nothing is installed or published.')
    if ask('Type RUN LOCAL CHECKS to proceed: ') != 'RUN LOCAL CHECKS':
        print('Additional checks cancelled. The exact-file review remains complete.')
        return False
    try:
        worker = checked_worker_files(git, repo, commit, version, 'dbp', ('guided_privacy.py',))
    except subprocess.TimeoutExpired as err:
        raise CenterError('Git did not finish checking the privacy worker. Do not upload.') from err
    for check, args in (
        (scan_private, (assets, run_dir, repo, worker['guided_privacy.py'])),
        (scan_defender, (assets,)),
        (smoke_candidate, (assets / _guided_names(version)[0], version)),
    ):
        require(_guided_hashes(assets, version) == expected,
                'Reviewed files changed before the next check. Do not upload.')
        check(*args)
    require(_guided_hashes(assets, version) == expected,
            'Reviewed files changed during the checks. Do not upload.')
    print('PASS: Packaged smoke, private-marker review, and Defender checks passed; all four hashes still match.')
    print('This is local evidence only, not an approval to upload or publish.')
    return True


def _read_guided_receipt(run_dir, version):
    path = run_dir / GUIDED_RECEIPT
    require(path.exists() or path.is_symlink(),
            'No guided review receipt. Use a folder from a completed guided build with resume support.')
    require(regular(path).st_size <= 4096, 'Guided review receipt is too large.')
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (ValueError, RecursionError) as err:
        raise CenterError('Guided review receipt is not valid JSON.') from err
    require(isinstance(data, dict) and set(data) == {'schema', 'version', 'commit', 'sha256'}
            and data['schema'] == GUIDED_SCHEMA, 'Unrecognized guided review receipt.')
    require(data['version'] == version, 'Guided review receipt version does not match the selected release.')
    commit = data['commit']
    hashes = data['sha256']
    require(isinstance(commit, str) and re.fullmatch(r'[0-9a-f]{40}', commit),
            'Guided review receipt has an invalid commit.')
    require(isinstance(hashes, dict) and set(hashes) == set(_guided_names(version))
            and all(isinstance(h, str) and re.fullmatch(r'[0-9a-f]{64}', h) for h in hashes.values()),
            'Guided review receipt has invalid file hashes.')
    return commit, hashes


def resume_local_release(version, run_dir=None, *, checks=False):
    """Reverify a completed local review; optional checks require separate consent."""
    checkout = _review_checkout()
    if checkout is None:
        return False
    repo, git = checkout
    if run_dir is None:
        run_dir = prompt_path('Completed DPB-Guided review folder', directory=True)
        if run_dir is None:
            return False
    run_dir = Path(run_dir)
    require(run_dir.is_absolute() and '..' not in run_dir.parts and not str(run_dir).startswith(('\\\\', '//')),
            'Choose a full path to a local guided review folder.')
    require(run_dir.name.startswith('DPB-Guided-'),
            'Select the ordinary DPB-Guided folder, not ReleaseAssets.')
    try:
        # Windows can expand a short path without traversing a redirect. Check
        # each original component for links/reparse points before resolving it.
        for component in (*reversed(run_dir.parents), run_dir):
            if component != component.parent:
                require(_ordinary_directory(component), 'The guided review path contains a redirected folder.')
        resolved = run_dir.resolve(strict=True)
    except (OSError, RuntimeError) as err:
        raise CenterError('Choose an existing, accessible guided review folder.') from err
    require(not str(resolved).startswith(('\\\\', '//')),
            'Choose a local guided review folder, not a network share.')
    run_dir = resolved
    commit, expected = _read_guided_receipt(run_dir, version)
    assets = _guided_assets(run_dir, has_receipt=True)
    require(assets is not None, 'The saved review files are missing.')
    require(_guided_hashes(assets, version) == expected,
            'Reviewed files changed. Stop and review; do not upload.')
    try:
        review_files = checked_worker_files(git, repo, commit, version, DRAFT_DIR, (DRAFT_WORKER,))
    except subprocess.TimeoutExpired as err:
        raise CenterError('Git did not finish checking the local review tool.') from err
    _guided_review(repo, commit, assets, review_files, version)
    require(_guided_hashes(assets, version) == expected,
            'Reviewed files changed during review. Do not upload.')
    print(f'PASS: Resumed DPB v{version} from {commit}; all four reviewed hashes still match.')
    print(f'Reviewed release files: {assets}')
    if checks:
        return _run_guided_checks(repo, run_dir, assets, version, expected, git=git, commit=commit)
    _guided_remaining()
    return True


def prepare_local_release(version, *, checks=False):
    """Guide a local DPB build directly into the existing exact-file reviewer."""
    inputs = _build_inputs(version)
    if inputs is None:
        return False
    repo, git, commit, files, baseline, output = inputs
    try:
        review_files = checked_worker_files(git, repo, commit, version, DRAFT_DIR, (DRAFT_WORKER,))
    except subprocess.TimeoutExpired as err:
        raise CenterError('Git did not finish checking the local review tool.') from err
    print(f'Prepare DPB v{version} locally from {commit}.')
    print(f'Baseline ZIP: {baseline}\nOutput parent: {output}')
    print('Preflight checks GitHub CI. The build worker asks again before downloads and EXE tests.')
    print('This action cannot upload, publish, sign, or install the candidate.')
    if ask('Type VERIFY BUILD to start release preflight: ') != 'VERIFY BUILD':
        print('Cancelled. The release build did not start.')
        return False
    run_dir = Path(tempfile.mkdtemp(prefix='DPB-Guided-', dir=output))
    launch_worker(files, repo, commit, baseline, run_dir)
    assets = _guided_assets(run_dir)
    if assets is None:
        print('No release assets were produced. Exact-file review did not run. Nothing was uploaded.')
        return False
    hashes = _guided_hashes(assets, version)
    _guided_review(repo, commit, assets, review_files, version)
    require(_guided_hashes(assets, version) == hashes,
            'Reviewed files changed during review. Do not upload.')
    receipt = {'schema': GUIDED_SCHEMA, 'version': version, 'commit': commit, 'sha256': hashes}
    with (run_dir / GUIDED_RECEIPT).open('x', encoding='utf-8') as stream:
        json.dump(receipt, stream, indent=2)
        stream.write('\n')
    print(f'PASS: Build and exact-file review complete for DPB v{version}.')
    print(f'Reviewed release files: {assets}')
    print(f'Folder to resume later: {run_dir}')
    if checks:
        return _run_guided_checks(repo, run_dir, assets, version, hashes, git=git, commit=commit)
    _guided_remaining()
    return True


def review_local_release(version):
    inputs = _draft_worker_inputs(version)
    if inputs is None:
        return
    print('Reviewing local files only. No GitHub authentication or uploads.')
    require(_run_draft_worker(inputs, version, ('--local-review',)) == 0,
            'Local release review failed. See the output. Nothing was uploaded.')


def github_draft_release(version):
    checkout = _review_checkout()
    if checkout is None:
        return
    print(f'GitHub draft | DistributionPackageBuilder-CLI | v{version}')
    print(GITHUB_SIGNING_NOTE)
    print('Preview is read-only. Creating a draft needs a separate typed approval. This never publishes.')
    mode = choose([('preview-private', 'Preview a draft in the private repository (read-only)'),
                   ('create-private', 'Preview and offer draft creation in the private repository'),
                   ('preview-public', 'Preview a draft in the public repository (read-only)'),
                   ('create-public', 'Preview and offer draft creation in the public repository'),
                   ('preview-signed-public', 'Preview a public-repo draft using an existing verified tag'),
                   ('create-signed-public', 'Preview and offer a public-repo draft using an existing verified tag')])
    if mode is None:
        return
    signed_object = None
    if '-signed-' in mode:
        signed_object = ask('Exact reviewed annotated tag object SHA (Enter cancels): ')
        if not signed_object:
            return
        require(re.fullmatch(r'[0-9a-f]{40}', signed_object), 'Enter the full lowercase tag object SHA.')
    inputs = _draft_worker_inputs(version, hosted=True, checkout=checkout)
    if inputs is None:
        return
    flags = ('--public-destination',) if mode.endswith('-public') else ()
    if signed_object:
        flags += ('--require-verified-tag-object', signed_object)
    if mode.startswith('create-'):
        flags += ('--create-draft',)
    if _run_draft_worker(inputs, version, flags) != 0:
        if '--create-draft' in flags:
            raise CenterError('GitHub draft operation stopped. If you approved an upload, inspect GitHub before retrying.')
        raise CenterError('GitHub draft preview stopped. Nothing was uploaded.')

GHCR_REPO = 'NathanVarner27/DistributionPackageBuilder-CLI'
GHCR_V044_APPROVAL = 'UPLOAD ghcr.io/nathanvarner27/distributionpackagebuilder-cli:0.4.4'
GHCR_V045_APPROVAL = 'UPLOAD ghcr.io/nathanvarner27/distributionpackagebuilder-cli:0.4.5'
GHCR_V046_APPROVAL = 'UPLOAD ghcr.io/nathanvarner27/distributionpackagebuilder-cli:0.4.6'
GHCR_V047_APPROVAL = 'UPLOAD ghcr.io/nathanvarner27/distributionpackagebuilder-cli:0.4.7'
GHCR_V050_APPROVAL = 'UPLOAD ghcr.io/nathanvarner27/distributionpackagebuilder-cli:0.5.0'
GHCR_EXISTING_PACKAGE_VERSIONS = frozenset(('0.4.5', '0.4.6', '0.4.7', '0.5.0'))
GHCR_WORKFLOWS = {
    '0.4.4': ('dpb-v044-ghcr.yml', GHCR_V044_APPROVAL),
    '0.4.5': ('dpb-v045-ghcr.yml', GHCR_V045_APPROVAL),
    '0.4.6': ('dpb-v046-ghcr.yml', GHCR_V046_APPROVAL),
    '0.4.7': ('dpb-v047-ghcr.yml', GHCR_V047_APPROVAL),
    '0.5.0': ('dpb-v050-ghcr.yml', GHCR_V050_APPROVAL),
}


def ghcr_owner_inventory(gh):
    """Read own public and private package lists without displaying other names."""
    login = subprocess.run([gh, 'api', '--hostname', 'github.com', 'user', '--jq', '.login'],
                           capture_output=True, text=True, timeout=30)
    require(login.returncode == 0 and login.stdout.strip() == 'NathanVarner27',
            'Use the owning GitHub account for the package inventory check.')
    name = 'distributionpackagebuilder-cli'
    found = False
    for visibility in ('private', 'public'):
        result = subprocess.run([
            gh, 'api', '--hostname', 'github.com', '--paginate',
            f'user/packages?package_type=container&visibility={visibility}&per_page=100',
            '--jq', '.[].name',
        ], capture_output=True, text=True, timeout=45)
        require(result.returncode == 0, 'Owner package inventory could not be checked. Nothing dispatched.')
        found = found or name in (line.strip().casefold() for line in result.stdout.splitlines())
    return 'existing-package' if found else 'first-package-verified-absent'


def github_packages_release(version):
    """Queue only a reviewed, version-pinned workflow; never pass a personal token."""
    if version not in GHCR_WORKFLOWS:
        print('No reviewed GitHub Packages workflow is configured for this version.')
        return
    workflow, approval = GHCR_WORKFLOWS[version]
    print('GitHub Packages file bundle: '+approval.removeprefix('UPLOAD '))
    if version == '0.5.0':
        print('Uses only the public Windows ZIP (requires installed Python) and its checksum. No EXE or MSIX.')
    else:
        print('Uses the four existing public GitHub Release files. No rebuild or MSIX.')
    if version in GHCR_EXISTING_PACKAGE_VERSIONS:
        print('Uses the existing package; the version tag must be unused.')
    else:
        print('An absent package may be staged by its exact digest before creating the version tag.')
    print('This does not change package visibility.')
    if ask('Type '+approval+' to dispatch (Enter cancels): ') != approval:
        print('Cancelled. No GitHub request was made.')
        return
    gh = shutil.which('gh')
    require(gh, 'GitHub CLI must already be available and signed in.')
    try:
        check = subprocess.run([gh, 'api', '--hostname', 'github.com', 'repos/'+GHCR_REPO],
                               capture_output=True, text=True, timeout=30)
        require(check.returncode == 0, 'Could not confirm the GitHub Packages destination.')
        info = json.loads(check.stdout)
        require(isinstance(info, dict) and info.get('id') == 1486676457
                and info.get('full_name') == GHCR_REPO and info.get('default_branch') == 'main'
                and info.get('visibility') == 'public',
                'Unexpected GitHub Packages destination. Nothing dispatched.')
        inventory = ghcr_owner_inventory(gh)
        require(version not in GHCR_EXISTING_PACKAGE_VERSIONS or inventory == 'existing-package',
                'The expected existing GitHub package was not listed. Nothing dispatched.')
        result = subprocess.run([
            gh, 'workflow', 'run', workflow, '--repo', 'github.com/'+GHCR_REPO,
            '--ref', 'main', '-f', 'approval='+approval,
            '-f', 'owner_inventory='+inventory,
        ], timeout=30)
    except (json.JSONDecodeError, OSError, subprocess.TimeoutExpired) as err:
        raise CenterError('Could not confirm GitHub Actions dispatch. Check Actions before retrying.') from err
    require(result.returncode == 0, 'Dispatch not confirmed. Check Actions before retrying.')
    print('Package workflow queued. Check Actions for upload and digest readback; it is not yet verified.')
