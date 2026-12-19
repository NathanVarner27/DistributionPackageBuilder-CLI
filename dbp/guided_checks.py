"""Opt-in Windows checks for a locally reviewed DPB candidate."""
import getpass
import json
import os
from pathlib import Path
import subprocess
import tempfile

from .distribution_center import CenterError, require
from .static_tools import regular


# Use the system copy of Windows PowerShell and pass the folder as data.
DEFENDER = r"""
$ErrorActionPreference = 'Stop'
try {
    if (-not (Get-MpComputerStatus).AntivirusEnabled) { throw 'Defender Antivirus is disabled.' }
    $folder = $env:DPB_GUIDED_SCAN_FOLDER
    $since = Get-Date
    Start-MpScan -ScanType CustomScan -ScanPath $folder -ErrorAction Stop
    $detections = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object {
        $_.InitialDetectionTime -ge $since -or
            (@($_.Resources) -join ' ').IndexOf($folder, [StringComparison]::OrdinalIgnoreCase) -ge 0
    })
    if ($detections.Count) { throw 'Defender reported a detection. Check Windows Protection History.' }
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
exit 0
"""


def _run(args, error, *, cwd, timeout, **options):
    try:
        result = subprocess.run([str(arg) for arg in args], cwd=cwd, timeout=timeout, **options)
    except (OSError, subprocess.TimeoutExpired) as problem:
        raise CenterError(error) from problem
    require(result.returncode == 0, error)


def scan_private(assets, run, repo, worker):
    # The venv comes from the operator's own approved, retained guided build.
    from .self_release import _ordinary_directory

    work = assets.parent
    for part in ('WindowsBuild', 'BuildTools', 'Scripts'):
        work /= part
        require(work.exists() and _ordinary_directory(work),
                'Pinned build tools are missing or redirected. Keep the guided build folder intact.')
    python = work / 'python.exe'
    require(python.exists(), 'Pinned build Python is missing. Keep the guided build folder intact.')
    regular(python)
    # Execute only the pinned commit bytes, never a live checkout copy.
    try:
        username = getpass.getuser()
    except OSError as problem:
        raise CenterError('Windows username is missing. Run the review from your normal account.') from problem
    require(bool(username.strip()), 'Windows username is missing. Do not upload.')
    env = {**os.environ, 'USERNAME': username}
    with tempfile.TemporaryDirectory(prefix='DPB-PrivacyTools-') as folder:
        probe = Path(folder) / 'guided_privacy.py'
        probe.write_bytes(worker)
        _run((python, '-I', '-B', probe, assets, repo, run),
             'Private-marker scan did not pass. Do not upload.', cwd=repo, timeout=180, env=env)


def scan_defender(assets):
    system = Path(os.environ.get('SystemRoot', 'C:/Windows'))
    powershell = system / 'System32' / 'WindowsPowerShell' / 'v1.0' / 'powershell.exe'
    env = {**os.environ, 'DPB_GUIDED_SCAN_FOLDER': str(assets)}
    print('Scanning the reviewed folder with Microsoft Defender...')
    _run((powershell, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', DEFENDER),
         'Defender did not return a clean result. Review the output; do not upload.',
         cwd=assets.parent, timeout=1200, env=env)
    print('PASS: Defender reported no matching detections.')


def smoke_candidate(exe, version):
    previous = '0.0.1' if version != '0.0.1' else '0.0.0'
    old_key, new_key = f'copy test | {previous}', f'copy test | {version}'
    fixture = {'version': 1, 'applications': {old_key: {
        'meta': {'name': 'Copy Test', 'version': previous, 'publisher': 'Test Publisher'},
        'channels': {
            'github': {'id': 'example/test', 'version': f'v{previous}', 'check': {'status': 'Public listing confirmed'}},
            'scoop': {'id': 'example/test', 'version': previous, 'package': 'dpb', 'ref': 'main'},
            'winget': {'id': 'Example.Test', 'version': previous, 'private': 'Approved', 'review': '123'},
        },
        'artifacts': [],
    }}}
    with tempfile.TemporaryDirectory(prefix='DPB-GuidedSmoke-') as directory:
        root = Path(directory)
        settings = root / 'DBP' / 'DistributionCenter' / 'Applications.json'
        settings.parent.mkdir(parents=True)
        original = json.dumps(fixture).encode('utf-8')
        settings.write_bytes(original)
        env = {**os.environ, 'APPDATA': directory, 'LOCALAPPDATA': directory}
        inputs = ['25', '2', 'Copy Test', version, '2']

        def launch(*tail):
            _run((exe,), 'Packaged copy/cancel smoke test did not complete.',
                 cwd=root, timeout=120, env=env, input='\n'.join(inputs + list(tail)) + '\n',
                 text=True, encoding='utf-8', errors='replace', stdout=subprocess.DEVNULL)

        launch('0', '0')
        require(settings.read_bytes() == original, 'Packaged Cancel changed the disposable settings.')
        launch('COPY SETUP', '0', '0')
        try:
            records = json.loads(settings.read_text(encoding='utf-8'))['applications']
            old, new = records[old_key], records[new_key]
            channels = new['channels']
        except (OSError, ValueError, KeyError, TypeError) as problem:
            raise CenterError('Packaged Copy setup did not save the disposable profile.') from problem
        require(old['channels']['winget'].get('private') == 'Approved'
                and new['meta'].get('publisher') == 'Test Publisher'
                and channels['github'].get('version') == f'v{version}'
                and not channels['github'].get('check')
                and channels['scoop'].get('version') == version
                and channels['scoop'].get('package') == 'dpb'
                and not channels['winget'].get('private')
                and not channels['winget'].get('review')
                and new['artifacts'] == [], 'Packaged Copy setup did not match the disposable test expectations.')
    print('PASS: Packaged Copy setup and Cancel worked in a disposable profile.')
