"""Build four local release candidates from a tested DPB commit. No upload."""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from release_assets import (APP_NOTICE, LIMIT, NOTICE_BUNDLE, add_reviewed_runtime_notices,
                            assemble, digest, embedded_notices, verify_notice_display,
                            names, apache_baseline_notice_files, release_quickstart, sha, verified_notice_files)

SLUG = 'NathanVarner27/DistributionPackageBuilder-CLI'
REPOSITORY_ID = 1486676457
BASELINE_VERSION = '0.4.7'
BASELINE = '59b8971bffff20c4e5d927806b8763e1d547d035f3a5c1a4d41e1ed27b7f2373'
BASE_EXE = '76f44be1225af21ee14c4579afb8abb546165e2ea9ee928f7e1069b80ca6ff58'
PRODUCT = 'Distribution Package Builder'
EXPECTED_TOOLS = (
    'PyInstaller==6.22.1', 'pyinstaller-hooks-contrib==2026.10',
    'altgraph==0.17.5', 'packaging==26.4', 'pefile==2024.8.26',
    'pywin32-ctypes==0.2.3', 'setuptools==84.2.1',
)


ADDED_MODULES_050 = sorted((
    'dbp.channel_variants', 'dbp.everywhere_build_pins', 'dbp.everywhere_github_handoff',
    'dbp.everywhere_variant_pins', 'dbp.github_signature_preflight', 'dbp.github_signing',
    'dbp.guided_checks', 'dbp.market_readiness', 'dbp.release_everywhere',
    'dbp.release_everywhere_rehearsal', 'dbp.store_launcher', 'getpass',
))


def verify_runtime_comparison(report):
    if report['count'] != 181 or report['candidate_count'] != 181 or report['changes']:
        raise ValueError('Bundled runtime files differ from the exact reviewed reference.')
    if (report['baseline_module_count'] != 294 or report['candidate_module_count'] != 306
            or report['modules_removed'] or report['modules_added'] != ADDED_MODULES_050):
        raise ValueError('Bundled Python modules differ from the reviewed 0.5.0 changes.')


def command(args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, timeout=120, **kwargs).stdout


def check_ci(gh, commit, cwd):
    repository = json.loads(command([gh, 'api', '--hostname', 'github.com',
                                     f'repos/{SLUG}'], cwd=cwd, capture_output=True,
                                    text=True, encoding='utf-8'))
    if (repository.get('full_name', '').casefold() != SLUG.casefold()
            or repository.get('id') != REPOSITORY_ID):
        raise ValueError('The intended release repository could not be verified.')
    data = command([gh, 'run', 'list', '--repo', SLUG, '--workflow', 'ci.yml',
                    '--branch', 'main', '--event', 'push', '--commit', commit, '--limit', '3',
                    '--json', 'headSha,status,conclusion,url'], cwd=cwd,
                   capture_output=True, text=True, encoding='utf-8')
    rows = json.loads(data)
    if not rows or not (rows[0].get('status') == 'completed'
                         and rows[0].get('conclusion') == 'success'
                         and rows[0].get('headSha') == commit):
        raise ValueError('The exact commit has no successful main-branch CI run.')
    return rows[0]['url']


def source_entry(source):
    # Preserve the reviewed loader path for earlier tagged source layouts.
    for name in ('scripts/release_prep/dbp_launcher.py', 'dbp_launcher.py'):
        if (source/name).is_file():
            return name
    raise ValueError('The reviewed Windows build entry point is missing.')


def open_source(source_zip, root):
    seen = set()
    total = 0
    root.mkdir()
    with zipfile.ZipFile(source_zip) as archive:
        if len(archive.infolist()) > 5000:
            raise ValueError('Source archive has too many members.')
        for item in archive.infolist():
            name = item.filename.rstrip('/')
            parts = name.split('/')
            if any(not re.fullmatch(r'[A-Za-z0-9_. -]+', p) or
                   p in ('.', '..') or p.endswith(('.', ' ')) or
                   re.match(r'(?i)(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)', p)
                   or p.casefold() == '.git' for p in parts):
                raise ValueError(f'Unsupported Windows source path: {name}')
            if name.casefold() in seen or stat.S_ISLNK(item.external_attr >> 16):
                raise ValueError(f'Duplicate or linked source path: {name}')
            seen.add(name.casefold())
            total += item.file_size
            if total > 150 * 1024**2:
                raise ValueError('Source archive is too large.')
            dest = root.joinpath(*parts)
            if item.is_dir():
                dest.mkdir(parents=True, exist_ok=True)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(item) as r, dest.open('xb') as w:
                    shutil.copyfileobj(r, w)


def copy_baseline_exe(portable, destination):
    with portable.open('rb') as f:
        if digest(f) != BASELINE:
            raise ValueError('The v0.4.7 portable ZIP does not match the approved SHA-256.')
        f.seek(0)
        with zipfile.ZipFile(f) as z:
            entries = [m for m in z.infolist() if m.filename == names(BASELINE_VERSION)[1]]
            if len(entries) != 1 or entries[0].file_size > LIMIT:
                raise ValueError('Expected one reviewed EXE in the baseline.')
            with z.open(entries[0]) as r, destination.open('xb') as w:
                shutil.copyfileobj(r, w)
    if sha(destination) != BASE_EXE:
        raise ValueError('The embedded baseline EXE does not match the published EXE.')


def run(args):
    if sys.platform != 'win32' or sys.implementation.name != 'cpython' or (
        sys.version_info[:3] != (3, 14, 10) or platform.machine().lower() not in ('amd64', 'x86_64')
        or sys.maxsize <= 2**32
    ):
        raise ValueError('Run this with trusted CPython 3.14.10 x64 on Windows.')
    if not re.fullmatch(r'[0-9a-f]{40}', args.commit):
        raise ValueError('Use the full lowercase Git commit SHA.')
    repo = args.repo.resolve(strict=True)
    baseline = args.baseline.resolve(strict=True)
    out = args.output.resolve(strict=True)
    if not out.is_dir() or out.is_relative_to(repo):
        raise ValueError('Choose an existing output folder outside the source repository.')
    git, gh = (shutil.which(n) for n in ('git.exe', 'gh.exe'))
    if not git or not gh:
        raise ValueError('Git and authenticated GitHub CLI must already be available.')
    actual = command([git, '-C', repo, 'rev-parse', '--verify', args.commit+'^{commit}'],
                     capture_output=True, text=True).strip()
    if actual != args.commit:
        raise ValueError('The selected commit did not resolve exactly.')
    ci_url = check_ci(gh, args.commit, repo)
    notices = verified_notice_files(baseline, BASELINE)

    work = Path(tempfile.mkdtemp(prefix='DPB-Release-Review-', dir=out))
    print(f'Local output and logs: {work}', flush=True)
    source = work/'ReviewedSource'
    source_zip = work/'Candidate-Source.zip'
    command([git, '-C', repo, 'archive', '--format=zip', '--output='+str(source_zip), args.commit])
    open_source(source_zip, source)
    project = tomllib.loads((source/'pyproject.toml').read_text(encoding='utf-8'))['project']
    version = project['version']
    names(version)
    if version != '0.5.0':
        raise ValueError('This reviewed runtime comparison is pinned to DPB 0.5.0.')
    notices = add_reviewed_runtime_notices(
        apache_baseline_notice_files(notices, version, source, project.get('license')), source)
    bundle = None
    if APP_NOTICE in notices:
        bundle = work/NOTICE_BUNDLE
        bundle.write_bytes(embedded_notices(notices))

    print(f'Tested commit: {args.commit}\nCI: {ci_url}\nCandidate version: {version}')

    sys.path.insert(0, str(source))
    from dbp.core import VERSION
    from dbp.distribution_discovery import build_metadata
    from dbp.portable_exe import BUILD_TOOLS, PYTHON_VERSION, build, environment, plan_files, smoke, step
    if (VERSION != version or tuple(BUILD_TOOLS) != EXPECTED_TOOLS
            or tuple(PYTHON_VERSION) != (3, 14, 10)):
        raise ValueError('Version or toolchain differs from the approved release inputs.')
    entry = source_entry(source)
    fields = build_metadata(PRODUCT, version, PRODUCT, '')
    fields['ProductVersion'] = version

    old_exe = work/'Approved-Baseline.exe'
    copy_baseline_exe(baseline, old_exe)
    planned = plan_files(source, entry)
    if args.resume:
        build_dir = args.resume.resolve(strict=True)/'WindowsBuild'
        deliverables = build_dir/'Deliverables'
        exe = deliverables/names(version)[1]
        record = json.loads((deliverables/'Build-Review.json').read_text(encoding='utf-8'))
        source_hashes = {row.path: sha(source/row.path) for row in planned}
        if (record.get('source_files') != source_hashes or record.get('sha256') != sha(exe)
                or record.get('name') != exe.name or record.get('product_details') != fields
                or record.get('build_tools') != list(EXPECTED_TOOLS)):
            raise ValueError('Saved build receipt does not match this commit or executable.')
    else:
        print('Local only. Approval downloads pinned build tools from PyPI and runs the candidate'
              ' with --help and, when included, --licenses.')
        if input('Type BUILD RELEASE to proceed: ') != 'BUILD RELEASE':
            print('Cancelled. No build tools installed and no candidate EXE run.')
            return
        build_dir = work/'WindowsBuild'
        build_dir.mkdir()
        deliverables, exe, record = build(Path(sys.executable), source, entry, build_dir,
                                          fields, planned, release_notice_file=bundle)
    venv_python = build_dir/'BuildTools'/'Scripts'/'python.exe'
    result = command([venv_python, '-I', '-B', HERE/'inventory_probe.py', old_exe, exe,
                      *([bundle] if bundle else [])],
                     cwd=work, capture_output=True, text=True, encoding='utf-8')
    inventory = json.loads(result)
    (work/'Runtime-Comparison.json').write_text(json.dumps(inventory, indent=2)+'\n', encoding='utf-8')
    verify_runtime_comparison(inventory)
    if args.resume:
        if input('Type TEST EXE to test candidate help and included license display: ') != 'TEST EXE':
            print('Cancelled. Candidate EXE was not run.')
            return
        smoke_dir = work/'ResumeSmoke'
        smoke_stage = smoke_dir/'Deliverables'
        smoke_stage.mkdir(parents=True)
        exe = Path(shutil.copyfile(exe, smoke_stage/exe.name))
    else:
        smoke_dir = build_dir
    smoke(exe, record)
    help_log = (smoke_dir/'HelpTest'/'Help.txt').read_text(encoding='utf-8', errors='replace')
    if not re.search(r'\bCLI v'+re.escape(version)+r'\b', help_log):
        raise ValueError('The executable help did not report the expected CLI version.')

    if bundle:
        license_log = work/'License-Display.txt'
        isolated = work/'LicenseTest'
        step([exe, '--licenses'], isolated, environment(isolated), license_log, 'License display check', 90)
        if license_log.stat().st_size > 16 * 1024**2 or sha(exe) != record['sha256']:
            raise ValueError('The license display test output or executable hash was unexpected.')
        verify_notice_display(license_log.read_bytes(), bundle.read_bytes())
        print('PASS: The EXE embeds and displays the reviewed licenses and notices.')

    assets = work/'ReleaseAssets'
    quickstart = work/'Release-Quick-Start.txt'
    with quickstart.open('x', encoding='utf-8', newline='\n') as output:
        output.write(release_quickstart(version))
    hashes = assemble(version, source_zip, exe, record['sha256'], quickstart, notices, assets)
    print(f'PASS: {inventory["count"]} bundled runtime files matched the verified v0.4.7 EXE.')
    print('PASS: Exactly the 12 reviewed Python modules were added; none were removed.')
    print('PASS: Help, portable ZIP readback, and checksums verified.')
    print(f'Release candidates: {assets}')
    for n, h in hashes.items():
        print(f'{h}  {n}')
    print('Nothing signed, scanned with Defender, installed, uploaded, or published.')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', type=Path, required=True)
    p.add_argument('--commit', required=True)
    p.add_argument('--baseline', type=Path, required=True, help='Verified v0.4.7 portable ZIP')
    p.add_argument('--resume', type=Path, help='Reuse a previous local build with a matching receipt')
    p.add_argument('--output', type=Path, required=True, help='Existing local directory for a new review folder')
    try:
        run(p.parse_args())
    except (ValueError, OSError, KeyError, RuntimeError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        raise SystemExit(f'Stopped: {error}. No upload or publication was attempted.') from None
