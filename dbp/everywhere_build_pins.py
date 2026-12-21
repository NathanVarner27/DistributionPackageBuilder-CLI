"""Bind the exact files from a private DPB test build to an offline queue."""
import hashlib
from io import BytesIO
import json
from pathlib import Path, PureWindowsPath
import re
from zipfile import BadZipFile, ZipFile

from .distribution_center import CenterError, ask, prompt_path, require
from .everywhere_variant_pins import DPB_NAME, checked_stat, read_local
from .release_everywhere import DPB_GITHUB
from .windows_release import _verify_x64_exe
from .core import GPBError

RECEIPT = 'Private-Candidate-Review.json'
DIGEST = re.compile(r'[0-9a-f]{64}\Z')
VERSION = re.compile(r'(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}\Z')
LIMIT = 96 * 1024 * 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path, limit=128_000):
    raw = read_local(path, limit)
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise CenterError('Private candidate receipt could not be read.') from exc
    require(isinstance(value, dict), 'Private candidate receipt has an invalid format.')
    return value, sha(raw)


def inspect(profile, row, path):
    version = profile['meta']['version']
    require(profile['meta']['name'].strip().casefold() == DPB_NAME and VERSION.fullmatch(version),
            'Select a three-part Distribution Package Builder release.')
    require(row['key'] == 'github' and row['listing'] == DPB_GITHUB and row['version'] == 'v' + version,
            'Private build pins are for the exact DPB GitHub Release listing and tag only.')
    path = Path(path)
    require(path.name == RECEIPT and not str(path).startswith(('\\\\', '//')), 'Choose the local private candidate receipt.')
    checked_stat(path.parent)
    item, receipt_sha = read_json(path)
    require(item.get('version') == version and item.get('help_smoke') == 'passed'
            and item.get('uploaded') is False and item.get('signed') is False
            and item.get('store_candidate') is False,
            'Receipt does not describe an unsigned, locally tested DPB build for this version.')
    exe_name = f'Distribution-Package-Builder-v{version}-Windows-x64.exe'
    exe_parts = ('WindowsBuild', 'Deliverables', exe_name)
    exe_rel = item.get('exe')
    require(isinstance(exe_rel, str) and PureWindowsPath(exe_rel).parts == exe_parts,
            'Unexpected Windows EXE name or location in the receipt.')
    source_name = f'DPB-{version}-private-source.zip'
    portable_name = f'DPB-{version}-private-portable.zip'
    require(item.get('source_zip') == source_name and item.get('portable_zip') == portable_name,
            'Unexpected source ZIP or portable ZIP name in the receipt.')
    root = path.parent
    checked_stat(root / 'WindowsBuild')
    output = root / 'WindowsBuild' / 'Deliverables'
    checked_stat(output)
    exe = output / exe_name
    files = (
        ('source ZIP', root / source_name, item.get('source_zip_sha256')),
        ('Windows EXE', exe, item.get('exe_sha256')),
        ('portable ZIP', root / portable_name, item.get('portable_zip_sha256')),
    )
    pinned = {}
    portable = None
    for role, file, expected in files:
        data = read_local(file, LIMIT)
        require(isinstance(expected, str) and DIGEST.fullmatch(expected) and sha(data) == expected,
                f'The {role} bytes no longer match the private build receipt.')
        pinned[role] = {'file': file.relative_to(root).as_posix(), 'sha256': expected, 'size':len(data)}
        if role == 'portable ZIP':
            portable = data
    try:
        _verify_x64_exe(exe)
    except GPBError as exc:
        raise CenterError('Private candidate is not a Windows x64 EXE.') from exc
    report, build_sha = read_json(output / 'Build-Review.json', 512_000)
    require(report.get('schema') == 'dpb-portable-exe-review-v1' and report.get('name') == exe_name
            and report.get('sha256') == item['exe_sha256'] and report.get('signed') is False
            and report.get('help_smoke') == 'Passed with a temporary profile and restricted PATH',
            'The EXE build review does not match the private candidate.')
    try:
        with ZipFile(BytesIO(portable)) as archive:
            members = archive.infolist()
            require(len(members) == 3 and {m.filename for m in members} ==
                    {exe_name, 'SHA256SUMS.txt', 'WINDOWS-QUICK-START.txt'}
                    and sum(m.file_size for m in members) <= LIMIT,
                    'Unexpected portable ZIP contents.')
            require(archive.testzip() is None and sha(archive.read(exe_name)) == item['exe_sha256'],
                    'Portable ZIP does not contain the reviewed EXE.')
    except (BadZipFile, RuntimeError) as exc:
        raise CenterError('The portable ZIP could not be verified.') from exc
    return {'receipt': str(path.resolve()), 'receipt_sha256': receipt_sha, 'build_receipt_sha256': build_sha,
            'listing': row['listing'], 'tag': row['version'], 'files': pinned, 'private_candidate': True}


def validate(profile, rows, pin):
    require(isinstance(pin, dict) and isinstance(pin.get('receipt'), str), 'Saved private build pin is invalid.')
    row = next((r for r in rows if r['key'] == 'github'), None)
    require(row is not None, 'The pinned GitHub destination was removed.')
    try:
        actual = inspect(profile, row, pin['receipt'])
    except (OSError, ValueError) as exc:
        raise CenterError(f'Private build files failed recheck; queue progress unchanged. {exc}') from exc
    require(actual == pin, 'Private build bytes or receipt changed; queue progress unchanged.')


def menu(profile, rows):
    row = next((r for r in rows if r['key'] == 'github'), None)
    require(row is not None, 'Link the exact DPB GitHub Releases listing first.')
    path = prompt_path('Private candidate review receipt')
    if path is None:
        return None
    pin = inspect(profile, row, path)
    print('Private files for ' + pin['listing'] + '@' + pin['tag'])
    for role, record in pin['files'].items():
        print(f"{role}: {record['file']} | SHA-256: {record['sha256']}")
    if ask('Type PIN PRIVATE BUILD to keep these checksums in the offline queue (Enter cancels): ') != 'PIN PRIVATE BUILD':
        print('Cancelled. No build pinned.')
        return None
    print('Pinned 3 private build files. Not signed or approved for a public upload.')
    return pin
