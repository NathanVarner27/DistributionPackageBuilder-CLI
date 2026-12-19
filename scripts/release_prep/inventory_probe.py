"""Fingerprint bundled runtime files without executing the packaged app."""
import hashlib
import importlib.util
import io
import zipfile
import json
import sys
from pathlib import Path, PurePosixPath

from PyInstaller.archive.readers import CArchiveReader


def base_members(raw):
    output = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        items = z.infolist()
        if not 0 < len(items) <= 2500 or sum(i.file_size for i in items) > 32 * 1024**2:
            raise ValueError('Unexpected base-library archive size.')
        for item in items:
            name = item.filename.replace(chr(92), '/')
            parts = name.split('/')
            if (not name.endswith('.pyc') or any(p in ('', '.', '..') or ':' in p for p in parts)
                    or name.casefold() in output):
                raise ValueError(f'Unexpected base-library member: {name}')
            data = z.read(item)
            if len(data) < 17 or data[:4] != importlib.util.MAGIC_NUMBER:
                raise ValueError(f'Unexpected Python bytecode: {name}')
            output[name.casefold()] = hashlib.sha256(data).hexdigest()
    return output


def inventory(path, notice_bytes=None):
    archive = CArchiveReader(path)
    output = {}
    total = 0
    found_notices = False
    for name, (_, _, size, _, kind) in archive.toc.items():
        key = name.replace(chr(92), '/').casefold()
        suffix = PurePosixPath(key).suffix
        if key == 'dpb-release-licenses.txt' and notice_bytes is not None:
            # The reviewed Windows build labels this data file 'b'; other builds
            # use 'x'. Both must match the approved size and bytes exactly.
            if (found_notices or kind not in ('b', 'x') or size != len(notice_bytes)
                    or archive.extract(name) != notice_bytes):
                raise ValueError('Embedded release licenses do not match the approved texts.')
            found_notices = True
            continue
        if not (kind in ('b', 'x', 'n', 'd') or suffix in ('.dll', '.pyd')):
            continue
        if kind not in ('b', 'x') or key in output or not 0 <= size <= 64 * 1024**2:
            raise ValueError(f'Unexpected runtime archive member: {name}')
        total += size
        if total > 150 * 1024**2 or len(output) >= 5000:
            raise ValueError('Runtime inventory is too large.')
        raw = archive.extract(name)
        if len(raw) != size:
            raise ValueError(f'Runtime member size differs: {name}')
        if key == 'base_library.zip':
            # Compare every module byte-for-byte, ignoring only ZIP metadata/order.
            output.update((f'base_library.zip::{n}', h) for n, h in base_members(raw).items())
            output[key] = 'member-by-member'
        else:
            output[key] = hashlib.sha256(raw).hexdigest()
    if notice_bytes is not None and not found_notices:
        raise ValueError('Embedded release licenses were not found.')
    if 'python314.dll' not in output:
        raise ValueError('Bundled Python runtime was not found.')
    return output


def module_names(path):
    archive = CArchiveReader(path)
    entries = [(name, info) for name, info in archive.toc.items() if info[-1] == 'z']
    if len(entries) != 1 or not 0 < entries[0][1][2] <= 64 * 1024**2:
        raise ValueError('Expected one bounded embedded Python module archive.')
    names = list(archive.open_embedded_archive(entries[0][0]).toc)
    if (not 0 < len(names) <= 2500 or any(
            not isinstance(n, str) or len(n) > 250 or
            not all(part.isidentifier() for part in n.split('.')) for n in names)):
        raise ValueError('Invalid embedded Python module inventory.')
    return set(names)


def compare(baseline, candidate, notice_bytes=None):
    reference = CArchiveReader(baseline).extract('DPB-RELEASE-LICENSES.txt')
    if hashlib.sha256(reference).hexdigest() != 'd2f8292c86cf32ef25835bd9aa2cf698daa26cdd756e2e4c775e1b7c01ba405a':
        raise ValueError('The reference embedded notice does not match the reviewed bytes.')
    first = inventory(baseline, reference)
    second = inventory(candidate, notice_bytes)
    before = module_names(baseline)
    after = module_names(candidate)
    changes = {n: [first.get(n), second.get(n)] for n in sorted(first.keys() | second.keys())
               if first.get(n) != second.get(n)}
    return {'count': len(first), 'candidate_count': len(second), 'changes': changes,
            'baseline_module_count': len(before), 'candidate_module_count': len(after),
            'modules_added': sorted(after - before), 'modules_removed': sorted(before - after)}


if __name__ == '__main__':
    if len(sys.argv) not in (3, 4):
        raise SystemExit('Expected baseline, candidate and optional reviewed license bundle.')
    notice = Path(sys.argv[3]).read_bytes() if len(sys.argv) == 4 else None
    print(json.dumps(compare(sys.argv[1], sys.argv[2], notice), sort_keys=True))
