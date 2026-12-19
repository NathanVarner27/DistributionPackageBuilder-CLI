"""Bounded, offline release review. Reports are evidence, never approval."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import stat
import zipfile
import zlib

from .distribution_safety import BLOCK, PATTERNS, linked

MAX_ARTIFACTS = 8
MAX_ARTIFACT = 150 * 1024**2
MAX_SCAN_BYTES = 96 * 1024**2
MAX_MEMBER = 4 * 1024**2
MAX_MEMBERS = 5000
ARCHIVES = {'.zip', '.msix', '.appx', '.whl', '.nupkg'}
OPAQUE = {'.exe', '.dll', '.pyd', '.tgz', '.gz', '.7z', '.msi', '.pyz', '.bin',
          '.appxbundle', '.msixbundle'}
SUPPORTED = ARCHIVES | {'.exe', '.msi', '.tgz', '.msixbundle', '.appxbundle'}
NATIVE = OPAQUE | {'.lib', '.so', '.dylib'}
NOT_CHECKED = {
    'gitleaks': 'Run the existing local secret scanner on reviewed source and expanded deliverables.',
    'syft': 'Produce an inventory for the final artifact and compare it with the bundled runtime.',
    'trivy': 'Review database freshness, run the scoped scanner, and verify coverage.',
    'defender': 'Scan the exact final Windows deliverables.',
    'licenses_and_provenance': 'Review bundled notices and source-to-artifact identity.',
    'channel_verification': 'Check applicable manifest, signing, clean-machine and provider requirements.',
}


def _ordinary(path, *, existing=True):
    p = Path(path)
    if '..' in p.parts or str(p).startswith(('//', '\\\\')):
        raise ValueError('Use an ordinary local path.')
    if (p.drive and not p.is_absolute()) or any(':' in part for part in p.parts if part != p.anchor):
        raise ValueError('Use an ordinary local path.')
    p = p.absolute()
    for parent in p.parents:
        if linked(parent) or not parent.is_dir():
            raise ValueError('Linked or invalid parent folder.')
    if existing and (linked(p) or not stat.S_ISREG(p.lstat().st_mode)):
        raise ValueError('Select an ordinary file.')
    return p


def _hits(data, findings):
    for rule, pattern in (PATTERNS | {'personal-path-slash': rb"(?i)(?:[a-z]:/Users/|/home/)[^/\r\n]+/"}).items():
        if re.search(pattern, data):
            findings[rule] += 1


def _archive(stream, findings):
    skipped = checked = total = 0
    with zipfile.ZipFile(stream) as z:
        members = z.infolist()
        if not members or len(members) > MAX_MEMBERS:
            raise ValueError('Archive inventory is empty or too large.')
        seen = set()
        _hits(z.comment, findings)
        for item in members:
            name = item.orig_filename.rstrip('/')
            parts = name.split('/')
            key = name.casefold()
            mode = stat.S_IFMT(item.external_attr >> 16) if item.create_system == 3 else 0
            if (not name or len(name) > 1024 or len(parts) > 32
                    or any(not part or part in {'.', '..'} or part.endswith(('.', ' '))
                           or re.search(r'[<>:"\\|?*\x00-\x1f]', part) for part in parts)
                    or key in seen or mode not in (0, stat.S_IFREG, stat.S_IFDIR)
                    or item.flag_bits & 1):
                findings['unsafe-or-unreadable-archive-member'] += 1
                continue
            seen.add(key)
            _hits(name.encode('utf-8'), findings)
            _hits(item.comment, findings)
            leaf = parts[-1].lower()
            ext = Path(leaf).suffix
            if leaf in BLOCK or leaf.startswith('.env.') or ext in {'.pfx','.p12','.pem','.key','.kdbx'}:
                findings['sensitive-filename'] += 1
            if item.is_dir():
                continue
            if ext in ARCHIVES | NATIVE or item.file_size > MAX_MEMBER or total + item.file_size > MAX_SCAN_BYTES:
                skipped += 1
                continue
            with z.open(item) as member:
                data = member.read(MAX_MEMBER + 1)
            if len(data) != item.file_size:
                raise ValueError('Archive size did not match its inventory.')
            total += len(data)
            if data.startswith((b'\xff\xfe', b'\xfe\xff')):
                data = data.decode('utf-16').encode('utf-8')
            elif b'\x00' in data:
                # Binary payloads and UTF-16 text need their dedicated review.
                skipped += 1
                continue
            _hits(data, findings)
            checked += 1
    return checked, skipped


def _digest(stream, expected_size):
    h = hashlib.sha256()
    rest = expected_size
    while rest:
        block = stream.read(min(rest, 1024 ** 2))
        if not block:
            raise ValueError('Selected file shrank during review.')
        rest -= len(block)
        h.update(block)
    if stream.read(1):
        raise ValueError('Selected file grew during review.')
    return h.hexdigest()


def evaluate(paths):
    paths = list(paths)
    if not 1 <= len(paths) <= MAX_ARTIFACTS:
        raise ValueError('Choose between 1 and 8 exact local release files.')
    results, seen = [], set()
    for number, selection in enumerate(paths, 1):
        kind = Path(selection).suffix.lower()
        if kind not in SUPPORTED:
            raise ValueError('Choose a release archive, EXE, or installer file.')
        row = {'file': number, 'format': kind[1:], 'sha256': None, 'bytes': None,
               'status': 'Blocked', 'text_entries_checked': 0, 'entries_not_checked': 0, 'findings': {}}
        results.append(row)
        findings = Counter()
        try:
            p = _ordinary(selection)
            if p in seen:
                raise ValueError('Duplicate file.')
            seen.add(p)
            with p.open('rb') as stream:
                size = stream.seek(0, 2)
                if not 0 < size <= MAX_ARTIFACT:
                    raise ValueError('File too large or empty.')
                stream.seek(0)
                sha = _digest(stream, size)
                row.update(sha256=sha, bytes=size)
                _hits(p.name.encode('utf-8'), findings)
                if kind in ARCHIVES:
                    stream.seek(0)
                    checked, skipped = _archive(stream, findings)
                    row.update(text_entries_checked=checked, entries_not_checked=skipped)
                else:
                    row['entries_not_checked'] = 1
                stream.seek(0)
                if _digest(stream, size) != sha:
                    findings['artifact-changed-during-review'] += 1
            if _ordinary(p).stat().st_size != size:
                findings['artifact-changed-during-review'] += 1
        except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, zlib.error, EOFError):
            findings['could-not-inspect-selected-file'] += 1
        row['findings'] = dict(sorted(findings.items()))
        if not findings:
            row['status'] = ('Passed for checked text only' if row['text_entries_checked']
                             else 'Not checked (file fingerprint only)')
    return {
        'schema': 'dpb-market-readiness-review-v1',
        'checked_at_utc': datetime.now(timezone.utc).isoformat(),
        'status': 'Blocked' if any(r['findings'] for r in results) else 'Additional checks required',
        'artifacts': results,
        'additional_checks': {tool: {'status': 'Not checked', 'next': note}
                              for tool, note in NOT_CHECKED.items()},
        'release_ready': False,
        'scope': 'Offline bounded inspection; private paths, filenames and matched text omitted.',
    }


def export(report, destination):
    p = _ordinary(destination, existing=False)
    if p.suffix.lower() != '.json':
        raise ValueError('Choose a new .json report file.')
    with p.open('x', encoding='utf-8') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')


def compare(report, earlier, now=None):
    # A report may be reviewed or supplied by anyone. Matching is not approval.
    now = now or datetime.now(timezone.utc)
    p = _ordinary(earlier)
    if p.stat().st_size > 128_000:
        raise ValueError('Saved readiness report is too large.')
    data = json.loads(p.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or data.get('schema') != report['schema']:
        raise ValueError('Expected a DPB Market Readiness report.')
    old = data.get('artifacts')
    if (not isinstance(old, list) or not 1 <= len(old) <= MAX_ARTIFACTS
            or any(not isinstance(row, dict) or not isinstance(row.get('sha256'), str)
                   or not re.fullmatch(r'[0-9a-f]{64}', row['sha256']) for row in old)):
        raise ValueError('Saved report does not identify a complete set of exact files.')
    try:
        recorded_at = datetime.fromisoformat(data['checked_at_utc'])
        age = (now - recorded_at).total_seconds()
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError('Saved report date is invalid.') from exc
    same = sorted(row['sha256'] for row in old) == sorted(row['sha256'] or '' for row in report['artifacts'])
    state = ('Files changed' if not same else 'Report too old or future-dated'
             if not 0 <= age <= 86400 else 'Exact files match')
    report['prior_report'] = state
    if state != 'Exact files match':
        report['status'] = 'Blocked'
    return report


def menu(pins=None):
    print('\nMarket Readiness | local only | no scanners launched or files uploaded')
    paths, expected = [], []
    if pins and input('Review this queue’s three pinned files? (Y/Enter to pick files): ').strip().lower() == 'y':
        root = Path(pins['receipt']).parent
        for info in pins['files'].values():
            paths.append(root / info['file'])
            expected.append(info['sha256'])
    else:
        for _ in range(MAX_ARTIFACTS):
            path = input('Exact release file path (Enter to finish or cancel): ').strip().strip('"')
            if not path:
                break
            paths.append(path)
    if not paths:
        return
    try:
        report = evaluate(paths)
        if expected:
            match = expected == [row['sha256'] for row in report['artifacts']]
            report['queue_pin'] = 'Exact pinned files match' if match else 'Pinned files changed'
            if not match:
                report['status'] = 'Blocked'
        print(json.dumps(report, indent=2))
        target = input('Export this redacted JSON to a new local path (Enter skips): ').strip().strip('"')
        if target:
            export(report, target)
            print('Redacted report saved. No publishing approval recorded.')
    except (OSError, ValueError):
        print('Market readiness stopped. Check the selected local files or choose a new report path.')
