"""Read and pin a DPB source variant. These pins never authorize uploads."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from zipfile import BadZipFile, ZipFile

from . import channel_variants as cv
from .distribution_center import CHANNELS, CenterError, ask, choose, prompt_path, require

HEX = re.compile(r'[0-9a-f]{64}\Z')
DPB_NAME = 'distribution package builder'


def checked_stat(path):
    info = path.lstat()
    require(not stat.S_ISLNK(info.st_mode) and
            not getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0),
            'Variant files and folders must not be links or reparse points.')
    return info


def read_local(path, limit):
    info = checked_stat(path)
    require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, 'Variant file exceeds its size limit or is not a regular file.')
    with path.open('rb') as handle:
        data = handle.read(limit + 1)
    require(len(data) == info.st_size, 'Variant file size changed while it was checked.')
    return data


def tree(root):
    require(stat.S_ISDIR(checked_stat(root).st_mode), 'The saved source folder is missing.')
    hashes, mapped = {}, {}
    count, remaining = 0, cv.LIMIT
    def unreadable(exc):
        raise exc

    for parent, dirs, files in os.walk(root, followlinks=False, onerror=unreadable):
        for name in [*dirs, *files]:
            count += 1
            require(count <= 6000, 'Too many entries in the saved source folder.')
            checked_stat(Path(parent) / name)
        for name in files:
            path = Path(parent) / name
            rel = path.relative_to(root).as_posix()
            data = read_local(path, remaining)
            remaining -= len(data)
            hashes[rel] = hashlib.sha256(data).hexdigest()
            if rel in cv.FILES:
                mapped[rel] = data
    inventory = json.dumps(hashes, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode('ascii')
    return hashlib.sha256(inventory).hexdigest(), mapped


def zip_source(path, expected):
    content = read_local(path, cv.LIMIT)
    digest = hashlib.sha256(content).hexdigest()
    require(digest == expected, 'Variant ZIP checksum does not match the review receipt.')
    from io import BytesIO
    mapped = {}
    try:
        with ZipFile(BytesIO(content)) as archive:
            for member, name in cv.members(archive):
                if name in cv.FILES:
                    require(member.file_size < 1024 * 1024, 'Mapped variant file is too large.')
                    mapped[name] = archive.read(member)
    except BadZipFile as exc:
        raise CenterError('The reviewed source ZIP is not readable.') from exc
    return digest, mapped


def inspect(profile, row, path):
    require(profile['meta']['name'].strip().casefold() == DPB_NAME, 'Source variant pins currently support DPB only.')
    key = row['key']
    require(key in cv.BUILTIN[1:] and row['listing'] and row['version'], 'Choose a linked DPB destination with an exact version.')
    version = profile['meta']['version']
    require(cv.VERSION.fullmatch(version), 'Select a three-part DPB application version.')
    channel_version = row['version']
    accepted_version = {'github': {version, 'v' + version}, 'store': {version + '.0'}}.get(key, {version})
    require(channel_version in accepted_version, 'The destination version does not match the DPB version mapping.')
    path = Path(path)
    require(path.name == 'Variant-Review.json' and not str(path).startswith(('\\\\', '//')),
            'Choose a locally generated Variant-Review.json receipt.')
    checked_stat(path.parent)
    raw = read_local(path, 64_000)
    try:
        info = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise CenterError('The variant receipt could not be read.') from exc
    label = CHANNELS[key][0]
    require(isinstance(info, dict) and info.get('new_version') == version and info.get('source_label') == label,
            'Receipt version or source label belongs to a different channel.')
    require(isinstance(info.get('source_commit'), str) and cv.COMMIT.fullmatch(info['source_commit'])
            and info.get('mode') in ('source', 'zip') and info.get('installed') is False
            and info.get('published') is False, 'The file is not a recognized local DPB variant receipt.')
    expected_name = 'source' if info['mode'] == 'source' else f'DPB-{version}-{key}-review-source.zip'
    require(info.get('artifact') == expected_name, 'Unexpected variant artifact name.')
    artifact = path.parent / expected_name
    if info['mode'] == 'zip':
        digest, mapped = zip_source(artifact, info.get('zip_sha256'))
    else:
        digest, mapped = tree(artifact)
    changes = info.get('changed_files')
    require(set(mapped) == set(cv.FILES) and isinstance(changes, dict) and 'dbp/cli.py' in changes
            and set(changes) <= set(mapped), 'Variant receipt is missing its mapped file checksums.')
    for name, expected in changes.items():
        require(isinstance(expected, str) and HEX.fullmatch(expected)
                and hashlib.sha256(mapped[name]).hexdigest() == expected, 'A mapped source file no longer matches the review receipt.')
    core = mapped['dbp/core.py'].decode('utf-8', errors='replace')
    cli = mapped['dbp/cli.py'].decode('utf-8', errors='replace')
    project = mapped['pyproject.toml'].decode('utf-8', errors='replace')
    sections = list(re.finditer(r'^\[([^\]\r\n]+)\][ \t]*(?=\r?$)', project, re.M))
    targets = [i for i, section in enumerate(sections) if section[1] == 'project']
    require(len(targets) == 1, 'The reviewed source needs one [project] section.')
    i = targets[0]
    project_main = project[sections[i].end():sections[i+1].start() if i + 1 < len(sections) else len(project)]
    banner = re.findall(r'^BANNER = "Distribution Package Builder \| Safety [A-Za-z0-9]+ \| CLI v" \+ VERSION \+ ("[^"]*")(?=\r?$)', cli, re.M)
    require(cv.CORE_VERSION.findall(core) == [version] and cv.PROJECT_VERSION.findall(project_main) == [version]
            and banner == [json.dumps(' | Source: ' + label)], 'The source version or CLI label does not match this destination.')
    return {'receipt': str(path.resolve()), 'receipt_sha256': hashlib.sha256(raw).hexdigest(),
            'source_sha256': digest, 'commit': info['source_commit'], 'kind': info['mode'],
            'listing': row['listing'], 'channel_version': channel_version}


def validate(profile, rows, pins):
    require(isinstance(pins, dict), 'Saved variant pins are invalid.')
    indexed = {row['key']: row for row in rows}
    require(set(pins) <= set(indexed), 'A pinned variant destination is no longer part of this plan.')
    for key, pin in pins.items():
        require(isinstance(pin, dict) and isinstance(pin.get('receipt'), str), 'Saved variant pin is invalid.')
        try:
            actual = inspect(profile, indexed[key], pin['receipt'])
        except (OSError, CenterError) as exc:
            raise CenterError(f'{CHANNELS[key][0]} pinned variant failed recheck; queue progress unchanged. {exc}') from exc
        require(actual == pin, f'{CHANNELS[key][0]} pinned variant changed; queue progress unchanged.')


def menu(profile, rows, pins):
    choices = [(row['key'], CHANNELS[row['key']][0]) for row in rows
               if row['key'] in cv.BUILTIN[1:] and row['listing'] and row['version']]
    key = choose(choices)
    if key is None:
        return
    if key in pins:
        print('This preview already has a pin for that channel. Start a new preview to select a different source.')
        return
    path = prompt_path('Variant review receipt')
    if path is None:
        return
    row = next(row for row in rows if row['key'] == key)
    pin = inspect(profile, row, path)
    print(f"Source for {CHANNELS[key][0]} | {pin['listing']} | {pin['channel_version']}")
    print(f"Reviewed source SHA-256: {pin['source_sha256']}")
    if ask('Type PIN VARIANT to keep this source in the offline plan (Enter cancels): ') != 'PIN VARIANT':
        print('Cancelled. No variant pinned.')
        return
    pins[key] = pin
    print('Pinned source only. No install package was created or uploaded.')
