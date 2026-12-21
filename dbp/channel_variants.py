"""Generate DPB source variants from a reviewed, committed source tree only."""
import ast
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile, ZipInfo

from .distribution_center import CHANNELS, CenterError, ask, choose, prompt_path, require

VERSION = re.compile(r'(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}\Z')
COMMIT = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})\Z')
CORE_VERSION = re.compile(r'^VERSION = "([0-9.]+)"(?=\r?$)', re.M)
PROJECT_VERSION = re.compile(r'^version[ \t]*=[ \t]*"([0-9.]+)"[ \t]*(?=\r?$)', re.M)
BANNER_BUILD = re.compile(r'^(BANNER = "Distribution Package Builder \| Safety [A-Za-z0-9]+ \| CLI v" \+ VERSION)(?=\r?$)', re.M)
PROJECT_NAME = re.compile(r'^name[ \t]*=[ \t]*"distribution-builder-pilot-cli"[ \t]*(?=\r?$)', re.M)
BUILTIN = ('neutral', 'github', 'ghcr', 'scoop', 'winget', 'choco', 'store')
FILES = ('dbp/core.py', 'dbp/cli.py', 'pyproject.toml')
LIMIT = 64 * 1024 * 1024
RESERVED = re.compile(r'^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)', re.I)
INVALID_NAME = re.compile(r'[\x00-\x1f<>:"\\|?*]')


@dataclass(frozen=True)
class Variant:
    commit: str
    old_version: str
    version: str
    channel: str
    label: str
    changes: dict


def git(repo, *args):
    try:
        result = subprocess.run(['git', '--no-replace-objects', '-C', str(repo), *args],
                                capture_output=True, timeout=40, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CenterError('Git could not read the committed DPB source.') from exc
    require(result.returncode == 0, 'Git could not read the exact requested revision.')
    return result.stdout


def mapping(repo, source, version, channel):
    require(VERSION.fullmatch(version), 'Enter a three-part DPB version, for example 0.5.0.')
    require(channel in BUILTIN, 'Choose a supported DPB variant channel.')
    require(source == 'HEAD' or COMMIT.fullmatch(source), 'Use HEAD or the full Git commit ID.')
    commit = git(repo, 'rev-parse', '--verify', '--end-of-options', source + '^{commit}').decode('ascii').strip()
    require(COMMIT.fullmatch(commit) and (source == 'HEAD' or source == commit), 'Commit did not resolve exactly.')
    before = {}
    for path in FILES:
        blob = git(repo, 'show', f'{commit}:{path}')
        require(len(blob) < 1024 * 1024, 'Source metadata is larger than this review supports.')
        try:
            before[path] = blob.decode('utf-8')
        except UnicodeDecodeError:
            raise CenterError('The mapped files are not UTF-8. No copy created.') from None
    core, cli, project = (before[p] for p in FILES)
    sections = list(re.finditer(r'^\[([^\]\r\n]+)\][ \t]*(?=\r?$)', project, re.M))
    matching = [i for i, x in enumerate(sections) if x[1] == 'project']
    require(len(matching) == 1, 'One pyproject.toml [project] section is required.')
    i = matching[0]
    start = sections[i].end()
    end = sections[i+1].start() if i + 1 < len(sections) else len(project)
    metadata = project[start:end]
    old = CORE_VERSION.findall(core)
    require(len(old) == 1 and PROJECT_NAME.search(metadata) and PROJECT_VERSION.findall(metadata) == old,
            'Expected DPB version fields are missing, ambiguous, or disagree.')
    require(len(BANNER_BUILD.findall(cli)) == 1, 'The DPB banner did not match the approved mapping.')
    label = '' if channel == 'neutral' else CHANNELS[channel][0]
    core = CORE_VERSION.sub(lambda m: 'VERSION = ' + json.dumps(version), core)
    if label:
        cli = BANNER_BUILD.sub(lambda m: m[1] + ' + ' + json.dumps(' | Source: ' + label), cli)
    metadata = PROJECT_VERSION.sub(lambda m: 'version = ' + json.dumps(version), metadata)
    ast.parse(core)
    ast.parse(cli)
    after = dict(zip(FILES, (core, cli, project[:start] + metadata + project[end:])))
    changes = {path: (text.encode('utf-8'), after[path].encode('utf-8'))
               for path, text in before.items()}
    return Variant(commit, old[0], version, channel, label, changes)


def members(archive):
    seen = set()
    total = 0
    for entry in archive.infolist():
        path = entry.filename.rstrip('/')
        parts = path.split('/')
        require(path and len(path) < 240 and all(
            p not in ('', '.', '..') and p.casefold() != '.git' and
            not p.endswith((' ', '.')) and not RESERVED.match(p) and not INVALID_NAME.search(p)
            for p in parts), 'Git archive contains an unsafe Windows path.')
        key = path.casefold()
        require(key not in seen, 'Git archive contains duplicate Windows paths.')
        seen.add(key)
        mode = (entry.external_attr >> 16) & 0xffff
        require(stat.S_IFMT(mode) in (0, stat.S_IFDIR, stat.S_IFREG),
                'Source contains a symbolic link or unsupported file type.')
        total += entry.file_size
        require(total <= LIMIT and len(seen) <= 6000, 'Source tree exceeds the local review limit.')
        if not entry.is_dir():
            yield entry, path


def stage(repo, variant, root):
    source_zip = root.parent / 'committed.zip'
    git(repo, 'archive', '--format=zip', '--output=' + str(source_zip), variant.commit)
    require(source_zip.stat().st_size <= LIMIT, 'Committed source archive exceeds the review limit.')
    found = set()
    try:
        with ZipFile(source_zip) as archive:
            for entry, name in members(archive):
                dest = root.joinpath(*name.split('/'))
                data = archive.read(entry)
                if name in variant.changes:
                    original, changed = variant.changes[name]
                    # Git archive may apply checkout EOL attributes. Accept only
                    # newline conversion, never other content substitutions.
                    require(data.replace(b'\r\n', b'\n') == original.replace(b'\r\n', b'\n'),
                            'A mapped file changed during archiving. No output was kept.')
                    found.add(name)
                    if changed != original:
                        data = changed
                dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open('xb') as out:
                    out.write(data)
    except BadZipFile as exc:
        raise CenterError('Git did not produce a valid source archive.') from exc
    require(found == set(FILES), 'The committed archive omitted mapped source files.')


def build(repo, variant, parent, mode, approval):
    repo = Path(repo).resolve()
    parent = Path(parent).resolve()
    require(mode in ('zip', 'source') and approval == 'PREPARE VARIANT', 'Variant preparation was not authorized.')
    require(parent.is_dir() and not str(parent).startswith(('\\\\', '//')) and
            parent != repo and repo not in parent.parents, 'Choose an existing local folder outside the source checkout.')
    name = f'DPB-{variant.version}-{variant.channel}-review'
    dest = parent / name
    require(not dest.exists() and not dest.is_symlink(), 'That variant output folder already exists.')
    with tempfile.TemporaryDirectory(prefix='DPB-Variant-') as temp:
        root = Path(temp) / 'source'
        stage(repo, variant, root)
        dest.mkdir()
        try:
            if mode == 'source':
                artifact = dest / 'source'
                shutil.copytree(root, artifact)
                digest = None
            else:
                artifact = dest / (name + '-source.zip')
                with ZipFile(artifact, 'x', compression=ZIP_DEFLATED) as archive:
                    for f in sorted(p for p in root.rglob('*') if p.is_file()):
                        entry = ZipInfo(f.relative_to(root).as_posix())
                        entry.compress_type = ZIP_DEFLATED
                        archive.writestr(entry, f.read_bytes())
                digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
            receipt = {
                'source_commit': variant.commit, 'source_version': variant.old_version,
                'new_version': variant.version, 'source_label': variant.label or None,
                'mode': mode, 'artifact': artifact.name, 'zip_sha256': digest,
                'changed_files': {name: hashlib.sha256(new).hexdigest()
                                  for name, (old, new) in variant.changes.items() if old != new},
                'installed': False, 'published': False,
            }
            (dest / 'Variant-Review.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
        except BaseException:
            shutil.rmtree(dest)
            raise
    return artifact, receipt


def menu():
    print('DPB channel variant | reviewed Python version fields and CLI banner only')
    print('Uses committed Git source; uncommitted review patches and untracked files are excluded.')
    repo = prompt_path('DPB Git checkout folder', directory=True)
    if repo is None:
        return
    source = ask('Commit ID (Enter for HEAD): ') or 'HEAD'
    version = ask('New DPB version, e.g. 0.5.0 (Enter cancels): ')
    if not version:
        return
    channel = choose([('neutral', 'No source label')] + [(k, CHANNELS[k][0]) for k in BUILTIN[1:]])
    if channel is None:
        return
    variant = mapping(repo, source, version, channel)
    print(f'Source commit: {variant.commit}')
    print(f'Version: {variant.old_version} -> {variant.version}')
    print('CLI source label: ' + (variant.label or 'none'))
    print('Mapped files: ' + ', '.join(variant.changes))
    mode = choose([('zip', 'Prepare a source ZIP using a temporary build copy'),
                   ('source', 'Save the alternate source folder to keep')])
    if mode is None:
        return
    parent = prompt_path('Variant output folder', directory=True)
    if parent is None:
        return
    approval = ask('Type PREPARE VARIANT to write the local copy (Enter cancels): ')
    if approval != 'PREPARE VARIANT':
        print('Cancelled. Nothing written.')
        return
    path, receipt = build(repo, variant, parent, mode, approval)
    print('Saved to folder: ' + str(path.parent))
    print(('Source folder: ' if mode == 'source' else 'Source ZIP: ') + str(path))
    print('Review receipt: ' + str(path.parent / 'Variant-Review.json'))
    if receipt['zip_sha256']:
        print('SHA-256: ' + receipt['zip_sha256'])
    print('Original checkout unchanged. Nothing installed, signed, or published.')
