"""Windows Distribution Builder: reviewed ZIP, prebuilt EXE, and MSIX.

Never compiles arbitrary source, installs an SDK, signs, submits or publishes.
Use Nathan's Catalogue to review *missing* tools; this module never installs.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib
from xml.etree import ElementTree as ET

from .core import GPBError, VERSION

BLOCKED_DIRS = {'.git', '.github', '.svn', '__pycache__', '.venv', 'venv', '.tox', 'node_modules'}
BLOCKED_FILENAMES = {'.env', '.npmrc', '.pypirc', 'id_rsa', 'id_ed25519', 'credentials.json', 'secrets.json'}
BLOCKED_EXTENSIONS = {'.pfx', '.p12', '.pem', '.key', '.kdbx'}
MAX_FILES = 5000
MAX_BYTES = 1024 * 1024 * 1024
SCHEMA = 'gpb-artifact-v1'
PKG = 'http://schemas.microsoft.com/appx/manifest/foundation/windows10'
UAP = 'http://schemas.microsoft.com/appx/manifest/uap/windows10'
RESCAP = 'http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities'
ET.register_namespace('', PKG)
ET.register_namespace('uap', UAP)
ET.register_namespace('rescap', RESCAP)


def _slug(value: str) -> str:
    name = re.sub(r'[^A-Za-z0-9._-]+', '-', value.strip()).strip('._-')
    if not name or len(name) > 90:
        raise GPBError('Enter a clear, short application name.')
    return name


def _version(value: str) -> str:
    if not re.fullmatch(r'\d+(?:\.\d+){2,3}', value):
        raise GPBError('Windows package version must have 3 or 4 numeric components.')
    digits = [int(x) for x in value.split('.')]
    if any(n < 0 or n > 65535 for n in digits):
        raise GPBError('Windows package version component exceeds 65535.')
    while len(digits) < 4:
        digits.append(0)
    return '.'.join(str(x) for x in digits)


def _filename_version(value: str) -> str:
    # Preserve 3-part release tags; only MSIX identity uses four components.
    _version(value)
    return '.'.join(str(int(s)) for s in value.split('.'))


def default_prepared_folder() -> dict[str, str]:
    """Prefer the active ProjectShell session's saved StartDirectory.

    ProjectShell sets PROJECTSHELL_START_DIRECTORY in the current shell/process.
    Older ProjectShell launches already set the working directory to the saved
    folder, so cwd is the backwards-compatible fallback. Never read profiles.json
    or assume an arbitrary saved profile is active.
    """
    configured = os.environ.get('PROJECTSHELL_START_DIRECTORY', '').strip().strip('"')
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_absolute() and candidate.is_dir():
            return {'path': str(candidate.resolve()), 'source': 'ProjectShell starting folder'}
    return {'path': str(Path.cwd().resolve()), 'source': 'current working folder'}


def recommend_names(folder: str | Path, purpose: str = '') -> dict:
    """Advisory display names. Never claim Store name availability or change files."""
    src = Path(folder)
    raw = src.name or 'Application'
    pretty = re.sub(r'(?<=[a-z0-9])(?=[A-Z])', ' ', raw)
    pretty = re.sub(r'[_-]+', ' ', pretty).strip()
    pretty = re.sub(r'\s+', ' ', pretty)
    suggestions = [pretty]
    if pretty != raw:
        suggestions.append(raw)
    cleaned = re.sub(r'\s+', ' ', purpose).strip(' .-')
    if cleaned:
        # A purpose is an optional owner-supplied phrase, not external AI inference.
        name = pretty if cleaned.lower().startswith(pretty.lower()) else f'{pretty} — {cleaned}'
        if len(name) <= 65 and name.lower() not in {v.lower() for v in suggestions}:
            suggestions.append(name)
    return {'status': 'ADVISORY_ONLY', 'display_name_suggestions': suggestions[:3],
            'suggested_filename_stem': _slug(raw),
            'store_name_reserved': False, 'store_identity_verified': False,
            'note': 'Names require owner review and Partner Center availability checks.'}


def _folder(root: str | Path) -> Path:
    src = Path(root).expanduser().resolve(strict=True)
    if not src.is_dir() or src == Path(src.anchor):
        raise GPBError('Select a prepared application folder, not a drive root.')
    return src


def _files(root: Path) -> list[Path]:
    files, size, seen = [], 0, set()
    for parent, dirs, names in os.walk(root, followlinks=False):
        for d in dirs:
            if (Path(parent) / d).is_symlink():
                raise GPBError('Application contains a linked directory: ' + d)
        dirs[:] = sorted(d for d in dirs if d not in BLOCKED_DIRS)
        for name in sorted(names):
            p = Path(parent) / name
            if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(root):
                raise GPBError('Linked or irregular application file: ' + str(p))
            rel = p.relative_to(root)
            if (name.lower() in BLOCKED_FILENAMES or name.lower().startswith('.env.')
                    or p.suffix.lower() in BLOCKED_EXTENSIONS
                    or any(s in name.lower() for s in ('secret', 'credential', 'private_key'))):
                raise GPBError('Sensitive-looking application file; review before packaging: ' + str(rel))
            key = rel.as_posix().casefold()
            if key in seen:
                raise GPBError('Case-colliding paths cannot be distributed on Windows.')
            seen.add(key)
            size += p.stat().st_size
            files.append(rel)
            if len(files) > MAX_FILES or size > MAX_BYTES:
                raise GPBError('Prepared application exceeds 5000 files or 1 GiB.')
    if not files:
        raise GPBError('Prepared application folder is empty.')
    return sorted(files, key=lambda p: p.as_posix().casefold())


def _exe(root: Path, value: str) -> Path:
    if not value or Path(value).is_absolute() or '..' in Path(value).parts:
        raise GPBError('Entry executable must be a relative filename inside the app folder.')
    exe = (root / value).resolve()
    if not exe.is_relative_to(root) or not exe.is_file() or exe.suffix.lower() != '.exe':
        raise GPBError('An existing compiled Windows .exe is required; GPB will not invent one.')
    content = exe.read_bytes()[:512]
    if len(content) < 96 or content[:2] != b'MZ':
        raise GPBError('Entry executable lacks Windows PE signature.')
    pe_offset = struct.unpack_from('<I', content, 0x3c)[0]
    if pe_offset > 480:
        with exe.open('rb') as f:
            f.seek(pe_offset)
            header = f.read(6)
    else:
        header = content[pe_offset:pe_offset+6]
    if len(header) < 6 or header[:4] != b'PE\x00\x00':
        raise GPBError('Entry executable does not have a valid PE header.')
    if struct.unpack_from('<H', header, 4)[0] != 0x8664:
        raise GPBError('This first-stage builder supports Windows x64 PE files only.')
    return exe


def _destination(root: Path, out: str | Path) -> Path:
    dest = Path(out).expanduser().resolve()
    if dest == root or dest.is_relative_to(root):
        raise GPBError('Distribution output must be outside the application folder.')
    dest.mkdir(parents=True, exist_ok=True)
    return dest


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as file:
        for block in iter(lambda: file.read(1024*1024), b''):
            h.update(block)
    return h.hexdigest()


def _record(artifact: Path, root: Path, kind: str) -> dict:
    data = {'schema': SCHEMA, 'tool_version': VERSION, 'repository': str(root),
            'format': kind, 'artifact': str(artifact), 'sha256': _sha(artifact),
            'size_bytes': artifact.stat().st_size, 'file_count_source': len(_files(root)),
            'build_time_utc': datetime.now(timezone.utc).isoformat(),
            'publish_status': 'not-published'}
    manifest = artifact.with_name(artifact.name + '.manifest.json')
    with manifest.open('x', encoding='utf-8') as f:
        json.dump(data, f, indent=2)
        f.write('\n')
    return data


def build_distribution_zip(folder: str | Path, out: str | Path, name: str, version: str,
                           entry: str) -> dict:
    root = _folder(folder)
    files = _files(root)
    entry_path = _exe(root, entry)
    if entry_path.relative_to(root) not in files:
        raise GPBError('Required entry executable was filtered from distribution.')
    dest = _destination(root, out)
    target = dest / f'{_slug(name)}-v{_filename_version(version)}-Windows-x64.zip'
    if target.exists():
        raise GPBError('Refusing to overwrite an existing distribution.')
    with tempfile.TemporaryDirectory(dir=dest, prefix='.gpb-win-') as tmp:
        staged = Path(tmp) / target.name
        with zipfile.ZipFile(staged, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zipf:
            for rel in files:
                info = zipfile.ZipInfo(rel.as_posix(), date_time=(2020, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                with zipf.open(info, 'w') as zipped, (root / rel).open('rb') as source:
                    shutil.copyfileobj(source, zipped, length=1024*1024)
        with zipfile.ZipFile(staged) as zipf:
            if zipf.testzip() is not None:
                raise GPBError('Distribution ZIP integrity test failed.')
        with staged.open('rb') as src, target.open('xb') as out_file:
            shutil.copyfileobj(src, out_file)
    return _record(target, root, 'windows-distribution-zip')


def prepare_prebuilt_exe(folder: str | Path, out: str | Path, name: str, version: str,
                         entry: str, standalone_confirmed: bool) -> dict:
    root = _folder(folder)
    exe = _exe(root, entry)
    if not standalone_confirmed:
        raise GPBError('EXE-only release requires explicit review that it is self-contained.')
    dest = _destination(root, out)
    target = dest / f'{_slug(name)}-v{_filename_version(version)}-Windows-x64.exe'
    with exe.open('rb') as source, target.open('xb') as destination:
        shutil.copyfileobj(source, destination)
    result = _record(target, root, 'reviewed-prebuilt-windows-exe')
    result['note'] = 'Copied reviewed prebuilt EXE. Does not compile source or prove standalone install behavior.'
    return result


def _png_dims(filename: Path, expected: int):
    # Validate PNG chunk boundaries and CRC (not just the 8-byte magic).
    if filename.stat().st_size > 10 * 1024 * 1024:
        raise GPBError('Store PNG exceeds 10 MiB preflight limit.')
    data = filename.read_bytes()
    if data[:8] != b'\x89PNG\r\n\x1a\n' or len(data) < 45:
        raise GPBError('Invalid Store PNG: ' + filename.name)
    pos, ihdr, idat, ended = 8, False, False, False
    while pos + 12 <= len(data):
        length = struct.unpack_from('>I', data, pos)[0]
        end = pos + length + 12
        if end > len(data):
            raise GPBError('Truncated PNG chunk: ' + filename.name)
        tag, payload = data[pos+4:pos+8], data[pos+8:pos+8+length]
        crc = struct.unpack_from('>I', data, pos+8+length)[0]
        if zlib.crc32(tag + payload) & 0xffffffff != crc:
            raise GPBError('Invalid PNG CRC: ' + filename.name)
        if not ihdr and (tag != b'IHDR' or length != 13):
            raise GPBError('PNG has no valid IHDR: ' + filename.name)
        if tag == b'IHDR':
            if ihdr:
                raise GPBError('Duplicate PNG IHDR.')
            width, height = struct.unpack('>II', payload[:8])
            if (width, height) != (expected, expected):
                raise GPBError(f'{filename.name} must be {expected}x{expected} pixels.')
            ihdr = True
        if tag == b'IDAT':
            idat = True
        if tag == b'IEND':
            ended = True
            if length or end != len(data):
                raise GPBError('Invalid PNG end marker.')
            break
        pos = end
    if not (ihdr and idat and ended):
        raise GPBError('PNG is incomplete: ' + filename.name)


def _image(root: Path, rel: str, expected: int) -> str:
    if not rel or Path(rel).is_absolute() or '..' in Path(rel).parts:
        raise GPBError('Logo path must be relative to application folder.')
    path = (root / rel).resolve()
    if not path.is_file() or not path.is_relative_to(root):
        raise GPBError('Required Store PNG asset is missing.')
    _png_dims(path, expected)
    return rel.replace('/', '\\')


def msix_plan(folder: str | Path, name: str, version: str, entry: str,
              identity: str | None = None, publisher: str | None = None,
              publisher_display: str | None = None, logo44: str | None = None,
              logo50: str | None = None, logo150: str | None = None) -> dict:
    root = _folder(folder)
    files = _files(root)
    _exe(root, entry)
    _slug(name)
    package_version = _version(version)
    blocking = []
    if not identity or not re.fullmatch(r'[A-Za-z][A-Za-z0-9.]{2,79}', identity):
        blocking.append('Partner Center Identity/Name is missing or invalid.')
    if not publisher or not publisher.strip().upper().startswith('CN='):
        blocking.append('Exact Partner Center Identity/Publisher distinguished name is required.')
    if not publisher_display:
        blocking.append('Publisher display name is required.')
    for key, size, value in [('44', 44, logo44), ('50', 50, logo50), ('150', 150, logo150)]:
        try:
            _image(root, value or '', size)
        except GPBError as exc:
            blocking.append(f'Logo {key}: {exc}')
    return {
        'status': 'READY_TO_BUILD_UNSIGNED_MSIX' if not blocking else 'BLOCKED_STORE_PREFLIGHT',
        'display_name': name, 'package_version': package_version,
        'entry_exe': entry, 'application_files': len(files),
        'publisher_identity_supplied': bool(publisher),
        'store_identity_verified': False, 'store_certification_passed': False,
        'blocking': blocking,
        'warnings': [
            'Store Identity Name and Publisher must match reserved values in Partner Center.',
            'MSIX files are immutable/read-only after installation; test all writable paths and shortcuts.',
            'This stage does not run Windows App Certification Kit or guarantee Microsoft Store acceptance.',
            'Store-submitted MSIX packages are signed by Microsoft following certification; local installs need an appropriate signature.',
        ],
    }


def _manifest(name: str, version: str, entry: str, identity: str, publisher: str,
              publisher_display: str, logo44: str, logo50: str, logo150: str) -> bytes:
    root = ET.Element(f'{{{PKG}}}Package')
    ET.SubElement(root, f'{{{PKG}}}Identity', {
        'Name': identity, 'Publisher': publisher, 'Version': _version(version),
        'ProcessorArchitecture': 'x64',
    })
    properties = ET.SubElement(root, f'{{{PKG}}}Properties')
    ET.SubElement(properties, f'{{{PKG}}}DisplayName').text = name
    ET.SubElement(properties, f'{{{PKG}}}PublisherDisplayName').text = publisher_display
    ET.SubElement(properties, f'{{{PKG}}}Logo').text = logo50
    dependencies = ET.SubElement(root, f'{{{PKG}}}Dependencies')
    ET.SubElement(dependencies, f'{{{PKG}}}TargetDeviceFamily', {
        'Name': 'Windows.Desktop', 'MinVersion': '10.0.19041.0',
        'MaxVersionTested': '10.0.26100.0',
    })
    resources = ET.SubElement(root, f'{{{PKG}}}Resources')
    ET.SubElement(resources, f'{{{PKG}}}Resource', {'Language': 'en-US'})
    apps = ET.SubElement(root, f'{{{PKG}}}Applications')
    app = ET.SubElement(apps, f'{{{PKG}}}Application', {
        'Id': 'App', 'Executable': entry.replace('/', '\\'),
        'EntryPoint': 'Windows.FullTrustApplication',
    })
    ET.SubElement(app, f'{{{UAP}}}VisualElements', {
        'DisplayName': name, 'Description': name,
        'Square150x150Logo': logo150, 'Square44x44Logo': logo44,
        'BackgroundColor': 'transparent',
    })
    caps = ET.SubElement(root, f'{{{PKG}}}Capabilities')
    ET.SubElement(caps, f'{{{RESCAP}}}Capability', {'Name': 'runFullTrust'})
    return ET.tostring(root, encoding='utf-8', xml_declaration=True)


def build_unsigned_msix(folder: str | Path, out: str | Path, name: str, version: str,
                        entry: str, *, identity: str, publisher: str,
                        publisher_display: str, logo44: str, logo50: str,
                        logo150: str, makeappx: str | Path) -> dict:
    import sys
    if sys.platform != 'win32':
        raise GPBError('MSIX construction requires Windows and the installed Windows SDK.')
    plan = msix_plan(folder, name, version, entry, identity, publisher,
                     publisher_display, logo44, logo50, logo150)
    if plan['blocking']:
        raise GPBError('MSIX preflight blocked: ' + '; '.join(plan['blocking']))
    tool = Path(makeappx).expanduser().resolve(strict=True)
    if tool.name.lower() != 'makeappx.exe' or not tool.is_file():
        raise GPBError('Select a reviewed Windows SDK MakeAppx.exe. Install SDK via Catalogue if needed.')
    root = _folder(folder)
    dest = _destination(root, out)
    target = dest / f'{_slug(name)}-v{_filename_version(version)}-Windows-x64-unsigned.msix'
    if target.exists():
        raise GPBError('MSIX already exists; refusing overwrite.')
    with tempfile.TemporaryDirectory(prefix='.gpb-msix-', dir=dest) as temp:
        work = Path(temp)
        stage = work / 'stage'
        stage.mkdir()
        for rel in _files(root):
            dest_file = stage / rel
            dest_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / rel, dest_file, follow_symlinks=False)
        manifest = _manifest(name, version, entry, identity, publisher,
                             publisher_display,
                             _image(root, logo44, 44), _image(root, logo50, 50),
                             _image(root, logo150, 150))
        (stage / 'AppxManifest.xml').write_bytes(manifest)
        package = work / 'result.msix'
        result = subprocess.run([str(tool), 'pack', '/d', str(stage), '/p', str(package)],
                                shell=False, capture_output=True, text=True, timeout=180)
        if result.returncode != 0 or not package.is_file():
            raise GPBError('MakeAppx failed: ' + (result.stderr or result.stdout or 'unknown error')[-1200:])
        with package.open('rb') as source, target.open('xb') as destination:
            shutil.copyfileobj(source, destination)
    record = _record(target, root, 'unsigned-store-candidate-msix')
    record['note'] = 'Unsigned MSIX candidate. Partner Center identity, WACK, install and Store certification require external checks.'
    return record
