"""Reproducible local source ZIP and npm pack builds, never write to source repo."""
from __future__ import annotations
import json
import re
import shutil
import tarfile
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from .core import GPBError, analyze, call, digest, npm_command, strict_output_path, VERSION
from .package_audit import reject_packaging_lifecycle_hooks


def _validate_build(root: Path, output: Path):
    assessment, rels = analyze(root)
    if assessment.blocked_files:
        raise GPBError('Potential secrets detected; blocked files: ' + ', '.join(assessment.blocked_files))
    if not rels:
        raise GPBError('No files eligible for packaging.')
    dest = strict_output_path(root, output)
    return assessment, rels, dest


def _artifact_record(file: Path, assessment, fmt: str, dest: Path) -> dict[str, Any]:
    record = {'schema': 'gpb-artifact-v1', 'tool_version': VERSION,
              'repository': assessment.root, 'format': fmt,
              'artifact': str(file), 'sha256': digest(file), 'size_bytes': file.stat().st_size,
              'build_time_utc': datetime.now(timezone.utc).isoformat(),
              'file_count_source': assessment.files, 'publish_status': 'not-published'}
    manifest = dest / (file.name + '.manifest.json')
    manifest.write_text(json.dumps(record, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    return record


def build_zip(repo: str | Path, output: str | Path) -> dict[str, Any]:
    root = Path(repo).expanduser().resolve(strict=True)
    assessment, rels, dest = _validate_build(root, Path(output))
    name = re.sub(r'[^A-Za-z0-9._-]', '-', assessment.name).strip('.-') or 'project'
    target = dest / f'{name}-source.zip'
    if target.exists():
        raise GPBError(f'Artifact already exists; refusing to overwrite: {target}')
    # Stable file order and timestamps make source ZIP byte-for-byte reproducible.
    # Build in temporary space and copy exclusively so failures never replace existing artifacts.
    with tempfile.TemporaryDirectory(prefix='.gpb-build-', dir=dest) as temp:
        staged = Path(temp) / target.name
        with zipfile.ZipFile(staged, 'w', compression=zipfile.ZIP_DEFLATED,
                             compresslevel=9, strict_timestamps=False) as z:
            for rel in rels:
                full = root / rel
                if full.is_symlink():
                    raise GPBError(f'Symlink detected during build: {rel}')
                info = zipfile.ZipInfo(f'{name}/{rel.as_posix()}', date_time=(2020, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                z.writestr(info, full.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        try:
            with staged.open('rb') as src, target.open('xb') as dst:
                shutil.copyfileobj(src, dst)
        except BaseException:
            target.unlink(missing_ok=True)
            raise
    return _artifact_record(target, assessment, 'source-zip', dest)


def _stage_safe_source(root: Path, rels: list[Path], stage: Path) -> None:
    for rel in rels:
        target = stage / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / rel, target, follow_symlinks=False)


def build_npm(repo: str | Path, output: str | Path) -> dict[str, Any]:
    root = Path(repo).expanduser().resolve(strict=True)
    assessment, rels, dest = _validate_build(root, Path(output))
    if 'npm' not in assessment.formats or not (root / 'package.json').is_file():
        raise GPBError('npm build requires a valid root package.json.')
    try:
        manifest = json.loads((root / 'package.json').read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise GPBError('Invalid package.json.') from exc
    if manifest.get('private') is True:
        raise GPBError('package.json has private=true: npm packaging disabled by policy.')
    reject_packaging_lifecycle_hooks(manifest)
    name, version = manifest.get('name'), manifest.get('version')
    if not isinstance(name, str) or not isinstance(version, str) or not name.strip() or not version.strip():
        raise GPBError('npm package requires non-empty name and version.')
    command = npm_command()
    with tempfile.TemporaryDirectory(prefix='gpb-npm-') as temp:
        staging_root = Path(temp)
        stage = staging_root / 'source'
        stage.mkdir()
        _stage_safe_source(root, rels, stage)
        # npm 7 through current versions can disagree on the --json response
        # shape. npm also documents packing the current directory with no
        # package operand; don't pass a destination or parse stdout as proof
        # that an artifact exists. We validate the actual archive on disk.
        # Reject executable npm lifecycle hooks *before* running npm; some legacy
        # versions on Windows have attempted prepack despite --ignore-scripts.
        # --ignore-scripts adds a second guard, --offline
        # avoids registry access, and --dry-run=false requires a real archive.
        result = call(command + ['pack', '--ignore-scripts', '--offline', '--dry-run=false'],
                      cwd=stage, timeout=90)
        if result.returncode:
            details = (result.stderr or result.stdout or '(no diagnostic output)')[-1400:]
            raise GPBError('npm pack failed (exit ' + str(result.returncode) + '): ' + details)
        # Nothing copied into stage has a .tgz extension; every candidate here
        # was newly created by this one invocation. Never trust a filename
        # printed by npm without checking the file itself.
        candidates = sorted(stage.glob('*.tgz'))
        if len(candidates) != 1:
            details = ((result.stdout or '') + '\n' + (result.stderr or '')).strip()[-900:]
            if not candidates:
                raise GPBError('npm exited successfully but created no .tgz in its temporary '
                               'source folder. stdout/stderr: ' + (details or '(empty)'))
            raise GPBError(f'npm produced {len(candidates)} .tgz archives; refusing an ambiguous build.')
        artifact_staged = candidates[0]
        filename = artifact_staged.name
        if (not re.fullmatch(r'[A-Za-z0-9._-]+\.tgz', filename) or
                filename in {'.', '..'} or artifact_staged.is_symlink() or
                not artifact_staged.is_file() or
                not artifact_staged.resolve().is_relative_to(stage.resolve())):
            raise GPBError('npm created an unsafe or unexpected archive filename.')
        target = dest / filename
        if target.exists():
            raise GPBError('Artifact already exists; refusing to overwrite: ' + str(target))
        # Confirm npm pack output didn't include linked files or excluded materials.
        with tarfile.open(artifact_staged, 'r:gz') as tar:
            members = tar.getmembers()
            names = [m.name for m in members]
            if any(not n.startswith('package/') or '..' in Path(n).parts or m.issym() or m.islnk()
                   for m, n in zip(members, names)):
                raise GPBError('Unsafe or unexpected npm archive structure.')
            if any('.github' in Path(n).parts or '.git' in Path(n).parts or
                   'node_modules' in Path(n).parts for n in names):
                raise GPBError('Unsafe GitHub metadata or dependencies found in npm artifact.')
            if any(Path(n).name.lower() in {'.env', '.npmrc', '.pypirc'} or
                   Path(n).suffix.lower() in {'.pem', '.key', '.p12'} for n in names):
                raise GPBError('Sensitive-looking file found in npm artifact.')
            packed_manifests = [m for m in members if m.name == 'package/package.json' and m.isfile()]
            if len(packed_manifests) != 1 or packed_manifests[0].size > 1024 * 1024:
                raise GPBError('npm archive has no unique, reasonable package.json.')
            extracted = tar.extractfile(packed_manifests[0])
            if extracted is None:
                raise GPBError('npm archive package.json could not be read.')
            try:
                packed_meta = json.loads(extracted.read().decode('utf-8'))
            except (UnicodeError, ValueError) as exc:
                raise GPBError('npm archive contains invalid package.json.') from exc
            if packed_meta.get('name') != name or packed_meta.get('version') != version:
                raise GPBError('npm archive package identity differs from the reviewed repository.')
        # Exclusive destination creation ensures an older build is never replaced.
        with artifact_staged.open('rb') as src, target.open('xb') as dst:
            shutil.copyfileobj(src, dst)
        return _artifact_record(target, assessment, 'npm-tgz', dest)


def verify_artifact(manifest_path: str | Path | None) -> dict[str, Any]:
    if not isinstance(manifest_path, (str, Path)) or not str(manifest_path).strip():
        raise GPBError('No manifest path supplied. Build an artifact first or select a .manifest.json file.')
    try:
        manifest_file = Path(manifest_path).expanduser().resolve(strict=True)
        if not manifest_file.is_file():
            raise GPBError('Manifest path must point to a .manifest.json file, not a directory.')
        record = json.loads(manifest_file.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise GPBError('Manifest not found, unreadable, or invalid JSON.') from exc
    if not isinstance(record, dict) or record.get('schema') != 'gpb-artifact-v1':
        raise GPBError('Unsupported artifact manifest schema.')
    if not (isinstance(record.get('artifact'), str) and record['artifact'].strip() and
            isinstance(record.get('sha256'), str) and len(record['sha256']) == 64 and
            isinstance(record.get('size_bytes'), int) and record['size_bytes'] >= 0 and
            isinstance(record.get('format'), str)):
        raise GPBError('Artifact manifest is missing required fields or has invalid types.')
    artifact = Path(record['artifact']).expanduser().resolve()
    if not artifact.is_file() or record['sha256'] != digest(artifact):
        raise GPBError('Artifact missing or SHA-256 verification FAILED.')
    if artifact.stat().st_size != record['size_bytes']:
        raise GPBError('Artifact size verification FAILED.')
    return {'status': 'VERIFIED', 'artifact': str(artifact), 'sha256': record['sha256'],
            'format': record['format']}
