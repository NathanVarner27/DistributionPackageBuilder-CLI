"""Purely local repository inspection and safe file selection for Distribution Package Builder."""
from __future__ import annotations
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

VERSION = "0.4.3"
MAX_FILES = 4000
MAX_FILE_BYTES = 12 * 1024 * 1024
MAX_TOTAL_BYTES = 100 * 1024 * 1024
SKIP_DIRS = {'.git', '.hg', '.svn', '.venv', 'venv', 'env', 'node_modules',
             '__pycache__', '.tox', '.pytest_cache', 'dist', 'build', '.next',
             '.idea', '.vscode', '.github', '.gpb', 'coverage', 'target', 'bin', 'obj'}
SKIP_NAMES = {'.env', '.npmrc', '.pypirc', '.netrc', 'id_rsa', 'id_ed25519',
              'credentials', 'credentials.json', 'secrets.json', 'desktop.ini',
              'thumbs.db', 'npm-debug.log'}
SKIP_SUFFIXES = ('.pem', '.key', '.p12', '.pfx', '.kdbx', '.sqlite', '.db', '.pyc',
                 '.log', '.zip', '.7z', '.rar', '.tar', '.tgz', '.gz', '.exe', '.dll',
                 '.msi', '.iso', '.bak', '.tmp')
SECRET_MARKERS = [
    re.compile(rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
    re.compile(rb'gh[pousr]_[A-Za-z0-9_]{20,}'),
    re.compile(rb'github_pat_[A-Za-z0-9_]{20,}'),
    re.compile(rb'AKIA[0-9A-Z]{16}'),
]

class GPBError(Exception):
    """User-readable failure; prevents unsafe continuation."""


def call(args: list[str], cwd: Path | None = None, timeout: int = 45) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(args, cwd=cwd, text=True, capture_output=True,
                              timeout=timeout, check=False, shell=False)
    except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError) as exc:
        raise GPBError(f"Command unavailable or timed out: {args[0]} ({type(exc).__name__})") from exc



def _is_windows() -> bool:
    return sys.platform == 'win32'


def npm_command() -> list[str]:
    """Resolve a runnable npm command, without using a shell for npm arguments.

    Stock Windows Node installations supply npm.cmd rather than npm.exe. Calling
    `npm` by bare name via subprocess(shell=False) can raise FileNotFoundError,
    even while shutil.which('npm') reports success. Use Node to launch the
    installed npm-cli.js directly, avoiding batch parsing and command injection.
    """
    if not _is_windows():
        binary = shutil.which('npm')
        if binary:
            return [binary]
        raise GPBError('npm executable not found on PATH. Source ZIP builds remain available.')

    # Some third-party installations provide a real executable instead of a CMD shim.
    exe = shutil.which('npm.exe')
    if exe and Path(exe).suffix.lower() == '.exe':
        return [exe]

    node = shutil.which('node.exe')
    shim = shutil.which('npm.cmd')
    if node and shim:
        # Prefer npm bundled next to the active Node executable. A user-level
        # npm.cmd shim may point to a newer global npm that cannot run under
        # the installed Node version (e.g. Node 16.2 + npm 11/12).
        for parent in (Path(node).parent, Path(shim).parent):
            cli_file = parent / 'node_modules' / 'npm' / 'bin' / 'npm-cli.js'
            if cli_file.is_file():
                return [node, str(cli_file)]
    if shim and not node:
        raise GPBError('npm.cmd exists, but node.exe is not on PATH; repair Node.js installation.')
    if shim:
        raise GPBError('npm.cmd found, but npm-cli.js could not be located safely. '
                       'Install/repair Node.js with npm; source ZIP builds still work.')
    raise GPBError('npm executable not found on PATH. Source ZIP builds remain available.')


def validate_repo(repo: str | Path) -> Path:
    path = Path(repo).expanduser().resolve(strict=True)
    if not path.is_dir():
        raise GPBError('Repository must be a directory.')
    if path == Path(path.anchor):
        raise GPBError('Refusing to scan an entire drive or filesystem root.')
    return path


def _safe_relative(rel: Path) -> bool:
    if rel.is_absolute() or '..' in rel.parts or not rel.parts:
        return False
    if any(part in SKIP_DIRS for part in rel.parts[:-1]):
        return False
    name = rel.name.lower()
    if (name in SKIP_NAMES or name.startswith('.env.') or name.endswith(SKIP_SUFFIXES)
        or 'secret' in name or 'credential' in name or 'private_key' in name):
        return False
    return True


def _git_tracked(repo: Path) -> list[Path] | None:
    if not shutil.which('git'):
        return None
    result = subprocess.run(['git', '-C', str(repo), 'rev-parse', '--show-toplevel'],
                            capture_output=True, text=True, timeout=15, check=False)
    if result.returncode or Path(result.stdout.strip()).resolve() != repo:
        return None
    result = subprocess.run(['git', '-C', str(repo), 'ls-files', '-z', '--cached'],
                            capture_output=True, timeout=30, check=False)
    if result.returncode:
        return None
    # Git paths are byte sequences; filesystem decoding is platform-appropriate.
    return sorted({Path(os.fsdecode(part)) for part in result.stdout.split(b'\0') if part},
                  key=lambda p: p.as_posix().lower())


def safe_files(repo: Path) -> tuple[list[Path], list[str], bool]:
    """Prefer Git-tracked files. Never follow links or include obvious private material."""
    tracked = _git_tracked(repo)
    warnings = []
    result = []
    total = 0
    if tracked is None:
        warnings.append('Not a Git root: scanning local files (review carefully before sharing).')
        rels = []
        for root, dirs, files in os.walk(repo, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (Path(root)/d).is_symlink())
            for name in sorted(files):
                rels.append((Path(root) / name).relative_to(repo))
    else:
        rels = tracked
    for rel in rels:
        if not _safe_relative(rel):
            continue
        candidate = repo / rel
        if candidate.is_symlink() or not candidate.is_file():
            continue
        if not candidate.resolve().is_relative_to(repo):
            continue
        size = candidate.stat().st_size
        if size > MAX_FILE_BYTES:
            warnings.append(f'Omitted oversized file: {rel.as_posix()}')
            continue
        if len(result) >= MAX_FILES or total + size > MAX_TOTAL_BYTES:
            raise GPBError('Project exceeds safe scanning limits (4000 files / 100 MiB).')
        result.append(rel)
        total += size
    return result, warnings, tracked is not None


def detect_secrets(repo: Path, rels: list[Path]) -> list[str]:
    flagged = []
    for rel in rels:
        full = repo / rel
        try:
            with full.open('rb') as f:
                data = f.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            raise GPBError(f'Unable to safely scan file: {rel.as_posix()}') from exc
        if any(rx.search(data) for rx in SECRET_MARKERS):
            flagged.append(rel.as_posix())
    return flagged


def _read_json(path: Path) -> dict[str, Any]:
    try:
        obj = json.loads(path.read_text(encoding='utf-8-sig'))
        return obj if isinstance(obj, dict) else {}
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}


@dataclass
class Analysis:
    name: str
    root: str
    git_tracked: bool
    files: int
    file_bytes: int
    languages: dict[str, int]
    formats: list[str]
    recommend: list[dict[str, str]]
    candidates: list[str]
    version: str
    warnings: list[str]
    blocked_files: list[str]
    metadata: dict[str, str]

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def analyze(repo: str | Path) -> tuple[Analysis, list[Path]]:
    root = validate_repo(repo)
    rels, warnings, tracked = safe_files(root)
    names = {p.name for p in rels}
    formats = []
    languages = {}
    extension_language = {'.py': 'Python', '.js': 'JavaScript', '.jsx': 'JavaScript',
                          '.ts': 'TypeScript', '.tsx': 'TypeScript', '.cs': 'C#',
                          '.java': 'Java', '.rb': 'Ruby', '.go': 'Go', '.rs': 'Rust',
                          '.ps1': 'PowerShell', '.cpp': 'C++', '.c': 'C', '.h': 'C/C++'}
    for rel in rels:
        lang = extension_language.get(rel.suffix.lower())
        if lang:
            languages[lang] = languages.get(lang, 0) + 1
    package = _read_json(root / 'package.json') if 'package.json' in names else {}
    pyproject = 'pyproject.toml' in names or 'setup.py' in names or 'setup.cfg' in names
    if package:
        formats.append('npm')
    if pyproject or 'Python' in languages:
        formats.append('python')
    if any(p.suffix == '.csproj' for p in rels):
        formats.append('nuget')
    if 'pom.xml' in names:
        formats.append('maven')
    if 'build.gradle' in names or 'build.gradle.kts' in names:
        formats.append('gradle')
    if any(p.suffix == '.gemspec' for p in rels):
        formats.append('rubygems')
    if 'Dockerfile' in names:
        formats.append('container')
    if not formats:
        formats.append('generic')
    recommendations = [{'target': 'GitHub Releases', 'format': 'source-zip',
                        'reason': 'Safe source archive and checksum; suitable for a release asset.'}]
    for fmt, destination, reason in [
        ('npm', 'GitHub Packages / npm', 'Existing package.json detected.'),
        ('nuget', 'GitHub Packages / NuGet', 'C# project detected; confirm library packaging settings.'),
        ('maven', 'GitHub Packages / Maven', 'Maven manifest detected.'),
        ('gradle', 'GitHub Packages / Gradle', 'Gradle build manifest detected.'),
        ('rubygems', 'GitHub Packages / RubyGems', 'Ruby gem specification detected.'),
        ('container', 'GitHub Container Registry', 'Dockerfile detected; review container security.'),
        ('python', 'PyPI or alternate Python index', 'Python is not a native GitHub Packages format.')]:
        if fmt in formats:
            recommendations.append({'target': destination, 'format': fmt, 'reason': reason})
    candidate_dirs = ('src', 'lib', 'library', 'packages', 'modules', 'dbp', 'gpb')
    candidates = [p.relative_to(root).as_posix() for p in sorted(root.iterdir())
                  if p.is_dir() and not p.is_symlink() and p.name.lower() in candidate_dirs]
    if not candidates:
        candidates = [p.as_posix() for p in rels if p.suffix in {'.py', '.js', '.ts', '.cs'}][:8]
    metadata = {'package_name': str(package.get('name', '')) if package else '',
                'package_version': str(package.get('version', '')) if package else '',
                'license_detected': str(any(n.startswith(('LICENSE', 'LICENCE', 'COPYING')) for n in names)),
                'tests_detected': str(any('test' in p.parts or p.name.startswith(('test_', 'spec_')) for p in rels))}
    if package and package.get('private') is True:
        warnings.append('npm package.json is marked private; npm publishing will be blocked.')
    if not metadata['license_detected'] == 'True':
        warnings.append('No root license file detected; verify distribution rights.')
    flagged = detect_secrets(root, rels)
    if flagged:
        warnings.append('High-confidence secret indicators found. All builds are blocked until reviewed.')
    analysis = Analysis(root.name, str(root), tracked, len(rels),
                        sum((root / r).stat().st_size for r in rels),
                        dict(sorted(languages.items())), formats, recommendations,
                        candidates, VERSION, warnings, flagged, metadata)
    return analysis, rels


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def strict_output_path(repo: Path, output_dir: str | Path) -> Path:
    target = Path(output_dir).expanduser().resolve()
    if target == repo or target.is_relative_to(repo):
        raise GPBError('Output must be outside the source repository.')
    target.mkdir(parents=True, exist_ok=True)
    return target
