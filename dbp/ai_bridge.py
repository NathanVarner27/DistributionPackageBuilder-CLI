"""Protocol for an *external* future AI engine. No AI engine is bundled."""
from __future__ import annotations
import json
import re
import sys
from pathlib import Path
from .core import GPBError, analyze, call

PROTOCOL = 'gpb-ai-v1'
ADAPTER_FILE = 'gpb-adapter.json'


def get_settings_path() -> Path:
    return Path.home() / '.distribution-builder-pilot' / 'settings.json'


def _settings() -> dict:
    path = get_settings_path()
    if not path.exists():
        path = Path.home() / '.github-package-builder' / 'settings.json'
        if not path.exists():
            return {}
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def ai_folder() -> Path | None:
    value = _settings().get('ai_folder')
    return Path(value).expanduser().resolve() if isinstance(value, str) and value else None


def set_ai_folder(folder: str) -> Path:
    root = Path(folder).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise GPBError('External AI engine folder must be a directory.')
    settings = _settings()
    settings['ai_folder'] = str(root)
    path = get_settings_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(settings, indent=2) + '\n', encoding='utf-8')
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return root


def ai_status() -> dict:
    folder = ai_folder()
    if folder is None:
        return {'state': 'NOT_CONFIGURED', 'detail': 'No external AI engine folder selected.'}
    if not folder.is_dir():
        return {'state': 'FOLDER_MISSING', 'folder': str(folder)}
    manifest = folder / ADAPTER_FILE
    if not manifest.is_file():
        return {'state': 'ENGINE_PENDING', 'folder': str(folder),
                'detail': 'Folder exists; external GPB adapter is not installed yet.'}
    try:
        data = json.loads(manifest.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {'state': 'INCOMPATIBLE', 'detail': 'Invalid bridge manifest.'}
    if data.get('protocol') != PROTOCOL or data.get('entrypoint') != 'gpb_adapter.py':
        return {'state': 'INCOMPATIBLE', 'detail': 'Protocol or entrypoint mismatch.'}
    if not (folder / 'gpb_adapter.py').is_file():
        return {'state': 'INCOMPATIBLE', 'detail': 'Adapter entrypoint missing.'}
    return {'state': 'ADAPTER_AVAILABLE_UNVERIFIED', 'folder': str(folder),
            'detail': 'Selected adapter is local executable code. Only invoke it if trusted.'}


def create_request(repo: str | Path, destination: str | Path) -> Path:
    assessment, _ = analyze(repo)
    output = Path(destination).expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.is_relative_to(Path(assessment.root)):
        raise GPBError('AI requests must be written outside the repository.')
    metadata = assessment.as_dict()
    metadata['root'] = '[local path omitted]'
    req = {'schema': PROTOCOL, 'operation': 'suggest-library-extractions',
           'source_type': 'metadata-only', 'allow_source_modifications': False,
           'allow_tool_execution': False, 'allow_publishing': False,
           'repository_metadata': metadata,
           'questions': ['Which components might become independent reusable libraries?',
                         'Which dependencies or license constraints need review?',
                         'What verified tests would demonstrate independence?']}
    if output.exists():
        raise GPBError('AI request already exists: refusing to overwrite.')
    output.write_text(json.dumps(req, indent=2) + '\n', encoding='utf-8')
    return output


def read_response(path: str | Path) -> dict:
    path = Path(path).expanduser().resolve(strict=True)
    if path.stat().st_size > 256_000:
        raise GPBError('AI response is too large.')
    try:
        raw = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise GPBError('AI response is not valid JSON.') from exc
    if not isinstance(raw, dict) or raw.get('schema') != PROTOCOL or not isinstance(raw.get('recommendations'), list):
        raise GPBError('AI response does not match expected protocol.')
    cleaned = []
    for item in raw['recommendations'][:30]:
        if not isinstance(item, dict):
            continue
        safe = {}
        for key in ('component', 'rationale', 'suggested_format', 'confidence'):
            value = item.get(key, '')
            safe[key] = value[:2000] if isinstance(value, str) else ''
        files = item.get('files', [])
        safe['files'] = [x[:260] for x in files[:30] if isinstance(x, str)] if isinstance(files, list) else []
        cleaned.append(safe)
    return {'schema': PROTOCOL, 'recommendations': cleaned,
            'notice': 'AI output is advisory; it is never executed or applied automatically.'}


def invoke_trusted_adapter(request_file: str | Path, response_file: str | Path) -> dict:
    status = ai_status()
    if status['state'] != 'ADAPTER_AVAILABLE_UNVERIFIED':
        raise GPBError('AI adapter is not ready. AI analysis remains optional.')
    request = Path(request_file).resolve(strict=True)
    response = Path(response_file).resolve()
    if response.exists():
        raise GPBError('AI response file already exists: refusing to overwrite.')
    if request == response:
        raise GPBError('Request and response must be different files.')
    folder = ai_folder()
    assert folder is not None
    # The engine is separate. Explicitly running an adapter executes user-selected trusted code.
    result = call([sys.executable, '-I', str(folder / 'gpb_adapter.py'),
                   '--request', str(request), '--response', str(response)], cwd=folder, timeout=120)
    if result.returncode:
        raise GPBError(f'External adapter failed (exit {result.returncode}); no changes applied.')
    if not response.is_file():
        raise GPBError('Adapter returned no response file.')
    return read_response(response)
