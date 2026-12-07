"""DBP local preferences with legacy GPB read-only fallback."""
from __future__ import annotations
import json, os
from pathlib import Path
from .core import validate_repo

def _base() -> Path:
    return Path(os.environ['LOCALAPPDATA']) if os.environ.get('LOCALAPPDATA') else Path.home() / '.config'

def settings_path() -> Path:
    return _base() / 'DistributionBuilderPilot' / 'settings.json'

def legacy_settings_path() -> Path:
    return _base() / 'GitHubPackageBuilder' / 'settings.json'

def recent_repo() -> Path | None:
    p = settings_path()
    if not p.exists():
        p = legacy_settings_path()
    try:
        if not p.is_file() or p.stat().st_size > 4096:
            return None
        raw = json.loads(p.read_text(encoding='utf-8'))
        if not isinstance(raw,dict) or raw.get('schema') not in ('dbp-local-settings-v1','gpb-local-settings-v1'):
            return None
        return validate_repo(raw['last_repository'])
    except (OSError,ValueError,TypeError,KeyError):
        return None

def remember_repo(path: str | Path) -> bool:
    try:
        repo = validate_repo(path)
        dst = settings_path(); dst.parent.mkdir(parents=True,exist_ok=True)
        tmp = dst.with_suffix('.tmp')
        tmp.write_text(json.dumps({'schema':'dbp-local-settings-v1','last_repository':str(repo)},indent=2)+'\n',encoding='utf-8')
        os.replace(tmp,dst)
        return True
    except (OSError,ValueError,TypeError,KeyError):
        return False


def migrate_legacy_settings(*, approve: bool = False) -> dict:
    """Explicit, non-overwriting migration of the recognized repository preference."""
    import stat
    from .core import GPBError
    src, dst = legacy_settings_path(), settings_path()
    def safe(p):
        for q in (p, *p.parents):
            try: s = q.lstat()
            except FileNotFoundError: continue
            if stat.S_ISLNK(s.st_mode) or getattr(s, 'st_file_attributes', 0) & 0x400:
                raise ValueError('Linked configuration path refused')
    safe(src); safe(dst)
    if dst.exists(): return {'status': 'destination-exists', 'written': False}
    if not src.exists(): return {'status': 'no-legacy-settings', 'written': False}
    if not src.is_file() or src.stat().st_size > 4096:
        raise ValueError('Invalid legacy settings file')
    raw = json.loads(src.read_text(encoding='utf-8'))
    if not isinstance(raw, dict) or raw.get('schema') != 'gpb-local-settings-v1' or not isinstance(raw.get('last_repository'), str):
        raise ValueError('Unsupported legacy settings')
    repo = validate_repo(raw['last_repository'])
    if not approve: return {'status': 'ready', 'written': False}
    dst.parent.mkdir(parents=True, exist_ok=True)
    safe(dst)
    import tempfile
    fd, name = tempfile.mkstemp(prefix='.migration-', dir=dst.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump({'schema':'dbp-local-settings-v1','last_repository':str(repo)}, f, indent=2)
            f.write('\n'); f.flush(); os.fsync(f.fileno())
        # Atomic no-clobber publication; fail closed on unsupported filesystems.
        try: os.link(name, dst)
        except FileExistsError: return {'status':'destination-exists','written':False}
    finally:
        os.unlink(name)
    return {'status':'migrated','written':True}
