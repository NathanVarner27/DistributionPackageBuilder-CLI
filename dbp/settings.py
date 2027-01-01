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
    if not privacy_preferences()['remember_repository']:
        return None
    p = settings_path()
    if not p.exists():
        p = legacy_settings_path()
    try:
        if not p.is_file() or p.stat().st_size > 4096:
            return None
        raw = json.loads(p.read_text(encoding='utf-8'))
        if not isinstance(raw,dict) or raw.get('schema') not in ('dbp-local-settings-v1','gpb-local-settings-v1'):
            return None
        return validate_repo(raw['last_repository']) if 'last_repository' in raw else None
    except (OSError,ValueError,TypeError,KeyError):
        return None

def remember_repo(path: str | Path) -> bool:
    if not privacy_preferences()['remember_repository']:
        return False
    try:
        repo = validate_repo(path)
        _write_privacy_json(settings_path(), {'schema':'dbp-local-settings-v1','last_repository':str(repo)})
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


def privacy_settings_path() -> Path:
    return settings_path().with_name('privacy-settings.json')


def privacy_preferences() -> dict:
    """Preserve the prior remember behavior only if no preference was stored."""
    from .distribution_safety import linked
    p = privacy_settings_path()
    try:
        if any(linked(q) for q in p.parents if q.exists()):
            raise ValueError('Linked preferences.')
        if not p.exists() and not p.is_symlink():
            return {'remember_repository': True}
        if linked(p) or not p.is_file() or p.stat().st_size > 4096:
            raise ValueError('Invalid preferences.')
        value = json.loads(p.read_text(encoding='utf-8'))
        if value.get('schema') != 'dpb-privacy-settings-v1' or type(value.get('remember_repository')) is not bool:
            raise ValueError('Invalid privacy preference.')
        return {'remember_repository': value['remember_repository']}
    except (OSError, ValueError, TypeError, AttributeError):
        # An unreadable preference must not silently re-enable history.
        return {'remember_repository': False}


def _write_privacy_json(path, payload):
    from .distribution_safety import linked
    import tempfile
    for part in (path, *path.parents):
        if (part.exists() or part.is_symlink()) and linked(part):
            raise ValueError('Linked settings path refused.')
    if path.exists() and not path.is_file():
        raise ValueError('Choose an ordinary settings file.')
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         prefix='.privacy-', delete=False) as stream:
            temp = Path(stream.name)
            json.dump(payload, stream, indent=2)
            stream.write('\n')
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def set_remember_repository(enabled: bool):
    if type(enabled) is not bool:
        raise ValueError('Choose On or Off.')
    if not enabled:
        forget_recent_repository()
    _write_privacy_json(privacy_settings_path(), {
        'schema': 'dpb-privacy-settings-v1', 'remember_repository': enabled})


def forget_recent_repository():
    # A DPB record with no path masks legacy GPB data without modifying it.
    _write_privacy_json(settings_path(), {'schema': 'dbp-local-settings-v1'})


def privacy_menu():
    while True:
        state = 'On' if privacy_preferences()['remember_repository'] else 'Off'
        print(f'\nSettings | Privacy & Security\nRemember last repository: {state}')
        print('NDLog reporting is managed through Catalogue. This menu does not contact services.')
        print('1. Turn remembering on\n2. Turn remembering off and forget the saved path'
              '\n3. Forget the saved path only\n4. Local SSH signing and passphrases\n0. Back')
        try:
            choice = input('Number: ').strip()
            if choice == '0':
                return
            if choice == '4':
                from .signing_vault import menu as signing_menu
                signing_menu()
                continue
            if choice == '1':
                set_remember_repository(True)
                print('Future selections can be remembered again.')
            if choice in {'2', '3'}:
                if input('Type FORGET to clear the saved DPB path (Enter cancels): ').strip() != 'FORGET':
                    continue
                if choice == '2':
                    set_remember_repository(False)
                else:
                    forget_recent_repository()
                print('Saved path cleared. The current session, old GPB file and release records are unchanged.')
        except (EOFError, KeyboardInterrupt):
            return
        except (OSError, ValueError):
            print('Privacy preference could not be saved.')
