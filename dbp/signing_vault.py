"""Opt-in Windows Credential Manager signing vault; no DPB plaintext persistence."""
from __future__ import annotations

import ctypes
import json
import sys
import re
from pathlib import Path
from ctypes import wintypes

from .settings import settings_path, _write_privacy_json
from .distribution_safety import linked

PREFIX = 'NathanVarner27/DPB/ssh-signing/v1/'
KEY_ID = re.compile(r'[0-9a-f]{64}\Z')
MAX_SECRET = 512
RISK = (
    'Windows Credential Manager protects saved passphrases for your current Windows account '
    'on this computer, not with a separate DPB password. Other programs running as you, '
    'malware, administrator access, or account compromise may expose secrets or misuse your key. '
    'A saved passphrase can weaken the protection of an encrypted private key. It is not '
    'portable, not a backup, and cannot guarantee recovery after account changes. '
    'Do not enable on a shared or untrusted computer. Existing saved entries may be removed here '
    'or in Windows Credential Manager. Turning saving off stops DPB access but retains entries '
    'until you remove them. No passphrases are sent to GitHub.'
)


class SigningError(ValueError):
    """A safe, user-visible error that never contains passphrase text."""


def _path():
    return settings_path().with_name('signing-settings.json')


def preferences():
    default = {'save_passphrases': False, 'show_passphrase': False}
    p = _path()
    try:
        if any(linked(q) for q in (p, *p.parents) if q.exists() or q.is_symlink()):
            return default
        if not p.exists() or not p.is_file() or p.stat().st_size > 4096:
            return default
        value = json.loads(p.read_text(encoding='utf-8'))
        if value.get('schema') != 'dpb-signing-settings-v1' or any(type(value.get(k)) is not bool for k in default):
            return default
        return {k: value[k] for k in default}
    except (OSError, ValueError, TypeError, AttributeError):
        return default


def set_preference(name, value):
    state = preferences()
    if name not in state or type(value) is not bool:
        raise SigningError('Invalid signing preference.')
    if name == 'save_passphrases' and value and sys.platform != 'win32':
        raise SigningError('Persistent passphrase storage is only supported on Windows.')
    state[name] = value
    _write_privacy_json(_path(), {'schema': 'dpb-signing-settings-v1', **state})


def erase(secret):
    if isinstance(secret, bytearray):
        secret[:] = b'\0' * len(secret)


def validate_secret(secret):
    if not isinstance(secret, bytearray) or not 0 < len(secret) <= MAX_SECRET or any(c in secret for c in (0, 10, 13)):
        raise SigningError('Passphrase must contain 1–512 UTF-8 bytes without NUL or line breaks.')


def _target(key_id):
    if not isinstance(key_id, str) or not KEY_ID.fullmatch(key_id):
        raise SigningError('Invalid public key fingerprint.')
    return PREFIX + key_id


class Credential(ctypes.Structure):
    _fields_ = [
        ('Flags', wintypes.DWORD), ('Type', wintypes.DWORD),
        ('TargetName', wintypes.LPWSTR), ('Comment', wintypes.LPWSTR),
        ('LastWritten', wintypes.FILETIME), ('CredentialBlobSize', wintypes.DWORD),
        ('CredentialBlob', ctypes.POINTER(ctypes.c_ubyte)), ('Persist', wintypes.DWORD),
        ('AttributeCount', wintypes.DWORD), ('Attributes', ctypes.c_void_p),
        ('TargetAlias', wintypes.LPWSTR), ('UserName', wintypes.LPWSTR),
    ]


class WindowsVault:
    """Credential Manager generic credentials persisted locally, never roaming."""

    def __init__(self):
        if sys.platform != 'win32':
            raise SigningError('Windows Credential Manager is unavailable on this platform.')
        try:
            lib = ctypes.WinDLL('Advapi32.dll', use_last_error=True)
            self.lib = lib
            pointer = ctypes.POINTER(Credential)
            lib.CredWriteW.argtypes = [pointer, wintypes.DWORD]
            lib.CredWriteW.restype = wintypes.BOOL
            lib.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(pointer)]
            lib.CredReadW.restype = wintypes.BOOL
            lib.CredEnumerateW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(ctypes.POINTER(pointer))]
            lib.CredEnumerateW.restype = wintypes.BOOL
            lib.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
            lib.CredDeleteW.restype = wintypes.BOOL
            lib.CredFree.argtypes = [ctypes.c_void_p]
            lib.CredFree.restype = None
        except (AttributeError, OSError):
            raise SigningError('Windows Credential Manager could not be opened.') from None

    def put(self, key_id, secret):
        validate_secret(secret)
        target = _target(key_id)
        source = (ctypes.c_ubyte * len(secret)).from_buffer(secret)
        c = Credential()
        c.Type = 1  # CRED_TYPE_GENERIC
        c.TargetName = target
        c.CredentialBlobSize = len(secret)
        c.CredentialBlob = source
        c.Persist = 2  # CRED_PERSIST_LOCAL_MACHINE, current user and local device
        c.UserName = 'DPB SSH signing'
        if not self.lib.CredWriteW(ctypes.byref(c), 0):
            raise SigningError('Credential Manager rejected saving the passphrase.')

    @staticmethod
    def _wipe(c):
        if c.CredentialBlob and c.CredentialBlobSize:
            ctypes.memset(c.CredentialBlob, 0, c.CredentialBlobSize)

    def get(self, key_id):
        ptr = ctypes.POINTER(Credential)()
        if not self.lib.CredReadW(_target(key_id), 1, 0, ctypes.byref(ptr)):
            if ctypes.get_last_error() == 1168:  # ERROR_NOT_FOUND
                return None
            raise SigningError('Credential Manager could not retrieve the entry.')
        try:
            c = ptr.contents
            if c.Type != 1 or c.Persist != 2 or not 0 < c.CredentialBlobSize <= MAX_SECRET:
                raise SigningError('Invalid saved credential. Remove it and re-enter manually.')
            secret = bytearray(c.CredentialBlob[i] for i in range(c.CredentialBlobSize))
            try:
                validate_secret(secret)
            except SigningError:
                erase(secret)
                raise
            return secret
        finally:
            self._wipe(ptr.contents)
            self.lib.CredFree(ptr)

    def keys(self):
        count = wintypes.DWORD()
        ptr = ctypes.POINTER(ctypes.POINTER(Credential))()
        if not self.lib.CredEnumerateW(PREFIX + '*', 0, ctypes.byref(count), ctypes.byref(ptr)):
            if ctypes.get_last_error() == 1168:
                return []
            raise SigningError('Credential Manager could not list DPB entries.')
        try:
            names = []
            for i in range(count.value):
                c = ptr[i].contents
                target = c.TargetName or ''
                if c.Type == 1 and target.startswith(PREFIX) and KEY_ID.fullmatch(target[len(PREFIX):]):
                    names.append(target[len(PREFIX):])
            return sorted(set(names))
        finally:
            # CredEnumerate returns blobs too: do not expose them; clear before freeing.
            for i in range(count.value):
                self._wipe(ptr[i].contents)
            self.lib.CredFree(ptr)

    def remove(self, key_id):
        if self.lib.CredDeleteW(_target(key_id), 1, 0):
            return True
        if ctypes.get_last_error() == 1168:
            return False
        raise SigningError('Credential Manager could not remove the entry.')


def _entry(read_char, display, reveal):
    chars = []
    display('Signing passphrase: ')
    try:
        while True:
            ch = read_char()
            if ch in ('', '\x03', '\x1b', '\x04'):
                raise SigningError('Passphrase input cancelled.')
            if ch in ('\r', '\n'):
                break
            if ch in ('\b', '\x7f'):
                if chars:
                    chars.pop()
                    display('\b \b')
                continue
            # Windows getwch can return UTF-16 surrogate pairs.
            if '\ud800' <= ch <= '\udbff':
                low = read_char()
                if not '\udc00' <= low <= '\udfff':
                    raise SigningError('Invalid Unicode input. Re-enter the passphrase.')
                ch = (ch + low).encode('utf-16-le', 'surrogatepass').decode('utf-16-le')
            if len(ch) != 1 or not ch.isprintable():
                continue
            if len(chars) >= MAX_SECRET:
                raise SigningError('Passphrase input is too long.')
            chars.append(ch)
            display(ch if reveal else '*')
        result = bytearray(''.join(chars), 'utf-8')
        try:
            validate_secret(result)
        except SigningError:
            erase(result)
            raise
        return result
    except (KeyboardInterrupt, EOFError, UnicodeError):
        raise SigningError('Passphrase input cancelled.') from None
    finally:
        chars.clear()
        display('\n')


def read_secret(*, reveal=False):
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise SigningError('An interactive console is required. Redirected passphrase input is refused.')
    if reveal:
        print('WARNING: Revealed input may be captured by screen sharing, screenshots, or terminal recording.', file=sys.stderr)
    def display(value):
        sys.stderr.write(value)
        sys.stderr.flush()
    if sys.platform == 'win32':
        # Read one actual Unicode console character at a time. msvcrt.getwch
        # conflates a literal U+00E0 with an extended-key prefix; never silently
        # discard such passphrase characters. If no real console is available,
        # or the mode/read fails, stop instead of falling back to echoed input.
        try:
            console = ctypes.WinDLL('Kernel32.dll', use_last_error=True)
            console.GetStdHandle.argtypes = [wintypes.DWORD]
            console.GetStdHandle.restype = wintypes.HANDLE
            console.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            console.GetConsoleMode.restype = wintypes.BOOL
            console.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            console.SetConsoleMode.restype = wintypes.BOOL
            console.ReadConsoleW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                             ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
            console.ReadConsoleW.restype = wintypes.BOOL
            handle = console.GetStdHandle(0xFFFFFFF6)  # STD_INPUT_HANDLE (-10)
            old = wintypes.DWORD()
            if not handle or not console.GetConsoleMode(handle, ctypes.byref(old)):
                raise SigningError('A Windows Unicode console is required for secure input.')
            # Disable echo, line buffering and virtual-terminal key sequences.
            mode = old.value & ~(0x0002 | 0x0004 | 0x0200)
            if not console.SetConsoleMode(handle, mode):
                raise SigningError('Windows console masking could not be enabled.')
            def read_char():
                char = ctypes.create_unicode_buffer(2)
                count = wintypes.DWORD()
                if not console.ReadConsoleW(handle, char, 1, ctypes.byref(count), None):
                    raise SigningError('Windows secure console read failed.')
                if count.value == 0:
                    return ''
                if count.value != 1:
                    raise SigningError('Unexpected Windows console character count; re-enter securely.')
                return char[0]
            result = None
            try:
                result = _entry(read_char, display, reveal)
            finally:
                if not console.SetConsoleMode(handle, old.value):
                    erase(result)
                    raise SigningError('Windows console mode could not be restored. Close this terminal.')
            return result
        except (OSError, AttributeError):
            raise SigningError('Windows secure console input is unavailable.') from None
    # POSIX support for masked transient input only; no stored credentials.
    import termios
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        mode = termios.tcgetattr(fd)
        mode[3] &= ~(termios.ECHO | termios.ICANON)
        mode[6][termios.VMIN] = 1
        mode[6][termios.VTIME] = 0
        termios.tcsetattr(fd, termios.TCSAFLUSH, mode)
        return _entry(lambda: sys.stdin.read(1), display, reveal)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def menu():
    while True:
        state = preferences()
        print('\nSettings | Local SSH signing')
        print('Offer to save passphrases: ' + ('On' if state['save_passphrases'] else 'Off'))
        print('Show characters while typing: ' + ('On — visible' if state['show_passphrase'] else 'Off — asterisks'))
        print('1. Toggle saving (opt-in)\n2. Toggle revealed typing\n3. List or remove saved key entries'
              '\n4. Create one local SSH-signed release tag\n0. Back')
        try:
            choice = input('Number: ').strip()
            if choice == '0':
                return
            if choice == '1':
                print(RISK)
                enabled = not state['save_passphrases']
                if enabled:
                    WindowsVault()  # verify API is available before enabling
                if input(('Type ENABLE SAVE' if enabled else 'Type DISABLE SAVE') + ' (Enter cancels): ').strip() == ('ENABLE SAVE' if enabled else 'DISABLE SAVE'):
                    set_preference('save_passphrases', enabled)
            elif choice == '2':
                enabled = not state['show_passphrase']
                if enabled:
                    print('WARNING: Revealed typing exposes the actual passphrase on-screen and in terminal recordings.')
                    if input('Type SHOW PASSPHRASE (Enter cancels): ').strip() != 'SHOW PASSPHRASE':
                        continue
                set_preference('show_passphrase', enabled)
            elif choice == '3':
                vault = WindowsVault()
                keys = vault.keys()
                print('Saved SSH public key fingerprints (SHA-256 hex; no secret displayed):')
                for i, key_id in enumerate(keys, 1):
                    print(f'{i}. {key_id}')
                if not keys:
                    print('None.')
                    continue
                selected = input('Enter entry number to remove (Enter cancels): ').strip()
                if selected.isdecimal() and 1 <= int(selected) <= len(keys):
                    key_id = keys[int(selected)-1]
                    if input('Type REMOVE to delete the saved passphrase (Enter cancels): ').strip() == 'REMOVE':
                        print('Saved entry removed.' if vault.remove(key_id) else 'Entry already absent.')
            elif choice == '4':
                from .ssh_signed_tag import menu as tag_menu
                tag_menu()
        except (EOFError, KeyboardInterrupt):
            return
        except (OSError, ValueError) as exc:
            print('[BLOCKED] ' + (str(exc) if isinstance(exc, SigningError) else 'Local signing settings or tag operation could not complete.'))
