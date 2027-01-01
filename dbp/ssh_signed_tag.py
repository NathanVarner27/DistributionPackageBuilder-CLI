"""Create a single reviewed local Git SSH-signed tag; never push or publish.

Use the reviewed OpenSSH executable with stdin for the passphrase and a separate
non-secret tag payload file. Never create an SSH agent or intercept external Git
password prompts. The final ref is installed atomically only after verification.
"""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass

from .distribution_safety import linked
from .signing_vault import (
    SigningError, WindowsVault, RISK, erase, preferences, read_secret,
    validate_secret,
)

OID = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})\Z')
TAG = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,80}\Z')


# Child processes inherit only the variables needed to run local Git/OpenSSH
# with the current account's normal home, path, and operating-system settings.
# No inherited Git config, repository, executable, identity, hook, or object
# overrides are accepted. Known harmless Git UI preferences are ignored too.
SAFE_INHERITED_GIT = frozenset({'GIT_PAGER', 'GIT_TERMINAL_PROMPT',
                               'GIT_OPTIONAL_LOCKS', 'GIT_FLUSH'})
SAFE_PROCESS_ENV = frozenset({
    'PATH', 'PATHEXT', 'SYSTEMROOT', 'WINDIR', 'SYSTEMDRIVE', 'COMSPEC',
    'PROGRAMFILES', 'PROGRAMFILES(X86)', 'PROGRAMW6432', 'COMMONPROGRAMFILES',
    'COMMONPROGRAMFILES(X86)', 'COMMONPROGRAMW6432', 'PROGRAMDATA',
    'HOME', 'HOMEDRIVE', 'HOMEPATH', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA',
    'TEMP', 'TMP', 'TMPDIR', 'LANG', 'LC_ALL', 'LC_CTYPE',
    'USERNAME', 'USER', 'LOGNAME', 'COMPUTERNAME', 'OS',
})


def _safe_env():
    # Case-normalize on both platforms; Windows environmental names are
    # case-insensitive. Refuse rather than silently sign under another setup.
    inherited = {name.upper(): value for name, value in os.environ.items()}
    if any(name.startswith('GIT_') and name not in SAFE_INHERITED_GIT for name in inherited):
        raise SigningError('Inherited Git environment override detected. Open a clean terminal; no Git operation was started.')
    if 'XDG_CONFIG_HOME' in inherited or 'EMAIL' in inherited:
        raise SigningError('Inherited Git configuration or identity redirect detected. Open a clean terminal.')
    env = {name: value for name, value in inherited.items() if name in SAFE_PROCESS_ENV}
    env['SSH_ASKPASS_REQUIRE'] = 'never'
    env['GIT_TERMINAL_PROMPT'] = '0'
    return env


def _run(args, *, stdin=None, secret=False):
    options = {'env': _safe_env(), 'capture_output': True, 'timeout': 45, 'check': False}
    if sys.platform == 'win32':
        options['creationflags'] = subprocess.CREATE_NO_WINDOW
    else:
        options['start_new_session'] = True
    # Explicitly close stdin even for read-only Git commands.
    buf = None
    if stdin is not None:
        if secret:
            buf = bytearray(stdin)
            buf.append(10)
            options['input'] = buf
        else:
            options['input'] = stdin
    else:
        options['stdin'] = subprocess.DEVNULL
    try:
        return subprocess.run([str(a) for a in args], **options)
    except (OSError, subprocess.TimeoutExpired):
        raise SigningError('Git or OpenSSH did not complete the reviewed operation.') from None
    finally:
        erase(buf)


def _git(root, *args, stdin=None):
    return _run(['git', '--no-replace-objects', '-C', str(root), *args], stdin=stdin)


def _value(result, label):
    if result.returncode:
        raise SigningError(label + ' could not be verified.')
    try:
        return result.stdout.decode('utf-8', 'strict').strip()
    except UnicodeError:
        raise SigningError(label + ' is not valid UTF-8.') from None


def _windows_tool():
    # The inbox Windows OpenSSH implementation can wait on the Windows console
    # rather than redirected stdin. Git for Windows ships its own OpenSSH, which
    # supports the reviewed pipe route. Only use the sibling installed tool.
    git = shutil.which('git.exe')
    if not git:
        raise SigningError('Git for Windows is required for the protected signing pipe.')
    exe = Path(git).absolute()
    if any(linked(q) for q in (exe, *exe.parents) if q.exists() or q.is_symlink()):
        raise SigningError('Linked Git installation is not supported for signing.')
    exe = exe.resolve()
    if exe.name.casefold() != 'git.exe' or exe.parent.name.casefold() not in ('cmd', 'bin'):
        raise SigningError('Choose an existing trusted Git for Windows installation.')
    root = exe.parent.parent
    if exe.parent.name.casefold() == 'bin' and root.name.casefold() in ('mingw64', 'mingw32', 'ucrt64', 'usr'):
        root = root.parent
    candidate = root / 'usr' / 'bin' / 'ssh-keygen.exe'
    if (not candidate.is_file() or candidate.stat().st_size > 20*1024*1024 or
            any(linked(q) for q in (candidate, *candidate.parents) if q.exists() or q.is_symlink())):
        raise SigningError('Git for Windows bundled OpenSSH ssh-keygen.exe is unavailable. No fallback to an unreviewed secret transport.')
    return candidate.resolve()


def _tool():
    if sys.platform == 'win32':
        return _windows_tool()
    candidate = shutil.which('ssh-keygen')
    if not candidate:
        raise SigningError('OpenSSH ssh-keygen is unavailable.')
    return Path(candidate).resolve()


def _public_key(raw):
    try:
        fields = raw.strip().split()
        if len(fields) < 2 or fields[0] != b'ssh-ed25519':
            raise ValueError
        blob = base64.b64decode(fields[1], validate=True)
        # Strict SSH wire format: 11-byte type ssh-ed25519 and 32-byte public key.
        if len(blob) != 51 or blob[:19] != b'\0\0\0\x0bssh-ed25519\0\0\0 ':
            raise ValueError
        normalized = b'ssh-ed25519 ' + base64.b64encode(blob)
        return normalized, hashlib.sha256(blob).hexdigest()
    except (ValueError, TypeError):
        raise SigningError('Only an ordinary OpenSSH Ed25519 key with matching .pub file is supported.') from None


def _safe_file(path):
    p = Path(path).expanduser().absolute()
    if any(linked(q) for q in (p, *p.parents) if q.exists() or q.is_symlink()):
        raise SigningError('Linked signing key paths are refused.')
    if not p.is_file() or p.stat().st_size > 1_048_576:
        raise SigningError('Signing key must be an ordinary bounded local file.')
    return p.resolve()


@dataclass(frozen=True)
class Plan:
    root: Path
    commit: str
    tag: str
    message: str
    key: Path
    public: bytes
    key_id: str
    tagger: str
    signer: Path

    def payload(self):
        return (f'object {self.commit}\ntype commit\ntag {self.tag}\n'
                f'tagger {self.tagger}\n\n{self.message}\n').encode('utf-8')


def prepare(repo, source, tag, message):
    root = Path(repo).expanduser().resolve(strict=True)
    if not root.is_dir() or Path(_value(_git(root, 'rev-parse', '--show-toplevel'), 'Git repository')).resolve() != root:
        raise SigningError('Choose the exact trusted Git repository root.')
    if not OID.fullmatch(source):
        raise SigningError('Enter a full lowercase reviewed Git commit ID.')
    commit = _value(_git(root, 'rev-parse', '--verify', '--end-of-options', source + '^{commit}'), 'Reviewed commit')
    if commit != source:
        raise SigningError('The reviewed target is not the exact commit.')
    if not TAG.fullmatch(tag) or _git(root, 'check-ref-format', 'refs/tags/' + tag).returncode:
        raise SigningError('Invalid release tag name.')
    if _git(root, 'show-ref', '--verify', '--quiet', 'refs/tags/' + tag).returncode != 1:
        raise SigningError('Tag exists or tag lookup failed. No overwrite.')
    if not 0 < len(message) <= 160 or not message.strip() or any(not c.isprintable() for c in message):
        raise SigningError('Tag annotation must be one non-empty printable line (up to 160 characters).')
    if _value(_git(root, 'config', '--get', 'gpg.format'), 'Git signing format') != 'ssh':
        raise SigningError('Configure SSH Git signing independently first; GPG, X.509, agents and hardware keys are not handled here.')
    configured = _value(_git(root, 'config', '--get', 'user.signingkey'), 'Git signing key')
    if not Path(configured).expanduser().is_absolute():
        raise SigningError('Configure an absolute private key path for this DPB operation.')
    key = _safe_file(configured)
    if key.is_relative_to(root):
        raise SigningError('Keep private signing keys outside the repository.')
    with key.open('rb') as stream:
        if stream.readline(128).strip() != b'-----BEGIN OPENSSH PRIVATE KEY-----':
            raise SigningError('An OpenSSH private key file is required; public or agent-only keys are not supported.')
    pub_file = _safe_file(str(key) + '.pub')
    public, key_id = _public_key(pub_file.read_bytes())
    tagger = _value(_git(root, 'var', 'GIT_COMMITTER_IDENT'), 'Git tagger identity')
    if not re.fullmatch(r'[^<>\x00-\x1f]+ <[^<>\x00-\x1f]+> [0-9]+ [+-][0-9]{4}', tagger):
        raise SigningError('Git tagger identity is invalid.')
    signer = _tool()
    if signer.is_relative_to(root):
        raise SigningError("Signing executable must be installed outside the repository.")
    return Plan(root, commit, tag, message, key, public, key_id, tagger, signer)


def _derive(plan, secret):
    result = _run([plan.signer, '-y', '-f', plan.key], stdin=secret, secret=True)
    if result.returncode:
        return False
    public, key_id = _public_key(result.stdout)
    if public != plan.public or key_id != plan.key_id:
        raise SigningError('The private key does not match the reviewed public key.')
    return True


def needs_secret(plan):
    """On unencrypted keys, avoid prompting for or saving an unnecessary secret."""
    return not _derive(plan, bytearray())


def create(plan, secret, *, approve=False):
    if approve is not True:
        raise SigningError('Explicit local signing approval is required.')
    if secret:
        validate_secret(secret)
    reviewed = prepare(plan.root, plan.commit, plan.tag, plan.message)
    if (reviewed.key, reviewed.public, reviewed.key_id, reviewed.signer) != (plan.key, plan.public, plan.key_id, plan.signer):
        raise SigningError('Signing key changed after review.')
    # Identity may contain a newer timestamp: compare only the identity component.
    if reviewed.tagger.rsplit(' ', 2)[0] != plan.tagger.rsplit(' ', 2)[0]:
        raise SigningError('Git tagger identity changed after review.')
    if not _derive(plan, secret):
        raise SigningError('OpenSSH could not unlock this key. Check the passphrase and key access; no tag written.')
    payload = plan.payload()
    with tempfile.TemporaryDirectory(prefix='dpb-tag-') as temp:
        folder = Path(temp)
        content = folder / 'tag'
        content.write_bytes(payload)
        result = _run([plan.signer, '-Y', 'sign', '-n', 'git', '-f', plan.key, content], stdin=secret, secret=True)
        path = content.with_suffix('.sig')
        if result.returncode or not path.is_file() or not 0 < path.stat().st_size <= 8192:
            raise SigningError('OpenSSH signing failed. No tag written.')
        signature = path.read_bytes().replace(b'\r\n', b'\n')
        if (not signature.startswith(b'-----BEGIN SSH SIGNATURE-----\n') or
                not signature.endswith(b'-----END SSH SIGNATURE-----\n')):
            raise SigningError('OpenSSH did not produce a valid SSH signature envelope.')
        obj = _value(_git(plan.root, 'hash-object', '-t', 'tag', '-w', '--stdin', stdin=payload + signature), 'Signed tag object')
        if not OID.fullmatch(obj):
            raise SigningError('Git did not return a valid tag object ID.')
        # Explicit one-key trust derived from the reviewed public key, not global settings.
        allowed = folder / 'allowed_signers'
        allowed.write_bytes(b'dpb-local ' + plan.public + b'\n')
        verified = _git(plan.root, '-c', 'gpg.format=ssh',
                        '-c', 'gpg.ssh.program=' + plan.signer.as_posix(),
                        '-c', 'gpg.ssh.allowedSignersFile=' + allowed.as_posix(),
                        'verify-tag', obj)
        if verified.returncode:
            raise SigningError('Signature verification failed. No tag reference was created.')
        exact = _value(_git(plan.root, 'rev-parse', '--verify', obj + '^{commit}'), 'Signed tag target')
        if exact != plan.commit:
            raise SigningError('Signed tag points to the wrong commit.')
        empty_hooks = folder / 'no-hooks'
        empty_hooks.mkdir()
        ref = 'refs/tags/' + plan.tag
        created = _git(plan.root, '-c', 'core.hooksPath=' + empty_hooks.as_posix(), 'update-ref',
                       '--no-deref', ref, obj, '0' * len(obj))
        if created.returncode:
            raise SigningError('Tag reference already exists or could not be created. No overwrite.')
    return obj


def menu():
    print('Create one annotated SSH-signed release tag in a trusted local repository. '
          'No commit, push, GitHub account changes, release or publication. This operation '
          'does not change external Git/SSH/GPG prompts or configure signing keys.')
    print('Use the repository’s existing SSH Ed25519 private key setting and exact full reviewed commit ID.')
    try:
        repo = input('Trusted repository root (Enter cancels): ').strip().strip('"')
        if not repo:
            return
        source = input('Exact full reviewed commit ID (Enter cancels): ').strip()
        if not source:
            return
        tag = input('New tag (Enter cancels): ').strip()
        if not tag:
            return
        message = input('One-line tag annotation (Enter cancels): ').strip()
        if not message:
            return
        plan = prepare(repo, source, tag, message)
        print('Repository: ' + str(plan.root))
        print('Commit: ' + plan.commit + '\nTag: ' + plan.tag + '\nAnnotation: ' + plan.message)
        print('Tagger: ' + plan.tagger + '\nSSH public key fingerprint (SHA-256 hex): ' + plan.key_id)
        print('OpenSSH tool: ' + str(plan.signer))
        if not sys.stdin.isatty() or not sys.stderr.isatty():
            raise SigningError('An interactive console is required.')
        if input('Type SIGN LOCAL TAG to authorize this exact tag (Enter cancels): ').strip() != 'SIGN LOCAL TAG':
            return
        prefs = preferences()
        secret = None
        typed = False
        vault = None
        try:
            if not needs_secret(plan):
                secret = bytearray()
                print('This key does not require a passphrase; none will be saved.')
            else:
                if prefs['save_passphrases'] and sys.platform == 'win32':
                    try:
                        vault = WindowsVault()
                    except SigningError:
                        print('Credential Manager unavailable. Manual transient entry only.')
                    if vault is not None:
                        print('A saved passphrase would be accessible to software running as you. ' + RISK)
                        if input('Type USE SAVED to retrieve this exact key entry, or Enter to type manually: ').strip() == 'USE SAVED':
                            secret = vault.get(plan.key_id)
                            if secret is None:
                                print('No saved entry for this key; type it manually.')
                if secret is None:
                    typed = True
                    secret = read_secret(reveal=prefs['show_passphrase'])
            obj = create(plan, secret, approve=True)
            print('Created and verified local tag object against the selected public key: ' + obj)
            print('GitHub Verified status requires the matching registered public key and remote verification. Nothing pushed.')
            if typed and secret and vault is not None and preferences()['save_passphrases']:
                print(RISK)
                if input('Type SAVE PASSPHRASE to save or replace the entry for this exact key (Enter skips): ').strip() == 'SAVE PASSPHRASE':
                    try:
                        vault.put(plan.key_id, secret)
                        print('Saved locally in Windows Credential Manager.')
                    except SigningError:
                        print('Tag created; Credential Manager saving failed. No DPB plaintext fallback.')
        finally:
            erase(secret)
    except (EOFError, KeyboardInterrupt):
        print('Operation cancelled. Inspect local tags before retrying if the tag step had started.')
    except OSError:
        raise SigningError('Local signing could not complete. Inspect local tags before retrying.') from None
