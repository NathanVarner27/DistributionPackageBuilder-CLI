"""Synthetic credentials only. No real account, key or repository is modified."""
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch, Mock

from dbp import signing_vault as vault, ssh_signed_tag as signing
from dbp import settings


class SigningPreferencesTest(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(vault, 'settings_path', return_value=self.base / 'settings.json'))

    def test_windows_git_bundled_openssh_path_is_explicit(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            exe = root / 'cmd' / 'git.exe'
            signer = root / 'usr' / 'bin' / 'ssh-keygen.exe'
            exe.parent.mkdir(parents=True)
            signer.parent.mkdir(parents=True)
            exe.write_bytes(b'git fixture')
            signer.write_bytes(b'openssh fixture')
            with patch.object(signing.shutil, 'which', return_value=str(exe)):
                self.assertEqual(signing._windows_tool(), signer.resolve())
            for layout in ('mingw64', 'mingw32', 'ucrt64', 'usr'):
                candidate = root / layout / 'bin' / 'git.exe'
                candidate.parent.mkdir(parents=True, exist_ok=True)
                candidate.write_bytes(b'git fixture')
                with patch.object(signing.shutil, 'which', return_value=str(candidate)):
                    self.assertEqual(signing._windows_tool(), signer.resolve())
            signer.unlink()
            with patch.object(signing.shutil, 'which', return_value=str(exe)):
                with self.assertRaises(vault.SigningError):
                    signing._windows_tool()

    def test_secure_defaults_and_malformed_settings(self):
        self.assertEqual(vault.preferences(), {'save_passphrases': False, 'show_passphrase': False})
        vault._path().write_text('{"schema":"dpb-signing-settings-v1","save_passphrases":true}', encoding='utf-8')
        self.assertEqual(vault.preferences(), {'save_passphrases': False, 'show_passphrase': False})
        vault.set_preference('show_passphrase', True)
        self.assertTrue(vault.preferences()['show_passphrase'])
        self.assertFalse(vault.preferences()['save_passphrases'])
        vault.set_preference('show_passphrase', False)
        self.assertFalse(vault.preferences()['show_passphrase'])

    def test_enable_requires_windows_and_consent(self):
        with patch.object(vault.sys, 'platform', 'linux'):
            with self.assertRaises(vault.SigningError):
                vault.set_preference('save_passphrases', True)
            with self.assertRaises(vault.SigningError):
                vault.WindowsVault()
        fake = Mock()
        with patch.object(vault, 'WindowsVault', return_value=fake), patch.object(vault.sys, 'platform', 'win32'), patch('builtins.input', side_effect=['1', '', '2', '', '0']), redirect_stdout(StringIO()):
            vault.menu()
        self.assertFalse(vault.preferences()['save_passphrases'])
        self.assertFalse(vault.preferences()['show_passphrase'])
        fake.put.assert_not_called()
        with patch.object(vault, 'WindowsVault', return_value=fake), patch.object(vault.sys, 'platform', 'win32'), patch('builtins.input', side_effect=['1', 'ENABLE SAVE', '2', 'SHOW PASSPHRASE', '0']), redirect_stdout(StringIO()):
            vault.menu()
        state = vault.preferences()
        self.assertTrue(state['save_passphrases'])
        self.assertTrue(state['show_passphrase'])
        with patch.object(vault.sys, 'platform', 'win32'), patch('builtins.input', side_effect=['1', 'DISABLE SAVE', '0']), redirect_stdout(StringIO()):
            vault.menu()
        self.assertFalse(vault.preferences()['save_passphrases'])

    def test_metadata_only_list_with_explicit_remove(self):
        fake = Mock()
        fake.keys.return_value = ['a' * 64]
        fake.remove.return_value = True
        with patch.object(vault, 'WindowsVault', return_value=fake), patch('builtins.input', side_effect=['3', '1', '', '3', '1', 'REMOVE', '0']), redirect_stdout(StringIO()) as out:
            vault.menu()
        fake.remove.assert_called_once_with('a' * 64)
        fake.get.assert_not_called()
        self.assertIn('a' * 64, out.getvalue())

    def test_settings_entrypoint(self):
        with patch.object(vault, 'menu') as menu, patch.object(settings, 'privacy_preferences', return_value={'remember_repository': True}), patch('builtins.input', side_effect=['4', '0']), redirect_stdout(StringIO()):
            settings.privacy_menu()
        menu.assert_called_once()


class MaskedInputTest(unittest.TestCase):
    def test_mask_backspace_and_erase(self):
        display = []
        result = vault._entry(iter('ab\bc\r').__next__, display.append, False)
        self.assertEqual(result, bytearray(b'ac'))
        self.assertEqual(''.join(display), 'Signing passphrase: **\b \b*\n')
        vault.erase(result)
        self.assertEqual(result, bytearray(b'\0\0'))

    def test_reveal_only_explicit(self):
        display = []
        result = vault._entry(iter('xy\r').__next__, display.append, True)
        self.assertIn('xy', ''.join(display))
        vault.erase(result)

    def test_cancellation_and_redirect(self):
        with self.assertRaises(vault.SigningError):
            vault._entry(iter('x\x03').__next__, lambda _: None, False)
        with patch.object(vault.sys.stdin, 'isatty', return_value=False):
            with self.assertRaises(vault.SigningError):
                vault.read_secret(reveal=True)

    def test_unicode_literal_extended_key_prefix_is_not_dropped(self):
        out = []
        result = vault._entry(iter(['à', 'A', '\r']).__next__, out.append, False)
        self.assertEqual(result, bytearray('àA', 'utf-8'))
        self.assertEqual(''.join(out), 'Signing passphrase: **\n')
        vault.erase(result)

    def test_windows_unicode_console_reads_literal_and_restores_mask(self):
        import ctypes
        from ctypes import wintypes
        native = Mock()
        native.GetStdHandle.return_value = 123
        def get_mode(handle, out):
            ctypes.cast(out, ctypes.POINTER(wintypes.DWORD))[0] = 0x0207
            return 1
        native.GetConsoleMode.side_effect = get_mode
        native.SetConsoleMode.return_value = 1
        typed = iter(('à', 'A', '\r'))
        def read_char(handle, buffer, n, count, reserved):
            buffer[0] = next(typed)
            ctypes.cast(count, ctypes.POINTER(wintypes.DWORD))[0] = 1
            return 1
        native.ReadConsoleW.side_effect = read_char
        with patch.object(vault.ctypes, 'WinDLL', return_value=native, create=True), patch.object(vault.sys, 'platform', 'win32'), patch.object(vault.sys.stdin, 'isatty', return_value=True), patch.object(vault.sys.stderr, 'isatty', return_value=True), patch.object(vault.sys.stderr, 'write') as display, patch.object(vault.sys.stderr, 'flush'):
            result = vault.read_secret()
        self.assertEqual(result, bytearray('àA', 'utf-8'))
        self.assertEqual(''.join(call.args[0] for call in display.call_args_list), 'Signing passphrase: **\n')
        self.assertEqual([call.args[1] for call in native.SetConsoleMode.call_args_list], [1, 0x0207])
        vault.erase(result)

    def test_unicode_surrogate(self):
        out = []
        result = vault._entry(iter(['\ud83d', '\ude00', '\r']).__next__, out.append, False)
        self.assertEqual(result, bytearray('😀', 'utf-8'))
        self.assertEqual(''.join(out), 'Signing passphrase: *\n')
        vault.erase(result)


def has_signer():
    try:
        return signing._tool().is_file()
    except vault.SigningError:
        return False


@unittest.skipUnless(shutil.which('git') and has_signer(), 'Git and supported OpenSSH required')
class SyntheticTagTest(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = self.base / 'repo'
        self.key = self.base / 'fixture_key'
        # This is an intentionally public synthetic fixture passphrase, never a live credential.
        self.secret = bytearray(b'DPB-fixture-only-2026')
        self.addCleanup(vault.erase, self.secret)
        fixture_home = self.base / 'home'
        fixture_home.mkdir()
        env = {name: value for name, value in os.environ.items()
               if not name.upper().startswith('GIT_') and name.upper() not in ('EMAIL', 'XDG_CONFIG_HOME')}
        env.update({'HOME': str(fixture_home), 'USERPROFILE': str(fixture_home)})
        self.enterContext(patch.dict(os.environ, env, clear=True))
        self.git('init', '-q', str(self.repo), cwd=self.base)
        self.git('config', 'user.name', 'Fixture Review')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('-c', 'commit.gpgsign=false', 'commit', '--allow-empty', '-qm', 'fixture')
        self.oid = self.git('rev-parse', 'HEAD')
        subprocess.run([str(signing._tool()), '-q', '-t', 'ed25519', '-N',
                        self.secret.decode(), '-f', str(self.key)], capture_output=True, check=True)
        self.git('config', 'gpg.format', 'ssh')
        self.git('config', 'user.signingkey', self.key.as_posix())

    def git(self, *args, cwd=None):
        return subprocess.check_output(['git', *args], cwd=cwd or self.repo, text=True).strip()

    def plan(self):
        return signing.prepare(self.repo, self.oid, 'v1.2.3', 'Synthetic signed release')

    def test_inherited_git_overrides_refused_before_any_subprocess(self):
        vars = ('GIT_CONFIG_GLOBAL', 'GIT_CONFIG_NOSYSTEM', 'GIT_CONFIG_COUNT',
                'GIT_CONFIG_KEY_0', 'GIT_CONFIG_VALUE_0', 'GIT_CONFIG_PARAMETERS',
                'GIT_DIR', 'GIT_COMMON_DIR', 'GIT_OBJECT_DIRECTORY',
                'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_WORK_TREE',
                'GIT_INDEX_FILE', 'GIT_NAMESPACE', 'GIT_EXEC_PATH',
                'GIT_COMMITTER_NAME', 'GIT_COMMITTER_EMAIL', 'GIT_COMMITTER_DATE',
                'GIT_AUTHOR_NAME', 'GIT_AUTHOR_EMAIL', 'git_dir', 'EMAIL',
                'XDG_CONFIG_HOME')
        for name in vars:
            with self.subTest(variable=name), patch.dict(os.environ, {name: 'fixture-override'}), patch.object(signing.subprocess, 'run') as run:
                with self.assertRaises(vault.SigningError):
                    self.plan()
                run.assert_not_called()
        with patch.dict(os.environ, {'GIT_PAGER': 'not-propagated', 'SSH_AUTH_SOCK': 'not-propagated',
                                    'UNRELATED_SECRET_TOKEN': 'fixture-only'}):
            env = signing._safe_env()
        self.assertNotIn('GIT_PAGER', env)
        self.assertNotIn('SSH_AUTH_SOCK', env)
        self.assertNotIn('UNRELATED_SECRET_TOKEN', env)
        self.assertEqual(env['GIT_TERMINAL_PROMPT'], '0')
        self.assertEqual(env['SSH_ASKPASS_REQUIRE'], 'never')

    def test_real_encrypted_ssh_signing_via_pipe(self):
        plan = self.plan()
        self.assertTrue(signing.needs_secret(plan))
        obj = signing.create(plan, self.secret, approve=True)
        self.assertEqual(self.git('rev-parse', 'v1.2.3'), obj)
        self.assertEqual(self.git('rev-parse', 'v1.2.3^{}'), self.oid)
        self.assertEqual(self.git('remote'), '')
        allowed = self.base / 'allowed'
        allowed.write_bytes(b'fixture ' + plan.public + b'\n')
        self.git('-c', 'gpg.ssh.allowedSignersFile=' + allowed.as_posix(), 'verify-tag', 'v1.2.3')
        with self.assertRaises(vault.SigningError):
            self.plan()  # existing tag cannot be replaced
        self.assertEqual(self.git('rev-parse', 'HEAD'), self.oid)

    def test_wrong_passphrase_and_declined_never_create_ref(self):
        plan = self.plan()
        with self.assertRaises(vault.SigningError):
            signing.create(plan, self.secret, approve=False)
        with self.assertRaises(vault.SigningError) as exc:
            signing.create(plan, bytearray(b'wrong synthetic'), approve=True)
        self.assertNotIn('wrong synthetic', str(exc.exception))
        self.assertEqual(self.git('tag'), '')

    def test_mismatch_public_key_blocked(self):
        plan = self.plan()
        other = self.base / 'other'
        subprocess.run([str(signing._tool()), '-q', '-t', 'ed25519', '-N', '', '-f', str(other)], capture_output=True, check=True)
        self.key.with_suffix('.pub').write_bytes(other.with_suffix('.pub').read_bytes())
        with self.assertRaises(vault.SigningError):
            signing.create(plan, self.secret, approve=True)
        self.assertEqual(self.git('tag'), '')

    def test_menu_cancel_and_save_only_after_verified_sign(self):
        fake = Mock()
        fake.get.return_value = None
        values = [str(self.repo), self.oid, 'v1.2.3', 'Fixture', '']
        with patch.object(signing.sys.stdin, 'isatty', return_value=True), patch.object(signing.sys.stderr, 'isatty', return_value=True), patch.object(signing, 'read_secret') as read_secret, patch('builtins.input', side_effect=values), redirect_stdout(StringIO()):
            signing.menu()
        read_secret.assert_not_called()
        self.assertEqual(self.git('tag'), '')

        # Mock OS selection and signer operation, ensure saving occurs only afterwards
        # and does not receive a plaintext path, command-line argument, or console output.
        events = []
        plan = self.plan()
        def create(*args, **kwargs):
            events.append('verified')
            return 'f' * 40
        def put(key_id, secret):
            self.assertEqual(key_id, plan.key_id)
            self.assertEqual(secret, bytearray(b'fixture only'))
            events.append('saved')
        fake.put.side_effect = put
        values = [str(self.repo), self.oid, 'v1.2.3', 'Fixture', 'SIGN LOCAL TAG', '', 'SAVE PASSPHRASE']
        typed = bytearray(b'fixture only')
        with patch.object(signing, 'prepare', return_value=plan), patch.object(signing, 'needs_secret', return_value=True), patch.object(signing, 'create', side_effect=create), patch.object(signing, 'WindowsVault', return_value=fake), patch.object(signing, 'preferences', return_value={'save_passphrases': True, 'show_passphrase': False}), patch.object(signing, 'read_secret', return_value=typed), patch.object(signing.sys, 'platform', 'win32'), patch.object(signing.sys.stdin, 'isatty', return_value=True), patch.object(signing.sys.stderr, 'isatty', return_value=True), patch('builtins.input', side_effect=values), redirect_stdout(StringIO()) as out:
            signing.menu()
        self.assertEqual(events, ['verified', 'saved'])
        self.assertEqual(typed, bytearray(len(typed)))
        self.assertNotIn('fixture only', out.getvalue())


@unittest.skipUnless(os.name == 'nt', 'Windows Credential Manager API acceptance')
class WindowsVaultAcceptance(unittest.TestCase):
    def test_synthetic_local_round_trip_and_remove(self):
        import secrets
        key_id = secrets.token_hex(32)
        secret = bytearray(b'dpb-synthetic-credential-only')
        store = vault.WindowsVault()
        self.addCleanup(vault.erase, secret)
        if key_id in store.keys():
            self.skipTest('Synthetic key ID unexpectedly exists.')
        self.addCleanup(store.remove, key_id)
        store.put(key_id, secret)
        retrieved = store.get(key_id)
        self.addCleanup(vault.erase, retrieved)
        self.assertEqual(retrieved, secret)
        self.assertIn(key_id, store.keys())
        self.assertTrue(store.remove(key_id))
        self.assertIsNone(store.get(key_id))
        self.assertNotIn(key_id, store.keys())


if __name__ == '__main__':
    unittest.main()
