"""Distribution preview and local builds: never publish or install."""
from __future__ import annotations
from pathlib import Path
import json
import struct
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from gpb.core import GPBError
from gpb.builders import verify_artifact
from gpb.windows_distribution import (
    recommend_names, default_prepared_folder, build_distribution_zip, prepare_prebuilt_exe,
    msix_plan, _manifest, build_unsigned_msix,
)


def make_pe():
    buf = bytearray(512)
    buf[:2] = b'MZ'
    struct.pack_into('<I', buf, 0x3c, 128)
    buf[128:132] = b'PE\x00\x00'
    struct.pack_into('<H', buf, 132, 0x8664)
    return bytes(buf)


def fake_png(size):
    # Complete transparent RGBA PNG fixture, including IDAT and CRC.
    import zlib
    def chunk(tag, payload):
        return (struct.pack('>I',len(payload)) + tag + payload +
                struct.pack('>I', zlib.crc32(tag+payload) & 0xffffffff))
    header = struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)
    scanlines = (b'\x00' + b'\x00\x00\x00\x00' * size) * size
    return (b'\x89PNG\r\n\x1a\n' +
            chunk(b'IHDR', header) + chunk(b'IDAT', zlib.compress(scanlines)) + chunk(b'IEND', b'') )

class WindowsDistributionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.app = self.root / 'ProjectShell'
        self.app.mkdir()
        (self.app / 'ProjectShell.exe').write_bytes(make_pe())
        (self.app / 'ProjectShell.ps1').write_text("Write-Host 'hello'\n", encoding='utf-8')
        (self.app / 'README.md').write_text('ProjectShell docs\n', encoding='utf-8')
        (self.app / 'Assets').mkdir()
        for size in (44, 50, 150):
            (self.app / 'Assets' / f'logo{size}.png').write_bytes(fake_png(size))
        self.out = self.root / 'out'

    def test_prefers_projectshell_configured_start_directory(self):
        with patch.dict('os.environ', {'PROJECTSHELL_START_DIRECTORY':str(self.app)}), \
             patch('gpb.windows_distribution.Path.cwd', return_value=self.root):
            choice = default_prepared_folder()
        self.assertEqual(choice['path'], str(self.app.resolve()))
        self.assertEqual(choice['source'], 'ProjectShell starting folder')

    def test_falls_back_to_cwd_for_older_projectshell(self):
        with patch.dict('os.environ', {'PROJECTSHELL_START_DIRECTORY':''}), \
             patch('gpb.windows_distribution.Path.cwd', return_value=self.app):
            choice = default_prepared_folder()
        self.assertEqual(choice['path'], str(self.app.resolve()))
        self.assertEqual(choice['source'], 'current working folder')

    def test_ignores_stale_or_relative_projectshell_folder(self):
        for invalid in ('missing', str(self.root / 'not-here')):
            with self.subTest(invalid=invalid), \
                 patch.dict('os.environ', {'PROJECTSHELL_START_DIRECTORY':invalid}), \
                 patch('gpb.windows_distribution.Path.cwd', return_value=self.app):
                self.assertEqual(default_prepared_folder()['path'], str(self.app.resolve()))

    def test_menu_accepts_enter_for_projectshell_default(self):
        from gpb.cli import guided_windows_distribution_menu
        responses = iter(['', 'ProjectShell.exe', '', '', '0'])
        prompts = []
        def input_stub(prompt=''):
            prompts.append(prompt)
            return next(responses)
        with patch.dict('os.environ', {'PROJECTSHELL_START_DIRECTORY':str(self.app)}), \
             patch('builtins.input', side_effect=input_stub):
            guided_windows_distribution_menu()
        suggested = prompts[0].split('[', 1)[1].rsplit(']', 1)[0]
        self.assertTrue(Path(suggested).samefile(self.app))
        self.assertTrue(prompts[1].startswith('Relative compiled x64 EXE'))

    def test_menu_override_custom_prepared_folder(self):
        from gpb.cli import guided_windows_distribution_menu
        responses = iter([str(self.app), 'ProjectShell.exe', '', '', '0'])
        with patch.dict('os.environ', {'PROJECTSHELL_START_DIRECTORY':str(self.root)}), \
             patch('builtins.input', side_effect=lambda prompt='': next(responses)):
            guided_windows_distribution_menu()

    def test_naming_is_advisory_not_store_reservation(self):
        result = recommend_names(self.app, 'PowerShell workspace manager')
        self.assertEqual(result['display_name_suggestions'][0], 'Project Shell')
        self.assertIn('ProjectShell', result['display_name_suggestions'])
        self.assertFalse(result['store_name_reserved'])
        self.assertEqual(result['suggested_filename_stem'], 'ProjectShell')

    def test_portable_zip_build_is_verified_and_does_not_overwrite(self):
        record = build_distribution_zip(self.app, self.out, 'ProjectShell', '1.1.0', 'ProjectShell.exe')
        archive = Path(record['artifact'])
        self.assertTrue(archive.is_file())
        self.assertEqual(record['format'], 'windows-distribution-zip')
        self.assertEqual(archive.name, 'ProjectShell-v1.1.0-Windows-x64.zip')
        self.assertEqual(verify_artifact(str(archive) + '.manifest.json')['status'], 'VERIFIED')
        with zipfile.ZipFile(archive) as z:
            self.assertIsNone(z.testzip())
            self.assertIn('ProjectShell.exe', z.namelist())
            self.assertIn('ProjectShell.ps1', z.namelist())
            self.assertNotIn('.github/workflows/ci.yml', z.namelist())
        with self.assertRaisesRegex(GPBError, 'overwrite'):
            build_distribution_zip(self.app, self.out, 'ProjectShell', '1.1.0', 'ProjectShell.exe')

    def test_rejects_missing_or_uncompiled_exe(self):
        with self.assertRaises(GPBError):
            build_distribution_zip(self.app, self.out, 'ProjectShell', '1.1.0', 'ProjectShell.ps1')
        (self.app / 'Fake.exe').write_bytes(b'not a Windows exe')
        with self.assertRaisesRegex(GPBError, 'PE signature'):
            prepare_prebuilt_exe(self.app, self.out, 'ProjectShell', '1.1.0', 'Fake.exe', True)

    def test_exe_requires_self_contained_confirmation(self):
        with self.assertRaisesRegex(GPBError, 'self-contained'):
            prepare_prebuilt_exe(self.app, self.out, 'ProjectShell', '1.1.0', 'ProjectShell.exe', False)
        record = prepare_prebuilt_exe(self.app, self.out, 'ProjectShell', '1.1.0', 'ProjectShell.exe', True)
        self.assertEqual(Path(record['artifact']).read_bytes(), make_pe())
        self.assertEqual(verify_artifact(str(record['artifact']) + '.manifest.json')['status'], 'VERIFIED')
        self.assertEqual(record['publish_status'], 'not-published')

    def test_secret_files_block_distribution(self):
        (self.app / '.env').write_text('DUMMY=fake', encoding='utf-8')
        with self.assertRaisesRegex(GPBError, 'Sensitive-looking'):
            build_distribution_zip(self.app, self.out, 'ProjectShell', '1.1.0', 'ProjectShell.exe')

    def test_invalid_version_and_output_inside_source_blocked(self):
        with self.assertRaisesRegex(GPBError, 'version'):
            build_distribution_zip(self.app, self.out, 'ProjectShell', '1.1', 'ProjectShell.exe')
        with self.assertRaisesRegex(GPBError, 'outside'):
            build_distribution_zip(self.app, self.app / 'dist', 'ProjectShell', '1.1.0', 'ProjectShell.exe')

    def test_msix_preflight_requires_real_partner_center_identity_and_icons(self):
        plan = msix_plan(self.app, 'Project Shell', '1.1.0', 'ProjectShell.exe')
        self.assertEqual(plan['status'], 'BLOCKED_STORE_PREFLIGHT')
        self.assertFalse(plan['store_certification_passed'])
        self.assertFalse(plan['store_identity_verified'])
        ready = msix_plan(self.app, 'Project Shell', '1.1.0', 'ProjectShell.exe',
                          identity='Example.ProjectShell', publisher='CN=Example Test',
                          publisher_display='Example Developer',
                          logo44='Assets/logo44.png', logo50='Assets/logo50.png',
                          logo150='Assets/logo150.png')
        self.assertEqual(ready['status'], 'READY_TO_BUILD_UNSIGNED_MSIX')
        self.assertEqual(ready['blocking'], [])
        self.assertFalse(ready['store_identity_verified'])

    def test_msix_manifest_xml_has_escaped_labels_and_full_trust(self):
        xml = _manifest('ACME & Project Shell', '1.1.0', 'ProjectShell.exe',
                        'Example.ProjectShell', 'CN=Example Test', 'Example Developer',
                        'Assets\\logo44.png', 'Assets\\logo50.png', 'Assets\\logo150.png')
        self.assertIn(b'ACME &amp; Project Shell', xml)
        self.assertIn(b'runFullTrust', xml)
        self.assertIn(b'Windows.FullTrustApplication', xml)
        self.assertIn(b'1.1.0.0', xml)

    def test_windows_sdk_required_no_implicit_install(self):
        with patch('sys.platform', 'linux'):
            with self.assertRaisesRegex(GPBError, 'Windows'):
                build_unsigned_msix(self.app, self.out, 'Project Shell', '1.1.0',
                        'ProjectShell.exe', identity='Example.ProjectShell',
                        publisher='CN=Example', publisher_display='Example',
                        logo44='Assets/logo44.png', logo50='Assets/logo50.png',
                        logo150='Assets/logo150.png',
                        makeappx=self.root / 'makeappx.exe')

    def test_msix_backend_cannot_publish_and_writes_outside_source(self):
        sdk = self.root / 'MakeAppx.exe'
        sdk.write_bytes(b'fake stub: only mocked, never executed')
        def pretend_makeappx(argv, **kwargs):
            self.assertFalse(kwargs['shell'])
            self.assertEqual(argv[1], 'pack')
            package = Path(argv[argv.index('/p') + 1])
            package.write_bytes(b'mock-msix-artifact')
            return type('Completed', (), {'returncode': 0, 'stdout': '', 'stderr': ''})()
        with patch('sys.platform', 'win32'), patch('gpb.windows_distribution.subprocess.run', side_effect=pretend_makeappx) as launched:
            result = build_unsigned_msix(self.app, self.out, 'Project Shell', '1.1.0',
                 'ProjectShell.exe', identity='Example.ProjectShell', publisher='CN=Example',
                 publisher_display='Example', logo44='Assets/logo44.png',
                 logo50='Assets/logo50.png', logo150='Assets/logo150.png', makeappx=sdk)
        self.assertEqual(launched.call_count, 1)
        self.assertIn('unsigned', Path(result['artifact']).name)
        self.assertEqual(result['format'], 'unsigned-store-candidate-msix')
        self.assertEqual(result['publish_status'], 'not-published')
        self.assertEqual(verify_artifact(str(result['artifact'])+'.manifest.json')['status'], 'VERIFIED')


if __name__ == '__main__':
    unittest.main()
