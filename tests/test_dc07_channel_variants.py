from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from dbp import channel_variants as cv, distribution_center as dc


@unittest.skipUnless(shutil.which('git'), 'git is required')
class ChannelVariantTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory()))
        self.repo = self.base / 'original'
        self.out = self.base / 'output'
        (self.repo / 'dbp').mkdir(parents=True)
        self.out.mkdir()
        (self.repo / 'dbp/core.py').write_text('VERSION = "0.4.7"\n', encoding='utf-8')
        (self.repo / 'dbp/cli.py').write_text(
            'BANNER = "Distribution Package Builder | Safety DU05UDE13 | CLI v" + VERSION\n', encoding='utf-8')
        (self.repo / 'pyproject.toml').write_text(
            '[project]\nname = "distribution-builder-pilot-cli"\nversion = "0.4.7"\n\n'
            '[unrelated]\nversion = "0.4.7"\n', encoding='utf-8')
        (self.repo / 'untouched.txt').write_bytes(b'Historic version 0.4.7 stays the same.\n')
        self.enterContext(patch.dict(os.environ, {
            'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': str(self.base / 'no.config'),
        }))
        self.git('init', '-q')
        self.git('config', 'core.hooksPath', str(self.base / 'empty-hooks'))
        self.git('config', 'user.name', 'Variant review')
        self.git('config', 'user.email', 'review@example.invalid')
        self.git('add', '.')
        self.git('commit', '-qm', 'Review source')

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.repo, text=True).strip()

    def test_keep_source_updates_mapped_fields_only(self):
        (self.repo / 'private-untracked.txt').write_text('not part of the commit')
        (self.repo / 'untouched.txt').write_text('local uncommitted edit')
        baseline = self.git('status', '--porcelain')
        variant = cv.mapping(self.repo, 'HEAD', '0.5.0', 'store')
        dest, record = cv.build(self.repo, variant, self.out, 'source', 'PREPARE VARIANT')
        self.assertIn('Source: Microsoft Store', (dest / 'dbp/cli.py').read_text())
        self.assertIn('VERSION = "0.5.0"', (dest / 'dbp/core.py').read_text())
        self.assertIn('[unrelated]\nversion = "0.4.7"', (dest / 'pyproject.toml').read_text())
        self.assertIn('Historic version 0.4.7', (dest / 'untouched.txt').read_text())
        self.assertFalse((dest / 'private-untracked.txt').exists())
        self.assertEqual(self.git('status', '--porcelain'), baseline)
        self.assertEqual(record['source_commit'], self.git('rev-parse', 'HEAD'))
        with self.assertRaisesRegex(dc.CenterError, 'already exists'):
            cv.build(self.repo, variant, self.out, 'source', 'PREPARE VARIANT')

    def test_temporary_copy_leaves_only_zip_and_receipt_and_can_omit_label(self):
        variant = cv.mapping(self.repo, 'HEAD', '0.5.0', 'neutral')
        output, receipt = cv.build(self.repo, variant, self.out, 'zip', 'PREPARE VARIANT')
        self.assertEqual({p.name for p in output.parent.iterdir()}, {output.name, 'Variant-Review.json'})
        self.assertEqual(len(receipt['zip_sha256']), 64)
        with ZipFile(output) as zipfile:
            self.assertIn(b'VERSION = "0.5.0"', zipfile.read('dbp/core.py'))
            self.assertNotIn(b'Source:', zipfile.read('dbp/cli.py'))

    def test_committed_crlf_source_is_mapped_without_losing_line_endings(self):
        self.git('config', 'core.autocrlf', 'false')
        for rel in cv.FILES:
            path = self.repo / rel
            lf = path.read_bytes().replace(b'\r\n', b'\n')
            path.write_bytes(lf.replace(b'\n', b'\r\n'))
        self.git('commit', '--allow-empty', '-qam', 'Explicit Windows CRLF files')
        variant = cv.mapping(self.repo, 'HEAD', '0.5.0', 'store')
        output, receipt = cv.build(self.repo, variant, self.out, 'source', 'PREPARE VARIANT')
        self.assertIn(b'VERSION = "0.5.0"\r\n', (output / 'dbp/core.py').read_bytes())
        self.assertIn(b'Source: Microsoft Store"\r\n', (output / 'dbp/cli.py').read_bytes())
        self.assertIn(b'[unrelated]\r\nversion = "0.4.7"\r\n', (output / 'pyproject.toml').read_bytes())
        self.assertEqual(len(receipt['changed_files']), 3)

    def test_bad_mapping_ref_and_inside_destination_do_not_write(self):
        with self.assertRaisesRegex(dc.CenterError, 'full Git commit'):
            cv.mapping(self.repo, 'main', '0.5.0', 'store')
        variant = cv.mapping(self.repo, 'HEAD', '0.5.0', 'store')
        with self.assertRaisesRegex(dc.CenterError, 'outside'):
            cv.build(self.repo, variant, self.repo, 'zip', 'PREPARE VARIANT')
        (self.repo / 'pyproject.toml').write_text('[project]\nversion = "1.0.0"\n', encoding='utf-8')
        self.git('commit', '-qam', 'Changed unrecognized mapping')
        with self.assertRaisesRegex(dc.CenterError, 'fields'):
            cv.mapping(self.repo, 'HEAD', '0.5.0', 'store')
        self.assertEqual(list(self.out.iterdir()), [])

    def test_menu_26_cancel_does_not_save_profile_or_create_files(self):
        profile = {'meta': {'name': 'DPB', 'version': '0.5.0'}, 'channels': {}, 'artifacts': []}
        with patch.object(dc, 'folder_base', return_value=self.base), patch.object(dc, 'pick_application', return_value='dpb'):
            dc.save({'dpb': profile})
            with patch.object(dc, 'save', side_effect=AssertionError('profile write')), \
                    patch('builtins.input', side_effect=['26', str(self.repo), '', '0.5.0', '7', '2',
                                                         str(self.out), '', '0']), redirect_stdout(StringIO()) as text:
                dc.menu()
        self.assertIn('CLI source label: Microsoft Store', text.getvalue())
        self.assertIn('Cancelled. Nothing written.', text.getvalue())
        self.assertEqual(list(self.out.iterdir()), [])
