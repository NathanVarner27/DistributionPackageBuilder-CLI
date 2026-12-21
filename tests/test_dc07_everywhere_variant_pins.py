from contextlib import redirect_stdout
from io import StringIO
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from dbp import distribution_center as dc, release_everywhere as rw, release_everywhere_rehearsal as rq
from dbp import everywhere_variant_pins as vp
from test_dc07_release_everywhere import fixture


class VariantPinTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.profile, self.prior = fixture()
        self.profiles = [self.profile, self.prior]
        self.rows = rw.plan(self.profile, self.profiles, 'update')
        self.store = self.rows[-1]
        self.stage = self.root / 'source'
        (self.stage / 'dbp').mkdir(parents=True)
        self.contents = {
            'dbp/cli.py': b'BANNER = "Distribution Package Builder | Safety DU05UDE13 | CLI v" + VERSION + " | Source: Microsoft Store"\n',
            'dbp/core.py': b'VERSION = "0.5.0"\n',
            'pyproject.toml': b'[project]\nname = "distribution-builder-pilot-cli"\nversion = "0.5.0"\n',
            'README.md': b'DPB variant test.\n',
        }
        for key, value in self.contents.items():
            (self.stage / key).write_bytes(value)
        self.receipt = self.root / 'Variant-Review.json'
        self.record = {'source_commit': 'a' * 40, 'source_version': '0.4.7', 'new_version': '0.5.0',
                       'source_label': 'Microsoft Store', 'mode': 'source', 'artifact': 'source',
                       'zip_sha256': None, 'installed': False, 'published': False,
                       'changed_files': {k: hashlib.sha256(v).hexdigest() for k,v in self.contents.items()
                                         if k in vp.cv.FILES}}
        self.receipt.write_text(json.dumps(self.record), encoding='utf-8')

    def test_source_pin_matches_one_channel_with_store_version_mapping(self):
        pin = vp.inspect(self.profile, self.store, self.receipt)
        self.assertEqual(pin['channel_version'], '0.5.0.0')
        self.assertEqual(pin['listing'], '9np5ftg4996z')
        with self.assertRaisesRegex(dc.CenterError, 'different channel'):
            vp.inspect(self.profile, self.rows[0], self.receipt)
        with self.assertRaisesRegex(dc.CenterError, 'does not match'):
            vp.inspect(self.profile, {**self.store, 'version': '0.6.0.0'}, self.receipt)

    def test_zip_pin_checks_all_bytes(self):
        archive = self.root / 'DPB-0.5.0-store-review-source.zip'
        with ZipFile(archive, 'x') as f:
            for name, value in self.contents.items():
                f.writestr(name, value)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.record.update(mode='zip', artifact=archive.name, zip_sha256=digest)
        self.receipt.write_text(json.dumps(self.record), encoding='utf-8')
        self.assertEqual(vp.inspect(self.profile,self.store,self.receipt)['source_sha256'], digest)
        with archive.open('ab') as f:
            f.write(b'tampered')
        with self.assertRaisesRegex(dc.CenterError, 'ZIP checksum'):
            vp.inspect(self.profile,self.store,self.receipt)

    def test_changed_non_mapped_file_stops_resume_without_advancing(self):
        pins = {'store': vp.inspect(self.profile, self.store, self.receipt)}
        with patch('builtins.input', side_effect=[str(self.root), 'SAVE REHEARSAL']), redirect_stdout(StringIO()):
            rq.show_queue(self.profile, self.profiles, 'update', self.rows, resume=False, pins=pins)
        state = self.root / rq.FILENAME
        old = state.read_bytes()
        self.assertEqual(rq.read(state)['plan']['source_pins'], pins)
        (self.stage / 'README.md').write_text('edited after approval')
        with patch('builtins.input', return_value=str(self.root)), self.assertRaisesRegex(dc.CenterError, 'pinned variant changed'):
            rq.show_queue(self.profile, self.profiles, 'update', self.rows, resume=True)
        self.assertEqual(state.read_bytes(), old)

    def test_actual_menu_pins_then_reopens_without_provider_calls(self):
        profile_home = self.root / 'profiles'
        profile_home.mkdir()
        answers = ['25','1','5','6',str(self.receipt),'PIN VARIANT','3',str(self.root),'SAVE REHEARSAL',
                   '0','25','1','4',str(self.root),'SIMULATE CLEAR','0','0']
        with patch.object(dc, 'folder_base', return_value=profile_home), patch.object(dc, 'pick_application', return_value='new'):
            dc.save({'new': self.profile, 'old': self.prior})
            with patch.object(dc, 'verify', side_effect=AssertionError('no provider')), \
                    patch('builtins.input', side_effect=answers), redirect_stdout(StringIO()) as text:
                dc.menu()
        self.assertIn('Pinned source: Microsoft Store', text.getvalue())
        self.assertIn('Pinned source files reverified: 1.', text.getvalue())
        self.assertIn('REHEARSAL COMPLETE', text.getvalue())
