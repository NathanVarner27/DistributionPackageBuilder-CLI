from contextlib import redirect_stdout
from io import StringIO
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from dbp import distribution_center as dc, everywhere_build_pins as bp, release_everywhere as rw
from dbp import release_everywhere_rehearsal as rq
from test_dc07_release_everywhere import fixture


def fake_private_build(root):
    v = '0.5.0'
    dest = root/'WindowsBuild'/'Deliverables'
    dest.mkdir(parents=True)
    exe = dest/f'Distribution-Package-Builder-v{v}-Windows-x64.exe'
    blob = bytearray(512)
    blob[:2] = b'MZ'
    struct.pack_into('<I', blob, 0x3c, 128)
    blob[128:132] = b'PE\x00\x00'
    struct.pack_into('<H', blob, 132, 0x8664)
    exe.write_bytes(blob)
    source = root/f'DPB-{v}-private-source.zip'
    portable = root/f'DPB-{v}-private-portable.zip'
    with ZipFile(source, 'x') as z:
        z.writestr('README.md','Private fixture only')
    with ZipFile(portable, 'x') as z:
        z.write(exe,exe.name)
        z.writestr('SHA256SUMS.txt', 'fixture')
        z.writestr('WINDOWS-QUICK-START.txt', 'fixture')
    sha = lambda f: hashlib.sha256(f.read_bytes()).hexdigest()
    (dest/'Build-Review.json').write_text(json.dumps({
        'schema': 'dpb-portable-exe-review-v1', 'name': exe.name, 'sha256': sha(exe),
        'help_smoke': 'Passed with a temporary profile and restricted PATH', 'signed': False,
    }), encoding='utf-8')
    receipt = root/bp.RECEIPT
    receipt.write_text(json.dumps({
        'version': v, 'help_smoke': 'passed', 'uploaded': False, 'signed': False, 'store_candidate': False,
        'exe': str(exe.relative_to(root)), 'exe_sha256': sha(exe), 'source_zip': source.name,
        'source_zip_sha256': sha(source), 'portable_zip': portable.name, 'portable_zip_sha256': sha(portable),
    }), encoding='utf-8')
    return receipt, exe


class EverywhereBuildPinsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.receipt, self.exe = fake_private_build(self.root)
        self.profile, self.prior = fixture()
        self.profiles = [self.profile, self.prior]
        self.rows = rw.plan(self.profile, self.profiles, 'update')

    def test_binds_three_private_files_to_only_the_exact_github_tag(self):
        pin = bp.inspect(self.profile, self.rows[0], self.receipt)
        self.assertEqual(set(pin['files']), {'source ZIP','Windows EXE','portable ZIP'})
        self.assertTrue(pin['private_candidate'])
        self.assertEqual(pin['tag'], 'v0.5.0')
        for other in (self.rows[-1], {**self.rows[0], 'version':'v0.6.0'}):
            with self.assertRaisesRegex(dc.CenterError, 'exact DPB GitHub Release'):
                bp.inspect(self.profile, other, self.receipt)

    def test_save_mutation_blocks_resume_without_changing_progress(self):
        pin = bp.inspect(self.profile, self.rows[0], self.receipt)
        with patch('builtins.input', side_effect=[str(self.root),'SAVE REHEARSAL']), redirect_stdout(StringIO()):
            rq.show_queue(self.profile,self.profiles,'update',self.rows,resume=False,build_pin=pin)
        file = self.root/rq.FILENAME
        self.assertEqual(rq.read(file)['plan']['private_build_pin'],pin)
        before = file.read_bytes()
        self.exe.write_bytes(self.exe.read_bytes()+b'different')
        with patch('builtins.input', return_value=str(self.root)), self.assertRaisesRegex(dc.CenterError,'failed recheck'):
            rq.show_queue(self.profile,self.profiles,'update',self.rows,resume=True)
        self.assertEqual(file.read_bytes(),before)

    def test_actual_menu_pins_and_resumes_without_provider_calls(self):
        profile_home = self.root/'profiles'
        profile_home.mkdir()
        prompts = ['25','1','6',str(self.receipt),'PIN PRIVATE BUILD','3',str(self.root),'SAVE REHEARSAL',
                   '0','25','1','4',str(self.root),'SIMULATE CLEAR','0','0']
        with patch.object(dc,'folder_base',return_value=profile_home), patch.object(dc,'pick_application',return_value='target'):
            dc.save({'target': self.profile,'prior': self.prior})
            with patch('builtins.input',side_effect=prompts), patch.object(dc,'verify',side_effect=AssertionError('no provider')), \
                    redirect_stdout(StringIO()) as captured:
                dc.menu()
        self.assertIn('Pinned 3 private build files.',captured.getvalue())
        self.assertIn('Private build files reverified: 3.',captured.getvalue())
        self.assertIn('REHEARSAL COMPLETE',captured.getvalue())
