from contextlib import redirect_stdout
from io import BytesIO, StringIO, TextIOWrapper
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dbp import distribution_center as dc, release_everywhere as rw, release_everywhere_rehearsal as rq
from test_dc07_release_everywhere import fixture


class EverywhereRehearsalTests(unittest.TestCase):
    def setUp(self):
        self.profile, self.prior = fixture()
        self.profiles = (self.profile, self.prior)
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.folder / rq.FILENAME
        self.rows = rw.plan(self.profile, self.profiles, 'update',
                           ['store', 'github', 'ghcr', 'scoop', 'winget', 'choco'])

    def interact(self, resume, answer):
        with patch('builtins.input', side_effect=[str(self.folder), answer]), redirect_stdout(StringIO()) as output:
            rq.show_queue(self.profile, self.profiles, 'update', self.rows, resume=resume)
        return output.getvalue()

    def test_resume_from_disk_preserves_order_and_no_duplicate_steps(self):
        self.assertIn('SIMULATED PAUSE: WinGet', self.interact(False, 'SAVE REHEARSAL'))
        state = rq.read(self.path)
        self.assertEqual(state['completed'], ['store', 'github', 'ghcr', 'scoop'])
        self.assertEqual(state['waiting'], 'winget')
        untouched = self.path.read_bytes()
        self.assertIn('No queue progress changed', self.interact(True, ''))
        self.assertEqual(self.path.read_bytes(), untouched)
        result = self.interact(True, 'SIMULATE CLEAR')
        self.assertIn('Steps already recorded and not repeated: 4.', result)
        self.assertIn('REHEARSAL COMPLETE', result)
        self.assertEqual(rq.read(self.path)['completed'], ['store','github','ghcr','scoop','winget','choco'])
        with patch('builtins.input', side_effect=[str(self.folder)]), redirect_stdout(StringIO()) as output:
            rq.show_queue(self.profile, self.profiles, 'update', self.rows, resume=True)
        self.assertIn('Simulated steps recorded this time: 0.', output.getvalue())

    def test_cancel_existing_and_changed_plan_leave_checkpoint_unchanged(self):
        self.interact(False, '')
        self.assertFalse(self.path.exists())
        self.interact(False, 'SAVE REHEARSAL')
        old = self.path.read_bytes()
        with patch('builtins.input', return_value=str(self.folder)), self.assertRaisesRegex(dc.CenterError, 'already exists'):
            rq.show_queue(self.profile, self.profiles, 'update', self.rows, resume=False)
        self.profile['channels']['winget']['id'] = 'Other.Product'
        with patch('builtins.input', return_value=str(self.folder)), self.assertRaisesRegex(dc.CenterError, 'changed'):
            rq.show_queue(self.profile, self.profiles, 'update', self.rows, resume=True)
        self.assertEqual(old, self.path.read_bytes())

    def test_checkpoint_with_bad_progress_is_not_used(self):
        self.interact(False, 'SAVE REHEARSAL')
        state = rq.read(self.path)
        state['completed'] = ['github', 'store']
        self.path.write_text(json.dumps(state), encoding='utf-8')
        with patch('builtins.input', return_value=str(self.folder)), self.assertRaisesRegex(dc.CenterError, 'invalid progress'):
            rq.show_queue(self.profile, self.profiles, 'update', self.rows, resume=True)

    def test_resume_order_renders_on_legacy_windows_output(self):
        self.interact(False, 'SAVE REHEARSAL')
        with TextIOWrapper(BytesIO(), encoding='cp1252') as console:
            with patch('builtins.input', side_effect=[str(self.folder), 'SIMULATE CLEAR']), redirect_stdout(console):
                rq.show_queue(self.profile, self.profiles, 'update', self.rows, resume=True)
            console.flush()
            self.assertIn(b'Saved order: Microsoft Store -> GitHub Releases', console.buffer.getvalue())
        self.assertEqual(rq.read(self.path)['waiting'], None)

    def test_actual_menu_reopens_offline_queue(self):
        data = {'new': self.profile, 'old': self.prior}
        with TemporaryDirectory() as profile_home, patch.object(dc, 'folder_base', return_value=Path(profile_home)), \
                patch.object(dc, 'pick_application', return_value='new'):
            dc.save(data)
            with patch.object(dc, 'verify', side_effect=AssertionError('no provider calls')), \
                    patch.object(dc, 'save', side_effect=AssertionError('no release writes')), \
                    patch('builtins.input', side_effect=['25', '1', '1', '6 1 2 3 4 5', '3', str(self.folder),
                                                         'SAVE REHEARSAL', '0', '25', '1', '4', str(self.folder),
                                                         'SIMULATE CLEAR', '0', '0']), redirect_stdout(StringIO()) as output:
                dc.menu()
            self.assertEqual(dc.load(), data)
        self.assertIn('SIMULATED PAUSE: WinGet', output.getvalue())
        self.assertIn('Saved order: Microsoft Store', output.getvalue())
        self.assertIn('REHEARSAL COMPLETE', output.getvalue())
