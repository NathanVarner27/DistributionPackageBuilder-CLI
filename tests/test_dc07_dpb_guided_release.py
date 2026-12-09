"""Guided release entrypoint exercises reviewed workers without network or builds."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dbp import cli, distribution_center as dc, self_release as release


class GuidedReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / 'source'
        self.repo.mkdir()
        self.output = self.root / 'out'
        self.output.mkdir()
        self.baseline = self.root / 'baseline.zip'
        self.baseline.touch()
        self.commit = 'a' * 40
        self.version = '0.4.7'
        self.build_files = dict.fromkeys(release.WORKER_FILES, b'# pinned worker\n')
        self.review_files = {release.DRAFT_WORKER: b'# pinned review\n'}
        self.inputs = (self.repo, 'git', self.commit, self.build_files, self.baseline, self.output)

    def create_assets(self, run_dir):
        assets = run_dir / 'DPB-Release-Review-fixture' / 'ReleaseAssets'
        assets.mkdir(parents=True)
        return assets

    def run_fixture(self, simulate, approval='VERIFY BUILD', v=0):
        with patch.object(release, '_build_inputs', return_value=self.inputs), \
                patch.object(release, 'checked_worker_files', return_value=self.review_files) as pin, \
                patch.object(release, 'ask', return_value=approval), \
                patch.object(release, 'launch_worker', side_effect=simulate) as build, \
                patch.object(release, '_run_draft_worker', return_value=v) as review, \
                redirect_stdout(StringIO()) as out:
            result = release.prepare_local_release(self.version)
        return result, pin, build, review, out.getvalue()

    def test_build_then_review_same_commit_and_fresh_assets_offline(self):
        # A completed earlier run next to the new run cannot be mistaken for it.
        stale = self.create_assets(self.output / 'previous')
        result, pin, build, review, out = self.run_fixture(lambda *a: self.create_assets(a[-1]))
        self.assertTrue(result)
        pin.assert_called_once_with('git', self.repo, self.commit, self.version,
                                    release.DRAFT_DIR, (release.DRAFT_WORKER,))
        args = build.call_args.args
        self.assertEqual(args[:4], (self.build_files, self.repo, self.commit, self.baseline))
        fresh = args[-1] / 'DPB-Release-Review-fixture' / 'ReleaseAssets'
        self.assertEqual(args[-1].parent, self.output)
        self.assertNotEqual(fresh, stale)
        review.assert_called_once_with((self.repo, self.commit, fresh, self.review_files),
                                       self.version, ('--local-review',))
        self.assertIn('Still to do: packaged acceptance', out)
        self.assertNotIn('ready to upload', out)

    def test_cancel_before_preflight_never_makes_run_folder(self):
        result, _, build, review, out = self.run_fixture(None, approval='')
        self.assertFalse(result)
        self.assertEqual(list(self.output.iterdir()), [])
        build.assert_not_called()
        review.assert_not_called()
        self.assertIn('did not start', out)

    def test_worker_cancelled_no_review_or_pass(self):
        def cancelled(*args):
            (args[-1] / 'DPB-Release-Review-fixture').mkdir()
        result, _, _, review, out = self.run_fixture(cancelled)
        self.assertFalse(result)
        review.assert_not_called()
        self.assertIn('Exact-file review did not run', out)
        self.assertNotIn('PASS:', out)

    def test_worker_failure_stops_before_review(self):
        with patch.object(release, '_build_inputs', return_value=self.inputs), \
                patch.object(release, 'checked_worker_files', return_value=self.review_files), \
                patch.object(release, 'ask', return_value='VERIFY BUILD'), \
                patch.object(release, 'launch_worker', side_effect=dc.CenterError('failed build')), \
                patch.object(release, '_run_draft_worker') as review, redirect_stdout(StringIO()):
            with self.assertRaisesRegex(dc.CenterError, 'failed build'):
                release.prepare_local_release(self.version)
        review.assert_not_called()

    def test_review_failure_stops_before_success(self):
        with self.assertRaisesRegex(dc.CenterError, 'Do not upload'):
            self.run_fixture(lambda *a: self.create_assets(a[-1]), v=1)

    def test_unexpected_output_is_not_reviewed(self):
        def mixed(*args):
            self.create_assets(args[-1])
            (args[-1] / 'unexpected').touch()
        with self.assertRaisesRegex(dc.CenterError, 'Unexpected build output'):
            self.run_fixture(mixed)

    def test_cli_and_menu_use_same_preparation_entrypoint(self):
        profile = {'meta': {'name': 'Distribution Package Builder', 'version': self.version}}
        with patch.object(release, 'prepare_local_release', return_value=True) as prepare, \
                patch('builtins.input', side_effect=['6', '0']), redirect_stdout(StringIO()):
            self.assertEqual(cli.main(['self-release', 'prepare']), 0)
            self.assertIsNone(dc.dpb_self_release_menu(profile))
            self.assertEqual([c.args for c in prepare.call_args_list], [(cli.VERSION,), (self.version,)])

    def test_cli_refuses_a_foreign_repo_and_reports_cancel(self):
        with patch.object(release, 'prepare_local_release', return_value=False) as prepare, \
                redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(cli.main(['--repo', str(self.root), 'self-release', 'prepare']), 2)
            prepare.assert_not_called()
            self.assertEqual(cli.main(['self-release', 'prepare']), 1)

    def test_pinned_review_mismatch_stops_before_build_approval(self):
        with patch.object(release, '_build_inputs', return_value=self.inputs), \
                patch.object(release, 'checked_worker_files', side_effect=dc.CenterError('tools differ')), \
                patch.object(release, 'ask') as ask, patch.object(release, 'launch_worker') as launch:
            with self.assertRaisesRegex(dc.CenterError, 'tools differ'):
                release.prepare_local_release(self.version)
        ask.assert_not_called()
        launch.assert_not_called()
