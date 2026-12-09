"""Guided release entrypoint exercises reviewed workers without network or builds."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch

from dbp import cli, distribution_center as dc, self_release as release


class GuidedReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve(strict=True)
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
        for name in release._guided_names(self.version):
            (assets / name).write_bytes(name.encode('utf-8'))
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

    def completed_review(self):
        ok, _, build, _, _ = self.run_fixture(lambda *a: self.create_assets(a[-1]))
        self.assertTrue(ok)
        run_dir = build.call_args.args[-1]
        return run_dir, release._guided_assets(run_dir, has_receipt=True)

    def test_success_records_exact_commit_and_four_hashes(self):
        run_dir, assets = self.completed_review()
        receipt = json.loads((run_dir / release.GUIDED_RECEIPT).read_text(encoding='utf-8'))
        self.assertEqual(receipt, {
            'schema': release.GUIDED_SCHEMA, 'version': self.version, 'commit': self.commit,
            'sha256': release._guided_hashes(assets, self.version),
        })
        self.assertFalse((assets / release.GUIDED_RECEIPT).exists())

    def test_resume_revalidates_review_without_rebuilding_or_rewriting(self):
        run_dir, assets = self.completed_review()
        path = run_dir / release.GUIDED_RECEIPT
        before = path.read_bytes()
        with patch.object(release, '_review_checkout', return_value=(self.repo, 'git')), \
                patch.object(release, 'checked_worker_files', return_value=self.review_files) as pin, \
                patch.object(release, '_run_draft_worker', return_value=0) as review, \
                patch.object(release, 'launch_worker') as launch, redirect_stdout(StringIO()):
            self.assertTrue(release.resume_local_release(self.version, run_dir))
        pin.assert_called_once_with('git', self.repo, self.commit, self.version,
                                    release.DRAFT_DIR, (release.DRAFT_WORKER,))
        review.assert_called_once_with((self.repo, self.commit, assets, self.review_files),
                                       self.version, ('--local-review',))
        launch.assert_not_called()
        self.assertEqual(path.read_bytes(), before)

    def test_resume_rejects_redirected_ancestor_before_reading_receipt(self):
        run_dir, _ = self.completed_review()
        ordinary = release._ordinary_directory
        with patch.object(release, '_review_checkout', return_value=(self.repo, 'git')), \
                patch.object(release, '_ordinary_directory',
                             side_effect=lambda path: path != self.output and ordinary(path)), \
                patch.object(release, '_read_guided_receipt') as read:
            with self.assertRaisesRegex(dc.CenterError, 'path contains a redirected folder'):
                release.resume_local_release(self.version, run_dir)
        read.assert_not_called()

    def test_resume_accepts_normalized_local_directory(self):
        run_dir, assets = self.completed_review()
        # Simulate a harmless spelling difference like Windows short-name
        # expansion while keeping the supplied path a real ordinary directory.
        alias = run_dir.with_name('DPB-Guided-alias')
        alias.mkdir()
        with patch.object(release, '_review_checkout', return_value=(self.repo, 'git')), \
                patch.object(type(alias), 'resolve', autospec=True, return_value=run_dir) as resolve, \
                patch.object(release, 'checked_worker_files', return_value=self.review_files), \
                patch.object(release, '_run_draft_worker', return_value=0) as review, redirect_stdout(StringIO()):
            self.assertTrue(release.resume_local_release(self.version, alias))
        resolve.assert_called_once_with(alias, strict=True)
        review.assert_called_once_with((self.repo, self.commit, assets, self.review_files),
                                       self.version, ('--local-review',))

    def test_resume_modified_file_stops_before_review_or_build(self):
        run_dir, assets = self.completed_review()
        (assets / 'SHA256SUMS.txt').write_bytes(b'changed')
        with patch.object(release, '_review_checkout', return_value=(self.repo, 'git')), \
                patch.object(release, 'checked_worker_files') as pin, \
                patch.object(release, '_run_draft_worker') as review, patch.object(release, 'launch_worker') as launch:
            with self.assertRaisesRegex(dc.CenterError, 'Reviewed files changed'):
                release.resume_local_release(self.version, run_dir)
        pin.assert_not_called()
        review.assert_not_called()
        launch.assert_not_called()

    def test_resume_legacy_folder_has_no_receipt_and_cannot_build(self):
        run_dir = self.output / 'DPB-Guided-old'
        self.create_assets(run_dir)
        with patch.object(release, '_review_checkout', return_value=(self.repo, 'git')), \
                patch.object(release, '_run_draft_worker') as review, patch.object(release, 'launch_worker') as launch:
            with self.assertRaisesRegex(dc.CenterError, 'No guided review receipt'):
                release.resume_local_release(self.version, run_dir)
        review.assert_not_called()
        launch.assert_not_called()

    def test_resume_wrong_version_or_invalid_receipt_never_continues(self):
        run_dir, _ = self.completed_review()
        with patch.object(release, '_review_checkout', return_value=(self.repo, 'git')), \
                patch.object(release, '_run_draft_worker') as review:
            with self.assertRaisesRegex(dc.CenterError, 'receipt version does not match'):
                release.resume_local_release('0.4.8', run_dir)
            (run_dir / release.GUIDED_RECEIPT).write_text('[]', encoding='utf-8')
            with self.assertRaisesRegex(dc.CenterError, 'Unrecognized guided review receipt'):
                release.resume_local_release(self.version, run_dir)
        review.assert_not_called()

    def test_build_does_not_record_receipt_if_files_change_during_review(self):
        def changed(inputs, *_):
            (inputs[2] / 'SHA256SUMS.txt').write_bytes(b'changed after build')
            return 0
        with patch.object(release, '_build_inputs', return_value=self.inputs), \
                patch.object(release, 'checked_worker_files', return_value=self.review_files), \
                patch.object(release, 'ask', return_value='VERIFY BUILD'), \
                patch.object(release, 'launch_worker', side_effect=lambda *a: self.create_assets(a[-1])), \
                patch.object(release, '_run_draft_worker', side_effect=changed), redirect_stdout(StringIO()):
            with self.assertRaisesRegex(dc.CenterError, 'changed during review'):
                release.prepare_local_release(self.version)
        self.assertFalse(list(self.output.rglob(release.GUIDED_RECEIPT)))

    def test_cli_and_menu_resume_same_flow(self):
        profile = {'meta': {'name': 'Distribution Package Builder', 'version': self.version}}
        with patch.object(release, 'resume_local_release', return_value=True) as review, \
                patch.object(release, 'prepare_local_release') as build, \
                patch('builtins.input', side_effect=['7', '0']), redirect_stdout(StringIO()):
            self.assertEqual(cli.main(['self-release', 'prepare', '--resume', str(self.output)]), 0)
            self.assertIsNone(dc.dpb_self_release_menu(profile))
        self.assertEqual([c.args for c in review.call_args_list],
                         [(cli.VERSION, str(self.output)), (self.version,)])
        build.assert_not_called()
