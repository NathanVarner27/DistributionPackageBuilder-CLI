"""DPB menu release build guards; no real build or provider access."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from dbp import distribution_center as dc, self_release as build


class DPBReleaseBuildTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.repo = Path(t.name) / 'repo'
        (self.repo / build.WORKER_DIR).mkdir(parents=True)
        (self.repo / '.git').mkdir()
        for name in build.WORKER_FILES:
            (self.repo / build.WORKER_DIR / name).write_bytes(b'# pinned worker\n')
        self.baseline = Path(t.name) / 'baseline.zip'
        self.baseline.write_bytes(b'fixture')
        self.output = Path(t.name) / 'output'
        self.output.mkdir()
        self.commit = 'a' * 40
        self.profile = {'meta': {'name': 'Distribution Package Builder', 'version': '0.4.3'},
                        'channels': {}, 'artifacts': []}

    def blobs(self, git, repo, commit, path):
        self.assertEqual(commit, self.commit)
        return b'[project]\nversion = "0.4.3"\n' if path == 'pyproject.toml' else b'# pinned worker\n'

    def test_commit_and_reviewed_worker_must_match_profile(self):
        with patch.object(build, 'read_git_blob', side_effect=self.blobs):
            self.assertEqual(set(build.checked_worker_files('git', self.repo, self.commit, '0.4.3')),
                             set(build.WORKER_FILES))
            with self.assertRaisesRegex(dc.CenterError, 'does not match'):
                build.checked_worker_files('git', self.repo, self.commit, '0.4.2')
            with self.assertRaisesRegex(dc.CenterError, 'full lowercase'):
                build.checked_worker_files('git', self.repo, 'main', '0.4.3')
            (self.repo / build.WORKER_DIR / build.WORKER).write_bytes(b'# changed\n')
            with self.assertRaisesRegex(dc.CenterError, 'tools differ'):
                build.checked_worker_files('git', self.repo, self.commit, '0.4.3')

    def test_worker_requires_explicit_preflight_confirmation(self):
        with patch.object(build, '__file__', str(self.repo / 'dbp' / 'self_release.py')), \
                patch.object(build, 'supported_build_python', return_value=True), \
                patch.object(build.shutil, 'which', return_value='git.exe'), \
                patch.object(build, 'read_git_blob', side_effect=self.blobs), \
                patch.object(build, 'prompt_path', side_effect=[self.baseline, self.output] * 2), \
                patch.object(build, 'ask', side_effect=[self.commit, '', self.commit, 'VERIFY BUILD']), \
                patch.object(build, 'launch_worker') as launch, redirect_stdout(StringIO()):
            build.build_local_release('0.4.3')
            launch.assert_not_called()
            build.build_local_release('0.4.3')
        launch.assert_called_once_with(dict.fromkeys(build.WORKER_FILES, b'# pinned worker\n'),
                                       self.repo.resolve(), self.commit, self.baseline.resolve(), self.output.resolve())

    def test_worker_invocation_is_local_and_does_not_request_publication(self):
        files = dict.fromkeys(build.WORKER_FILES, b'# pinned worker\n')

        def inspect_worker(argv, **kwargs):
            self.assertEqual(argv[1:3], ['-I', '-B'])
            stage = Path(argv[3]).parent
            self.assertEqual({p.name for p in stage.iterdir()}, set(build.WORKER_FILES))
            self.assertEqual(argv[4:], ['--repo', str(self.repo), '--commit', self.commit,
                                       '--baseline', str(self.baseline), '--output', str(self.output)])
            self.assertEqual(kwargs, {'cwd': self.repo})
            return subprocess.CompletedProcess(argv, 0)

        with patch.object(build.subprocess, 'run', side_effect=inspect_worker):
            build.launch_worker(files, self.repo, self.commit, self.baseline, self.output)

    def test_option_22_build_path_does_not_save_or_publish(self):
        with patch.object(dc, 'load', return_value={'dpb': self.profile}), \
                patch.object(dc, 'save') as save, patch.object(dc, 'fetch') as fetch, \
                patch.object(build, 'build_local_release') as local, \
                patch('builtins.input', side_effect=['1', '22', '2', '0', '0']), \
                redirect_stdout(StringIO()):
            dc.menu()
        local.assert_called_once_with('0.4.3')
        save.assert_not_called()
        fetch.assert_not_called()

    def test_wrong_environment_does_not_prompt(self):
        with patch.object(build, 'supported_build_python', return_value=False), \
                patch.object(build, 'ask') as ask, redirect_stdout(StringIO()) as out:
            build.build_local_release('0.4.3')
        ask.assert_not_called()
        self.assertIn('reviewed source checkout', out.getvalue())

    def test_option_22_reviews_assets_without_saving_or_querying_github(self):
        with patch.object(dc, 'load', return_value={'dpb': self.profile}), \
                patch.object(dc, 'save') as save, patch.object(dc, 'fetch') as fetch, \
                patch.object(build, 'review_local_release') as review, \
                patch('builtins.input', side_effect=['1', '22', '3', '0', '0']), \
                redirect_stdout(StringIO()):
            dc.menu()
        review.assert_called_once_with('0.4.3')
        save.assert_not_called()
        fetch.assert_not_called()

    def test_asset_worker_receives_local_only_flag(self):
        with patch.object(build, '__file__', str(self.repo / 'dbp' / 'self_release.py')), \
                patch.object(build.shutil, 'which', return_value='git'), \
                patch.object(build, 'checked_worker_files', return_value={build.DRAFT_WORKER: b'# fixture'}), \
                patch.object(build, 'prompt_path', return_value=self.output), \
                patch.object(build, 'ask', return_value=self.commit), \
                patch.object(build.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)) as launch, \
                redirect_stdout(StringIO()):
            build.review_local_release('0.4.3')
        argv = launch.call_args.args[0]
        self.assertIn('--local-review', argv)
        self.assertNotIn('--create-draft', argv)
        self.assertEqual(argv[argv.index('--version')+1], '0.4.3')

    def test_option_22_routes_to_github_drafts_without_saving_the_profile(self):
        with patch.object(dc, 'load', return_value={'dpb': self.profile}), \
                patch.object(dc, 'save') as save, \
                patch.object(build, 'github_draft_release') as draft, \
                patch('builtins.input', side_effect=['1', '22', '4', '0', '0']), \
                redirect_stdout(StringIO()):
            dc.menu()
        draft.assert_called_once_with('0.4.3')
        save.assert_not_called()

    def test_hosted_cancel_never_loads_inputs_or_launches_worker(self):
        with patch.object(build, '_review_checkout', return_value=(self.repo, 'git')), \
                patch.object(build, 'choose', return_value=None), \
                patch.object(build, '_draft_worker_inputs') as inputs, \
                patch.object(build, '_run_draft_worker') as launch, redirect_stdout(StringIO()):
            build.github_draft_release('0.4.3')
        inputs.assert_not_called()
        launch.assert_not_called()

    def test_hosted_modes_only_allow_preview_or_draft_flags(self):
        inputs = (self.repo, self.commit, self.output, {build.DRAFT_WORKER: b'# pinned\n'})
        cases = {'preview-private': (), 'create-private': ('--create-draft',),
                 'preview-public': ('--public-destination',),
                 'create-public': ('--public-destination', '--create-draft')}
        for mode, flags in cases.items():
            with self.subTest(mode=mode), \
                    patch.object(build, '_review_checkout', return_value=(self.repo, 'git')), \
                    patch.object(build, 'choose', return_value=mode), \
                    patch.object(build, '_draft_worker_inputs', return_value=inputs) as checked, \
                    patch.object(build.subprocess, 'run',
                                 return_value=subprocess.CompletedProcess([], 0)) as launch, \
                    redirect_stdout(StringIO()):
                build.github_draft_release('0.4.3')
            checked.assert_called_once_with('0.4.3', hosted=True, checkout=(self.repo, 'git'))
            argv = launch.call_args.args[0]
            self.assertEqual(argv[1:3], ['-I', '-B'])
            self.assertEqual(argv[4:], ['--repo', str(self.repo), '--assets', str(self.output),
                                        '--version', '0.4.3', '--commit', self.commit, *flags])

    def test_failed_creation_does_not_claim_nothing_was_uploaded(self):
        with patch.object(build, '_review_checkout', return_value=(self.repo, 'git')), \
                patch.object(build, 'choose', return_value='create-private'), \
                patch.object(build, '_draft_worker_inputs', return_value=object()), \
                patch.object(build, '_run_draft_worker', return_value=1), redirect_stdout(StringIO()):
            with self.assertRaisesRegex(dc.CenterError, 'inspect GitHub before retrying'):
                build.github_draft_release('0.4.3')


    def test_build_retries_inputs_in_place_before_approval(self):
        responses = iter(('main', self.commit, 'baseline.zip', str(self.baseline),
                          str(self.repo), str(self.output), 'VERIFY BUILD'))
        prompts = []

        def answer(prompt):
            prompts.append(prompt)
            return next(responses)

        with patch.object(build, '__file__', str(self.repo / 'dbp' / 'self_release.py')), \
                patch.object(build, 'supported_build_python', return_value=True), \
                patch.object(build.shutil, 'which', return_value='git.exe'), \
                patch.object(build, 'read_git_blob', side_effect=self.blobs), \
                patch('builtins.input', side_effect=answer), \
                patch.object(build, 'launch_worker') as launch, redirect_stdout(StringIO()) as out:
            build.build_local_release('0.4.3')
        self.assertEqual(prompts[0], prompts[1])
        self.assertEqual(prompts[2], prompts[3])
        self.assertEqual(prompts[4], prompts[5])
        self.assertIn('full lowercase Git commit SHA', out.getvalue())
        self.assertIn('Paste the full local path', out.getvalue())
        self.assertIn('outside the source repository', out.getvalue())
        launch.assert_called_once_with(dict.fromkeys(build.WORKER_FILES, b'# pinned worker\n'),
                                       self.repo.resolve(), self.commit, self.baseline.resolve(),
                                       self.output.resolve())

    def test_missing_baseline_can_cancel_before_output_or_approval(self):
        with patch.object(build, '__file__', str(self.repo / 'dbp' / 'self_release.py')), \
                patch.object(build, 'supported_build_python', return_value=True), \
                patch.object(build.shutil, 'which', return_value='git.exe'), \
                patch.object(build, 'read_git_blob', side_effect=self.blobs), \
                patch('builtins.input', side_effect=[self.commit, str(self.output / 'missing.zip'), '']) as ask, \
                patch.object(build, 'launch_worker') as launch, redirect_stdout(StringIO()) as out:
            build.build_local_release('0.4.3')
        self.assertEqual(ask.call_count, 3)
        self.assertIn('existing, accessible ZIP file', out.getvalue())
        launch.assert_not_called()

    def test_draft_does_not_ask_for_mode_outside_git_checkout(self):
        with patch.object(build, '__file__', str(self.output / 'dbp' / 'self_release.py')), \
                patch.object(build, 'choose') as choose, patch.object(build, 'ask') as ask:
            with self.assertRaisesRegex(dc.CenterError, 'reviewed DPB Git checkout'):
                build.github_draft_release('0.4.3')
        choose.assert_not_called()
        ask.assert_not_called()
