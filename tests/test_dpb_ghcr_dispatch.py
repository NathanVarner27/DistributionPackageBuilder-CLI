"""GHCR self-release is explicit and bound to one workflow."""
import json
import subprocess
import unittest
from unittest.mock import patch

from dbp import self_release


class PackagesDispatchTests(unittest.TestCase):
    def test_wrong_version_or_cancel_never_calls_github(self):
        with patch.object(self_release, 'ask', return_value=''), \
                patch.object(self_release.subprocess, 'run') as run:
            self_release.github_packages_release('0.4.3')
            self_release.github_packages_release('0.4.4')
        run.assert_not_called()

    def test_exact_approval_dispatches_only_reviewed_workflow(self):
        args = self_release.GHCR_V044_APPROVAL
        result = subprocess.CompletedProcess([], 0, stdout=json.dumps({
            'id': 1486676457, 'full_name': self_release.GHCR_REPO,
            'visibility': 'public', 'default_branch': 'main',
        }))
        with patch.object(self_release, 'ask', return_value=args), \
                patch.object(self_release.shutil, 'which', return_value='gh'), \
                patch.object(self_release.subprocess, 'run', side_effect=[
                    result, subprocess.CompletedProcess([], 0, stdout='NathanVarner27\n'),
                    subprocess.CompletedProcess([], 0, stdout='another-package\n'),
                    subprocess.CompletedProcess([], 0, stdout=''), subprocess.CompletedProcess([], 0),
                ]) as run:
            self_release.github_packages_release('0.4.4')
        self.assertEqual(run.call_count, 5)
        self.assertEqual(run.call_args.args[0], [
            'gh', 'workflow', 'run', 'dpb-v044-ghcr.yml', '--repo',
            'github.com/NathanVarner27/DistributionPackageBuilder-CLI',
            '--ref', 'main', '-f', 'approval=' + args,
            '-f', 'owner_inventory=first-package-verified-absent',
        ])

    def test_wrong_repo_stops_before_dispatch(self):
        result = subprocess.CompletedProcess([], 0, stdout='{"id": 7}')
        with patch.object(self_release, 'ask', return_value=self_release.GHCR_V044_APPROVAL), \
                patch.object(self_release.shutil, 'which', return_value='gh'), \
                patch.object(self_release.subprocess, 'run', return_value=result) as run:
            with self.assertRaisesRegex(self_release.CenterError, 'destination'):
                self_release.github_packages_release('0.4.4')
        run.assert_called_once()


    def test_owner_inventory_reports_existing_only_after_both_lists(self):
        with patch.object(self_release.subprocess, 'run', side_effect=[
                subprocess.CompletedProcess([], 0, stdout='NathanVarner27\n'),
                subprocess.CompletedProcess([], 0, stdout='distributionpackagebuilder-cli\n'),
                subprocess.CompletedProcess([], 0, stdout=''),
        ]) as run:
            self.assertEqual(self_release.ghcr_owner_inventory('gh'), 'existing-package')
        self.assertEqual(run.call_count, 3)

    def test_unreadable_owner_inventory_is_not_absence(self):
        with patch.object(self_release.subprocess, 'run', side_effect=[
                subprocess.CompletedProcess([], 0, stdout='NathanVarner27\n'),
                subprocess.CompletedProcess([], 0, stdout=''),
                subprocess.CompletedProcess([], 1, stdout=''),
        ]):
            with self.assertRaisesRegex(self_release.CenterError, 'inventory'):
                self_release.ghcr_owner_inventory('gh')


    def test_existing_package_versions_require_exact_approval_and_dispatch_only_their_workflow(self):
        info = subprocess.CompletedProcess([], 0, stdout=json.dumps({
            'id': 1486676457, 'full_name': self_release.GHCR_REPO,
            'visibility': 'public', 'default_branch': 'main',
        }))
        for version, workflow, approval in (
            ('0.4.5', 'dpb-v045-ghcr.yml', self_release.GHCR_V045_APPROVAL),
            ('0.4.6', 'dpb-v046-ghcr.yml', self_release.GHCR_V046_APPROVAL),
            ('0.4.7', 'dpb-v047-ghcr.yml', self_release.GHCR_V047_APPROVAL),
            ('0.5.0', 'dpb-v050-ghcr.yml', self_release.GHCR_V050_APPROVAL),
        ):
            with self.subTest(version=version):
                with patch.object(self_release, 'ask', return_value=self_release.GHCR_V044_APPROVAL), \
                        patch.object(self_release.subprocess, 'run') as run:
                    self_release.github_packages_release(version)
                run.assert_not_called()
                with patch.object(self_release, 'ask', return_value=approval), \
                        patch.object(self_release.shutil, 'which', return_value='gh'), \
                        patch.object(self_release, 'ghcr_owner_inventory', return_value='first-package-verified-absent'), \
                        patch.object(self_release.subprocess, 'run', return_value=info) as run:
                    with self.assertRaisesRegex(self_release.CenterError, 'existing GitHub package'):
                        self_release.github_packages_release(version)
                run.assert_called_once()
                with patch.object(self_release, 'ask', return_value=approval), \
                        patch.object(self_release.shutil, 'which', return_value='gh'), \
                        patch.object(self_release, 'ghcr_owner_inventory', return_value='existing-package'), \
                        patch.object(self_release.subprocess, 'run', side_effect=[info, subprocess.CompletedProcess([], 0)]) as run:
                    self_release.github_packages_release(version)
                self.assertEqual(run.call_args.args[0], [
                    'gh', 'workflow', 'run', workflow, '--repo',
                    'github.com/NathanVarner27/DistributionPackageBuilder-CLI', '--ref', 'main',
                    '-f', 'approval=' + approval, '-f', 'owner_inventory=existing-package',
                ])
