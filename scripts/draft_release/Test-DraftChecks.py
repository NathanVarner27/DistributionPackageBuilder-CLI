import contextlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

script = Path(__file__).with_name('Prepare-DistributionPackageBuilderDraft.py')
spec = importlib.util.spec_from_file_location('dpb_draft', script)
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)


class PackageTests(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.repo = self.root/'repo'
        self.repo.mkdir()
        git = shutil.which('git')
        self.git = git
        def cmd(*a):
            return subprocess.check_output([git, '-C', str(self.repo), *a], text=True).strip()
        cmd('init', '-q')
        (self.repo/'pyproject.toml').write_text('[project]\nversion="0.4.1"')
        (self.repo/'RELEASE_NOTES-v0.4.1.md').write_text('Test release notes.')
        (self.repo/'LICENSE').write_text('fixture license', encoding='utf-8')
        cmd('add', '.')
        cmd('-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '-qm', 'fixture')
        self.commit = cmd('rev-parse', 'HEAD')
        self.assets = self.root/'ReleaseAssets'
        self.assets.mkdir()
        src, exe, portable = d.filenames('0.4.1')
        self.names = src, exe, portable
        d.git_archive(git, self.repo, self.commit, self.assets/src)
        (self.assets/exe).write_bytes(b'MZ test')
        self.pack()
        self.sums()

    def pack(self, embedded=b'MZ test'):
        src, exe, portable = self.names
        with zipfile.ZipFile(self.assets/portable,'w') as z:
            z.writestr(exe, embedded)
            z.writestr('THIRD-PARTY-NOTICES.txt',
                       'Third-party notices for Distribution Package Builder v0.4.1 (Windows x64)\n')
            z.writestr('WINDOWS-QUICK-START.txt', 'Distribution Package Builder 0.4.1 | Windows x64\n')
            z.writestr('licenses/DistributionPackageBuilder-LICENSE.txt', 'fixture license')
            z.writestr('licenses/Example.txt', 'example notice')

    def sums(self):
        (self.assets/d.MANIFEST).write_text(''.join(f'{d.digest(self.assets/n)}  {n}\n' for n in self.names))

    def args(self, create=False):
        return d.argparse.Namespace(repo=self.repo, assets=self.assets, version='0.4.1',
                                    commit=self.commit, create_draft=create)

    def runner(self, remote, args):
        with patch.object(d.shutil, 'which', return_value=self.git), patch.object(d, 'GitHub', return_value=remote), contextlib.redirect_stdout(io.StringIO()) as out:
            d.run(args)
            return out.getvalue()

    def test_signed_public_draft_rechecks_before_the_mocked_upload(self):
        remote = unittest.mock.Mock()
        remote.signed_target_allowed.return_value = None
        args = self.args(create=True)
        args.public_destination = True
        args.require_verified_tag_object = 'a' * 40
        with patch('builtins.input', return_value='CREATE PUBLIC REPO DRAFT v0.4.1'):
            output = self.runner(remote, args)
        self.assertIn('GitHub verified both exact signatures.', output)
        self.assertEqual(remote.signed_target_allowed.call_count, 2)
        remote.target_allowed.assert_not_called()
        self.assertEqual(remote.create.call_args.kwargs['tag_object'], 'a' * 40)

    def test_signed_public_draft_blocks_if_remote_tag_changes_after_confirmation(self):
        remote = unittest.mock.Mock()
        remote.signed_target_allowed.side_effect = [None, ValueError('reviewed tag changed')]
        args = self.args(create=True)
        args.public_destination = True
        args.require_verified_tag_object = 'a' * 40
        with patch('builtins.input', return_value='CREATE PUBLIC REPO DRAFT v0.4.1'):
            with self.assertRaisesRegex(ValueError, 'reviewed tag changed'):
                self.runner(remote, args)
        remote.create.assert_not_called()

    def test_signed_object_verifies_exact_git_ref_tag_and_commit(self):
        remote = d.GitHub('fake-gh', self.root)
        annotation = 'a' * 40
        signature = {'verified': True, 'reason': 'valid'}
        ref = {'ref': 'refs/tags/v0.4.1', 'object': {'type': 'tag', 'sha': annotation}}
        tag = {'sha': annotation, 'tag': 'v0.4.1', 'object': {'type': 'commit', 'sha': self.commit},
               'verification': signature}
        commit = {'sha': self.commit, 'verification': signature}
        with patch.object(remote,'api',side_effect=[ref,tag,commit,ref]) as api:
            remote.verified_objects('v0.4.1',self.commit,annotation)
        self.assertTrue(all(c.args[1:] == ('--method','GET') for c in api.call_args_list))
        with patch.object(remote,'api',side_effect=[ref,tag,{**commit,'verification':{'verified': False}}]):
            with self.assertRaisesRegex(ValueError,'commit signature'):
                remote.verified_objects('v0.4.1',self.commit,annotation)
        with patch.object(remote,'api',side_effect=[ref,{**tag,'verification':{'verified':False}}]):
            with self.assertRaisesRegex(ValueError,'tag signature'):
                remote.verified_objects('v0.4.1',self.commit,annotation)

    def test_preview_no_upload(self):
        remote = unittest.mock.Mock()
        remote.target_allowed.return_value = None
        self.assertIn('Preview only', self.runner(remote, self.args()))
        remote.create.assert_not_called()

    def test_existing_release_even_when_create_requested(self):
        remote = unittest.mock.Mock()
        remote.target_allowed.return_value = 'this version already has a release or draft'
        self.assertIn('Upload blocked', self.runner(remote, self.args()))
        with self.assertRaisesRegex(ValueError,'already has'):
            self.runner(remote, self.args(True))
        remote.create.assert_not_called()

    def test_confirmed_creation_and_recheck(self):
        remote = unittest.mock.Mock()
        remote.target_allowed.return_value = None
        with patch('builtins.input',return_value='CREATE DRAFT v0.4.1'):
            self.runner(remote, self.args(True))
        self.assertEqual(remote.target_allowed.call_count, 2)
        remote.create.assert_called_once()

    def test_repo_identity_and_visibility_are_required(self):
        gh = d.GitHub('gh', self.assets)
        verified = {'full_name': d.SLUG, 'id': d.REPOSITORY_ID, 'private': False}
        with patch.object(gh, 'api', return_value=verified):
            gh.verify_repo(expected_private=False)
            with self.assertRaisesRegex(ValueError, 'intended private'):
                gh.verify_repo(expected_private=True)
        with patch.object(gh, 'api', return_value={**verified, 'id': 1}):
            with self.assertRaisesRegex(ValueError, 'intended public'):
                gh.verify_repo(expected_private=False)
        with patch.object(gh, 'api', return_value={**verified, 'full_name': d.SLUG.removesuffix('-CLI')}):
            with self.assertRaisesRegex(ValueError, 'intended public'):
                gh.verify_repo(expected_private=False)
        with patch.object(gh, 'api', return_value={**verified, 'private': 0}):
            with self.assertRaisesRegex(ValueError, 'intended public'):
                gh.verify_repo(expected_private=False)

    def test_public_draft_requires_distinct_approval_and_visibility_recheck(self):
        remote = unittest.mock.Mock()
        remote.target_allowed.return_value = None
        args = self.args(True)
        args.public_destination = True
        with patch('builtins.input', return_value='CREATE DRAFT v0.4.1'):
            self.assertIn('Cancelled', self.runner(remote, args))
        remote.create.assert_not_called()
        remote.verify_repo.reset_mock()
        with patch('builtins.input', return_value='CREATE PUBLIC REPO DRAFT v0.4.1'):
            self.runner(remote, args)
        self.assertEqual(remote.verify_repo.call_args_list,
                         [unittest.mock.call(expected_private=False)] * 2)
        remote.create.assert_called_once()

    def test_public_draft_stops_if_visibility_changes_after_approval(self):
        remote = unittest.mock.Mock()
        remote.target_allowed.return_value = None
        remote.verify_repo.side_effect = [None, ValueError('visibility changed')]
        args = self.args(True)
        args.public_destination = True
        with patch('builtins.input', return_value='CREATE PUBLIC REPO DRAFT v0.4.1'):
            with self.assertRaisesRegex(ValueError, 'visibility changed'):
                self.runner(remote, args)
        remote.create.assert_not_called()

    def test_cancel_and_mismatched_assets(self):
        remote = unittest.mock.Mock()
        remote.target_allowed.return_value = None
        with patch('builtins.input',return_value=''):
            self.assertIn('Cancelled', self.runner(remote, self.args(True)))
        self.pack(b'MZ differs')
        self.sums()
        with self.assertRaisesRegex(ValueError,'differs from the standalone'):
            self.runner(remote,self.args())
        remote.create.assert_not_called()

    def test_tampered_source_with_matching_local_checksum(self):
        with zipfile.ZipFile(self.assets/self.names[0],'a') as z:
            z.writestr('EXTRA.txt','unexpected')
        self.sums()
        remote = unittest.mock.Mock()
        with self.assertRaisesRegex(ValueError,'exact tested commit'):
            self.runner(remote,self.args())
        remote.verify_repo.assert_not_called()

    def test_upload_arguments_and_digest_readback(self):
        gh = d.GitHub('gh',self.assets)
        expected = {n:d.digest(self.assets/n) for n in (*self.names,d.MANIFEST)}
        row = {'draft':True,'target_commitish':self.commit,'html_url':'draft-fixture',
               'assets':[dict(name=n, digest='sha256:'+h, size=(self.assets/n).stat().st_size, state='uploaded')
                         for n,h in expected.items()]}
        with patch.object(gh,'call',return_value='draft-fixture') as call, patch.object(gh,'releases',return_value=[row]), contextlib.redirect_stdout(io.StringIO()):
            gh.create('v0.4.1',self.commit,'fixture',self.repo/'RELEASE_NOTES-v0.4.1.md',expected)
            self.assertIn('--draft',call.call_args.args[0])
            self.assertNotIn('--clobber',call.call_args.args[0])
            row['draft'] = False
            with self.assertRaisesRegex(ValueError,'did not match'):
                gh.create('v0.4.1',self.commit,'fixture',self.repo/'RELEASE_NOTES-v0.4.1.md',expected)


    def prepare_local_review(self, license_text='fixture license', notice_version='0.4.1'):
        src, exe, portable = self.names
        d.git_archive(self.git, self.repo, self.commit, self.assets/src)
        with zipfile.ZipFile(self.assets/portable, 'w') as z:
            z.writestr(exe, (self.assets/exe).read_bytes())
            z.writestr('licenses/DistributionPackageBuilder-LICENSE.txt', license_text)
            z.writestr('THIRD-PARTY-NOTICES.txt',
                       f'Third-party notices for Distribution Package Builder v{notice_version} (Windows x64)\n')
            z.writestr('WINDOWS-QUICK-START.txt', 'Distribution Package Builder 0.4.1 | Windows x64\n')
        self.sums()
        args = self.args()
        args.local_review = True
        return args

    def test_local_review_requires_no_github_and_keeps_assets_unchanged(self):
        args = self.prepare_local_review()
        before = {p.name: d.digest(p) for p in self.assets.iterdir()}
        with patch.object(d.shutil, 'which', side_effect=lambda n: self.git if n == 'git' else None), \
             patch.object(d, 'GitHub') as gh, contextlib.redirect_stdout(io.StringIO()) as out:
            d.run(args)
        gh.assert_not_called()
        self.assertIn('No network request', out.getvalue())
        self.assertIn('project license matches source', out.getvalue())
        self.assertEqual(before, {p.name: d.digest(p) for p in self.assets.iterdir()})

    def test_hosted_upload_checks_notices_before_github(self):
        args = self.prepare_local_review(notice_version='0.4.0')
        args.local_review = False
        args.create_draft = True
        remote = unittest.mock.Mock()
        with self.assertRaisesRegex(ValueError, 'notices heading'):
            self.runner(remote, args)
        remote.verify_repo.assert_not_called()
        remote.create.assert_not_called()

    def test_local_review_rejects_license_mismatch_with_matching_hashes(self):
        args = self.prepare_local_review(license_text='different license')
        with self.assertRaisesRegex(ValueError, 'project license differs'):
            self.runner(unittest.mock.Mock(), args)

    def test_local_review_rejects_stale_notice_heading_with_matching_hashes(self):
        args = self.prepare_local_review(notice_version='0.4.0')
        with self.assertRaisesRegex(ValueError, 'notices heading'):
            self.runner(unittest.mock.Mock(), args)

    def test_apache_portable_notices_match_source_and_cannot_be_removed(self):
        root = Path(__file__).resolve().parents[2]
        source = self.root / 'ApacheSource.zip'
        portable = self.root / 'ApachePortable.zip'
        current = (root / 'NOTICE').read_bytes()
        marker = b'Prior-release attribution (historical terms; DPB is now Apache-2.0)\n\n'
        historic = current.replace(b'\r\n', b'\n').partition(marker)[2]
        for mode, problem in (
            ('current', None), ('current', 'tampered portable NOTICE'),
            ('current', 'absent portable NOTICE'), ('current', 'missing attribution in both'),
            ('current', 'unexpected companion'), ('historic', None),
            ('historic', 'missing legacy companion'),
        ):
            with self.subTest(mode=mode, problem=problem):
                notice = current
                if problem == 'missing attribution in both':
                    notice = current.replace(b'\r\n', b'\n').split(marker, 1)[0]
                    self.assertNotIn(marker, notice)
                with zipfile.ZipFile(source, 'w') as z:
                    for name in ('LICENSE', 'pyproject.toml'):
                        z.writestr(name, (root / name).read_bytes())
                    z.writestr('NOTICE', notice)
                    if mode == 'historic':
                        z.writestr('LICENSE-MIT.txt', historic)
                with zipfile.ZipFile(portable, 'w') as z:
                    z.writestr('licenses/DistributionPackageBuilder-LICENSE.txt', (root / 'LICENSE').read_bytes())
                    if problem != 'absent portable NOTICE':
                        z.writestr('licenses/DistributionPackageBuilder-NOTICE.txt',
                                   b'tampered' if problem == 'tampered portable NOTICE' else notice)
                    if (mode == 'historic' and problem != 'missing legacy companion') or problem == 'unexpected companion':
                        z.writestr('licenses/DistributionPackageBuilder-LICENSE-MIT.txt', historic)
                    z.writestr('THIRD-PARTY-NOTICES.txt',
                               'Third-party notices for Distribution Package Builder v0.4.4 (Windows x64)\n')
                    z.writestr('WINDOWS-QUICK-START.txt', 'Distribution Package Builder 0.4.4 | Windows x64\n')
                if problem is None:
                    d.current_package_text(source, portable, '0.4.4')
                else:
                    with self.assertRaisesRegex(ValueError, 'license companion|copyright and notice'):
                        d.current_package_text(source, portable, '0.4.4')

    def test_local_review_cannot_request_draft_creation(self):
        args = self.args(True)
        args.local_review = True
        with patch.object(d, 'GitHub') as gh, self.assertRaisesRegex(ValueError, 'cannot create a draft'):
            d.run(args)
        gh.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
