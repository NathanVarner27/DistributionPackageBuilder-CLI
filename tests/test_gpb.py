from __future__ import annotations
import json
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from gpb.core import GPBError, analyze, npm_command, safe_files, validate_repo
from gpb.builders import build_zip, build_npm, verify_artifact
from gpb.ai_bridge import ai_status, create_request, invoke_trusted_adapter, read_response, set_ai_folder
from gpb.gitops import prepare_worktree, commit_worktree, create_draft_release
from gpb.publisher import npm_publish_preview, publish_npm
from gpb.cli import main


def git(repo, *args):
    result = subprocess.run(['git', '-C', str(repo), *args], capture_output=True, text=True, check=False)
    if result.returncode:
        raise AssertionError(f'git failed: {args}\n{result.stderr}')
    return result.stdout.strip()


class RepositoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.repo = self.base / 'my_library'
        self.repo.mkdir()
        (self.repo / 'src').mkdir()
        (self.repo / 'src' / 'hello.py').write_text('def hello():\n    return "hello"\n', encoding='utf-8')
        (self.repo / 'README.md').write_text('# Example\n', encoding='utf-8')
        (self.repo / 'LICENSE').write_text('MIT\n', encoding='utf-8')
        git(self.repo, 'init', '-q', '-b', 'main')
        git(self.repo, 'config', 'user.email', 'test@example.test')
        git(self.repo, 'config', 'user.name', 'GPB tests')
        git(self.repo, 'add', '.')
        git(self.repo, 'commit', '-q', '-m', 'initial')

    def tearDown(self):
        self.tmp.cleanup()

    def test_windows_npm_cmd_uses_node_directly(self):
        # Windows Node installs npm.cmd, which cannot be launched as bare 'npm'
        # reliably from Python. Assert we use node.exe + npm-cli.js, not shell=True.
        node_dir = self.base / 'Node JS with spaces'
        cli_file = node_dir / 'node_modules' / 'npm' / 'bin' / 'npm-cli.js'
        cli_file.parent.mkdir(parents=True)
        cli_file.write_text('// example npm entrypoint', encoding='utf-8')
        node = node_dir / 'node.exe'
        node.touch()
        npm_shim = node_dir / 'npm.cmd'
        npm_shim.touch()

        def which(cmd):
            return {'npm.exe': None, 'node.exe': str(node), 'npm.cmd': str(npm_shim)}.get(cmd)

        with patch('gpb.core._is_windows', return_value=True), patch('gpb.core.shutil.which', side_effect=which):
            self.assertEqual(npm_command(), [str(node), str(cli_file)])

    def test_windows_npm_prefers_node_bundled_cli_over_global_shim(self):
        node_dir = self.base / 'Program Files' / 'nodejs'
        global_dir = self.base / 'AppData' / 'Roaming' / 'npm'
        node_cli = node_dir / 'node_modules' / 'npm' / 'bin' / 'npm-cli.js'
        global_cli = global_dir / 'node_modules' / 'npm' / 'bin' / 'npm-cli.js'
        for f in (node_cli, global_cli):
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text('// mocked npm CLI', encoding='utf-8')
        node = node_dir / 'node.exe'
        shim = global_dir / 'npm.cmd'
        node.touch(); shim.touch()
        def which(cmd):
            return {'npm.exe': None, 'node.exe': str(node), 'npm.cmd': str(shim)}.get(cmd)
        with patch('gpb.core._is_windows', return_value=True), patch('gpb.core.shutil.which', side_effect=which):
            self.assertEqual(npm_command(), [str(node), str(node_cli)])

    def test_windows_npm_shim_without_cli_reports_unavailable(self):
        node_dir = self.base / 'nodejs'
        node_dir.mkdir()
        node = node_dir / 'node.exe'
        shim = node_dir / 'npm.cmd'
        node.touch(); shim.touch()
        def which(cmd):
            return {'npm.exe': None, 'node.exe': str(node), 'npm.cmd': str(shim)}.get(cmd)
        with patch('gpb.core._is_windows', return_value=True), patch('gpb.core.shutil.which', side_effect=which):
            with self.assertRaisesRegex(GPBError, 'npm-cli.js'):
                npm_command()

    def test_windows_npm_build_calls_node_cli_without_shell(self):
        (self.repo/'package.json').write_text(json.dumps({'name': '@demo/pkg', 'version': '1.0.0'}))
        git(self.repo, 'add', 'package.json'); git(self.repo, 'commit', '-q', '-m', 'npm')
        with patch('gpb.builders.npm_command', return_value=['C:/node/node.exe', 'C:/node/npm-cli.js']), \
             patch('gpb.builders.call', side_effect=GPBError('Simulated command; no shell launch')) as mocked:
            with self.assertRaisesRegex(GPBError, 'Simulated command'):
                build_npm(self.repo, self.base/'npm-out')
        args = mocked.call_args.args[0]
        self.assertEqual(args[:3], ['C:/node/node.exe', 'C:/node/npm-cli.js', 'pack'])
        self.assertIn('--ignore-scripts', args)
        self.assertIn('--offline', args)
        self.assertNotIn('.', args)
        self.assertIn('--dry-run=false', args)
        self.assertNotIn('--json', args)
        self.assertNotIn('--pack-destination', args)
        self.assertEqual(mocked.call_args.kwargs['cwd'].name, 'source')
        self.assertFalse((self.repo/'dist').exists())

    def test_npm_pack_does_not_pass_legacy_destination_option(self):
        # npm 7 on Windows treated the destination path as a package operand,
        # searching for output/package.json. Pack current working directory with
        # no positional operands, and detect the tarball from disk.
        (self.repo/'package.json').write_text(json.dumps({'name': '@example/legacy', 'version': '0.1.0'}))
        git(self.repo, 'add', 'package.json'); git(self.repo, 'commit', '-q', '-m', 'npm')
        with patch('gpb.builders.call', side_effect=GPBError('stop before execution')) as spy:
            with self.assertRaisesRegex(GPBError, 'stop before execution'):
                build_npm(self.repo, self.base/'out')
        args = spy.call_args.args[0]
        self.assertEqual(args[len(npm_command()):],
                         ['pack', '--ignore-scripts', '--offline', '--dry-run=false'])
        self.assertEqual(spy.call_args.kwargs['cwd'].name, 'source')

    def _make_npm_repo(self):
        (self.repo/'package.json').write_text(json.dumps({'name': '@example/compat', 'version': '0.1.0'}))
        git(self.repo, 'add', 'package.json')
        git(self.repo, 'commit', '-q', '-m', 'add npm')

    def test_npm_accepts_plain_legacy_stdout(self):
        if not shutil.which('npm'):
            self.skipTest('npm unavailable')
        from gpb.core import call as actual_call
        self._make_npm_repo()
        def legacy_stdout(*args, **kwargs):
            result = actual_call(*args, **kwargs)
            return subprocess.CompletedProcess(result.args, result.returncode,
                                               'example-compat-0.1.0.tgz\n', result.stderr)
        with patch('gpb.builders.call', side_effect=legacy_stdout):
            built = build_npm(self.repo, self.base/'out')
        self.assertTrue(Path(built['artifact']).is_file())
        self.assertEqual(verify_artifact(built['artifact']+'.manifest.json')['status'],'VERIFIED')

    def test_npm_accepts_unexpected_json_stdout_if_archive_valid(self):
        if not shutil.which('npm'):
            self.skipTest('npm unavailable')
        from gpb.core import call as actual_call
        self._make_npm_repo()
        def strange_stdout(*args, **kwargs):
            result = actual_call(*args, **kwargs)
            return subprocess.CompletedProcess(result.args, result.returncode,
                                               '[{"somethingElse":true}]', result.stderr)
        with patch('gpb.builders.call', side_effect=strange_stdout):
            built = build_npm(self.repo, self.base/'out')
        self.assertEqual(verify_artifact(built['artifact']+'.manifest.json')['status'],'VERIFIED')

    def test_npm_no_archive_reports_actual_output(self):
        self._make_npm_repo()
        with patch('gpb.builders.call', return_value=subprocess.CompletedProcess(
                 ['npm', 'pack'], 0, 'npm ran but no tarball appeared', '')):
            with self.assertRaisesRegex(GPBError,'created no .tgz'):
                build_npm(self.repo, self.base/'out')
        self.assertFalse(list((self.base/'out').glob('*.tgz')))

    def test_npm_multiple_archives_refused(self):
        self._make_npm_repo()
        def two_archives(args, cwd, timeout):
            (cwd/'first.tgz').write_bytes(b'test1')
            (cwd/'second.tgz').write_bytes(b'test2')
            return subprocess.CompletedProcess(args, 0, '', '')
        with patch('gpb.builders.call', side_effect=two_archives):
            with self.assertRaisesRegex(GPBError,'ambiguous build'):
                build_npm(self.repo, self.base/'out')
        self.assertFalse(list((self.base/'out').glob('*.tgz')))

    def test_npm_stages_tarball_outside_repository(self):
        if not shutil.which('npm'):
            self.skipTest('npm unavailable')
        (self.repo/'package.json').write_text(json.dumps({'name': '@example/isolated', 'version': '0.1.0'}))
        git(self.repo, 'add', 'package.json'); git(self.repo, 'commit', '-q', '-m', 'npm')
        original = git(self.repo, 'status', '--porcelain')
        result = build_npm(self.repo, self.base/'out')
        self.assertTrue(Path(result['artifact']).is_file())
        self.assertNotIn('output', Path(result['artifact']).parts)
        self.assertEqual(git(self.repo, 'status', '--porcelain'), original)
        self.assertFalse(any(self.repo.glob('*.tgz')))
        self.assertEqual(verify_artifact(result['artifact']+'.manifest.json')['status'], 'VERIFIED')

    def test_blank_manifest_input_is_cancelled_not_crash(self):
        output = io.StringIO()
        with patch('builtins.input', side_effect=['6', '', '0']), contextlib.redirect_stdout(output):
            self.assertEqual(main([]), 0)
        self.assertIn('No manifest path supplied', output.getvalue())
        self.assertIn('Exiting; no automatic publication', output.getvalue())

    def test_blank_path_is_invalid_for_manifest_api(self):
        for invalid in (None, '', '   '):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(GPBError, 'No manifest path supplied'):
                    verify_artifact(invalid)

    def test_malformed_manifest_is_reported_not_crash(self):
        invalid = self.base / 'bad.manifest.json'
        invalid.write_text('[]')
        with self.assertRaisesRegex(GPBError, 'schema'):
            verify_artifact(invalid)
        invalid.write_text('{"schema":"gpb-artifact-v1"}')
        with self.assertRaisesRegex(GPBError, 'required fields'):
            verify_artifact(invalid)

    def test_menu_remembers_last_successful_manifest(self):
        output = io.StringIO()
        with patch('builtins.input', side_effect=['1', str(self.repo), '4', str(self.base/'out'), 'BUILD', '6', '', '0']), \
             contextlib.redirect_stdout(output):
            self.assertEqual(main([]), 0)
        self.assertIn('Saved manifest for option 6:', output.getvalue())
        self.assertIn('"status": "VERIFIED"', output.getvalue())
        self.assertFalse((self.repo/'dist').exists())

    def test_scan_python_and_licenses(self):
        result, files = analyze(self.repo)
        self.assertEqual(result.languages['Python'], 1)
        self.assertIn('python', result.formats)
        self.assertEqual(result.files, 3)
        self.assertTrue(result.git_tracked)
        self.assertEqual(result.metadata['license_detected'], 'True')
        self.assertTrue(any(x['target']=='GitHub Releases' for x in result.recommend))

    def test_untracked_not_packaged(self):
        (self.repo / 'dont_publish.txt').write_text('untracked')
        (self.repo / '.env').write_text('TOKEN=secret')
        result, files = analyze(self.repo)
        self.assertEqual(len(files), 3)
        self.assertNotIn(Path('dont_publish.txt'), files)
        self.assertNotIn(Path('.env'), files)

    def test_symlink_not_packaged(self):
        try:
            (self.repo / 'src' / 'linked.txt').symlink_to(self.base/'privatefile.txt')
        except (OSError, NotImplementedError):
            self.skipTest('Symlink creation not allowed')
        git(self.repo, 'add', 'src/linked.txt')
        git(self.repo, 'commit', '-q', '-m', 'link')
        _, files = analyze(self.repo)
        self.assertNotIn(Path('src/linked.txt'), files)

    def test_secret_blocks_build(self):
        (self.repo / 'src' / 'hello.py').write_text('KEY="ghp_' + 'A'*35 + '"\n')
        git(self.repo, 'add', '.')
        git(self.repo, 'commit', '-q', '-m', 'secret fixture')
        result, _ = analyze(self.repo)
        self.assertEqual(result.blocked_files, ['src/hello.py'])
        with self.assertRaisesRegex(GPBError, 'Potential secrets'):
            build_zip(self.repo, self.base/'out')

    def test_source_zip_and_verify(self):
        original = git(self.repo,'status','--porcelain')
        artifact = build_zip(self.repo, self.base/'out')
        self.assertEqual(artifact['format'], 'source-zip')
        verified = verify_artifact(Path(artifact['artifact']+'.manifest.json'))
        self.assertEqual(verified['status'], 'VERIFIED')
        with zipfile.ZipFile(artifact['artifact']) as z:
            names = z.namelist()
            self.assertIn('my_library/src/hello.py',names)
            self.assertNotIn('my_library/.git/config', names)
        self.assertEqual(git(self.repo,'status','--porcelain'), original)
        self.assertFalse((self.repo/'dist').exists())

    def test_archive_is_deterministic(self):
        a = build_zip(self.repo, self.base/'out_a')
        b = build_zip(self.repo, self.base/'out_b')
        self.assertEqual(a['sha256'], b['sha256'])

    def test_refuses_overwrite_and_in_repo_output(self):
        build_zip(self.repo, self.base/'out')
        with self.assertRaisesRegex(GPBError, 'already exists'):
            build_zip(self.repo, self.base/'out')
        with self.assertRaisesRegex(GPBError,'outside'):
            build_zip(self.repo, self.repo/'artifacts')

    def test_checksum_detects_tamper(self):
        result = build_zip(self.repo, self.base/'out')
        Path(result['artifact']).write_bytes(b'fake')
        with self.assertRaisesRegex(GPBError,'verification FAILED'):
            verify_artifact(Path(result['artifact']+'.manifest.json'))

    def test_ai_request_without_engine(self):
        with patch('gpb.ai_bridge.get_settings_path', return_value=self.base/'settings.json'):
            self.assertEqual(ai_status()['state'], 'NOT_CONFIGURED')
            request_path = create_request(self.repo, self.base/'handoff'/'request.json')
            req = json.loads(request_path.read_text())
            self.assertEqual(req['schema'], 'gpb-ai-v1')
            self.assertFalse(req['allow_publishing'])
            self.assertEqual(req['source_type'], 'metadata-only')
            engine = self.base/'engine'
            engine.mkdir()
            set_ai_folder(str(engine))
            self.assertEqual(ai_status()['state'], 'ENGINE_PENDING')

    def test_ai_protocol_bridge_with_explicit_stub(self):
        # A test-only adapter; no actual AI engine is distributed.
        with patch('gpb.ai_bridge.get_settings_path', return_value=self.base/'settings.json'):
            engine = self.base/'engine'; engine.mkdir()
            (engine/'gpb-adapter.json').write_text(json.dumps({'protocol':'gpb-ai-v1','entrypoint':'gpb_adapter.py'}))
            (engine/'gpb_adapter.py').write_text('''import argparse, json\np=argparse.ArgumentParser()\np.add_argument('--request');p.add_argument('--response')\na=p.parse_args()\nreq=json.load(open(a.request, encoding='utf-8'))\nassert req['schema']=='gpb-ai-v1'\njson.dump({'schema':'gpb-ai-v1','recommendations':[{'component':'src','rationale':'Potential module','suggested_format':'python','confidence':'low','files':['src/hello.py']}]},open(a.response,'w',encoding='utf-8'))\n''')
            set_ai_folder(str(engine))
            self.assertEqual(ai_status()['state'], 'ADAPTER_AVAILABLE_UNVERIFIED')
            request = create_request(self.repo,self.base/'handoff'/'req.json')
            data = invoke_trusted_adapter(request,self.base/'handoff'/'response.json')
            self.assertEqual(data['recommendations'][0]['component'],'src')

    def test_ai_response_rejects_wrong_protocol(self):
        path = self.base/'response.json'
        path.write_text('{"recommendations":[]}')
        with self.assertRaisesRegex(GPBError,'protocol'):
            read_response(path)

    def test_isolated_git_prepare_and_commit(self):
        clean_before = git(self.repo, 'rev-parse', 'HEAD')
        worktree = self.base/'worktrees'/'pkg'
        result = prepare_worktree(self.repo, worktree, 'gpb/package-test')
        self.assertEqual(result['status'],'PREPARED_NOT_COMMITTED')
        self.assertFalse((self.repo/'packaging').exists())
        self.assertEqual(git(self.repo,'rev-parse','HEAD'),clean_before)
        committed = commit_worktree(worktree, 'docs: package proposal')
        self.assertEqual(committed['status'],'COMMITTED_LOCAL_ONLY')
        self.assertEqual(git(self.repo,'rev-parse','HEAD'),clean_before)
        self.assertNotEqual(git(worktree, 'rev-parse', 'HEAD'), clean_before)
        staged_files = git(worktree,'show','--pretty=format:','--name-only','HEAD').splitlines()
        self.assertEqual(set(staged_files), {'packaging/gpb-package-plan.json','packaging/GITHUB_PACKAGE_BUILDER.md'})

    def test_git_prepare_requires_clean_repo(self):
        (self.repo/'dirty.txt').write_text('untracked')
        with self.assertRaisesRegex(GPBError,'clean'):
            prepare_worktree(self.repo, self.base/'work')
        self.assertFalse((self.base/'work').exists())

    def test_git_invalid_worktree_path(self):
        with self.assertRaisesRegex(GPBError,'Worktree cannot'):
            prepare_worktree(self.repo, self.repo/'work')

    def test_no_unapproved_build(self):
        class Args: pass
        from gpb.cli import run_args
        args=Args();args.command='build';args.repo=str(self.repo);args.format='zip';args.out=str(self.base/'out');args.approve=False
        with self.assertRaisesRegex(GPBError,'--approve'):
            run_args(args)
        self.assertFalse((self.base/'out').exists())

    @__import__("reconciliation_fixture").isolated_legacy_gate
    def test_npm_package_and_publish_preview(self):
        if not shutil.which('npm'):
            self.skipTest('npm not installed')
        (self.repo/'package.json').write_text(json.dumps({
            'name':'@sampleowner/my-library','version':'1.0.0',
            'repository':'https://github.com/sampleowner/sample-repo.git',
            'files':['src'], 'license':'MIT','description':'test'}))
        git(self.repo,'add','package.json')
        git(self.repo,'commit','-q','-m','npm')
        result = build_npm(self.repo, self.base/'npm-output')
        self.assertEqual(result['format'], 'npm-tgz')
        self.assertEqual(verify_artifact(result['artifact']+'.manifest.json')['status'],'VERIFIED')
        # No matching origin; fail closed instead of accidentally publishing.
        with self.assertRaisesRegex(GPBError,'origin'):
            npm_publish_preview(self.repo, result['artifact']+'.manifest.json', 'sampleowner/sample-repo')
        git(self.repo,'remote','add','origin','https://github.com/sampleowner/sample-repo.git')
        preview = npm_publish_preview(self.repo, result['artifact']+'.manifest.json', 'sampleowner/sample-repo')
        self.assertEqual(preview['package'],'@sampleowner/my-library')
        with self.assertRaisesRegex(GPBError,'confirmation mismatch'):
            publish_npm(self.repo, result['artifact']+'.manifest.json', 'sampleowner/sample-repo', 'WRONG')
        self.assertEqual(git(self.repo,'status','--porcelain'),'')

    def test_private_npm_package_blocked(self):
        (self.repo/'package.json').write_text(json.dumps({'name':'@foo/bar','version':'1.0.0','private':True}))
        git(self.repo,'add','package.json');git(self.repo,'commit','-q','-m','private')
        with self.assertRaisesRegex(GPBError,'private=true'):
            build_npm(self.repo,self.base/'out')

    def test_source_path_is_redacted_from_ai_handoff(self):
        with patch('gpb.ai_bridge.get_settings_path', return_value=self.base/'settings.json'):
            request = create_request(self.repo, self.base/'out'/'ai-request.json')
            raw = request.read_text()
            self.assertNotIn(str(self.repo), raw)
            self.assertIn('[local path omitted]', raw)

    def test_git_proposal_does_not_leak_absolute_root(self):
        worktree = self.base/'worktrees'/'private-safe'
        prepare_worktree(self.repo, worktree, 'gpb/package-no-private-paths')
        proposal = (worktree/'packaging'/'gpb-package-plan.json').read_text()
        self.assertNotIn(str(self.repo), proposal)
        self.assertIn('local path omitted', proposal)

    def test_npm_existing_artifact_not_overwritten(self):
        if not shutil.which('npm'):
            self.skipTest('npm unavailable')
        (self.repo/'package.json').write_text(json.dumps({'name':'@example/hello','version':'0.2.1','license':'MIT'}))
        git(self.repo, 'add', 'package.json'); git(self.repo,'commit','-q','-m','add npm')
        first = build_npm(self.repo,self.base/'out')
        checksum = first['sha256']
        with self.assertRaisesRegex(GPBError,'already exists'):
            build_npm(self.repo,self.base/'out')
        self.assertEqual(verify_artifact(first['artifact']+'.manifest.json')['sha256'],checksum)

    def test_npm_blocks_build_lifecycle_scripts_before_invoking_npm(self):
        (self.repo/'package.json').write_text(json.dumps({
            'name':'@example/no-scripts','version':'0.2.1','license':'MIT',
            'scripts':{'prepack':'node -e "require(\"fs\").writeFileSync(\"SCRIPT_RAN\",\"yes\")"'}}))
        git(self.repo, 'add', 'package.json');git(self.repo,'commit','-q','-m','npm scripts')
        with patch('gpb.builders.call') as npm_call:
            with self.assertRaisesRegex(GPBError, 'GPB_LIFECYCLE_BLOCK'):
                build_npm(self.repo,self.base/'out')
            npm_call.assert_not_called()
        self.assertFalse((self.repo/'SCRIPT_RAN').exists())

    def test_draft_release_not_created_without_gh(self):
        artifact = build_zip(self.repo, self.base/'out')
        notes=self.base/'notes.md';notes.write_text('draft notes')
        with self.assertRaises(GPBError):
            create_draft_release(self.repo, artifact['artifact']+'.manifest.json', 'example/example', 'v0.1.0', notes)


if __name__=='__main__':
    unittest.main()
