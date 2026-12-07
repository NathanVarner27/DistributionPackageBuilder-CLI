"""v0.1.9 regression: local-first preflight and clear CLI prompts."""
from __future__ import annotations
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from gpb.bootstrap import bootstrap_preview, bootstrap_validate
from gpb.cli import (
    _required_local_repo_path, _required_github_repo, _required_bootstrap_plan,
    _required_contract_path, guided_actions_menu, main,
)
from gpb.core import GPBError
from test_bootstrap import git


class ReadinessTest(unittest.TestCase):
    def setUp(self):
        import subprocess
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.repo=self.root/'repo';self.repo.mkdir()
        (self.repo/'package.json').write_text(json.dumps({
            'name':'@owner/new-library','version':'0.1.0',
            'repository':'https://github.com/owner/new-repo',
            'publishConfig':{'registry':'https://npm.pkg.github.com'},
            'scripts':{'test':'node test/test.js'}
        }),encoding='utf-8')
        (self.repo/'index.js').write_text('module.exports={add:(a,b)=>a+b};\n')
        self.contract=self.root/'contract.json'
        self.contract.write_text(json.dumps({'schema':'gpb-functional-api-v1','tests':[
            {'export':'add','args':[2,3],'expected':5}]}),encoding='utf-8')
        git(self.repo,'init','-q','-b','main')
        git(self.repo,'config','user.name','Test')
        git(self.repo,'config','user.email','test@example.test')
        git(self.repo,'remote','add','origin','https://github.com/owner/new-repo.git')
        git(self.repo,'add','.')
        git(self.repo,'commit','-q','-m','initial')

    def preview(self):
        return bootstrap_preview(self.repo,'owner/new-repo',self.root/'preview-019',self.contract)

    def test_validate_offline_only_reports_unverified_remote_and_no_publication(self):
        result = self.preview()
        with patch('gpb.safety.package_version_status', side_effect=AssertionError('Unexpected network')):
            data = bootstrap_validate(result['plan'])
        self.assertEqual(data['status'],'LOCAL_BOOTSTRAP_PREFLIGHT_PASSED')
        self.assertEqual(data['checks']['git_working_tree'],'CLEAN')
        self.assertEqual(data['checks']['workflow_exact_bytes_and_sha256'],'VERIFIED')
        self.assertEqual(data['remote_repository']['status'],'NOT_CHECKED')
        self.assertEqual(data['package_registry']['status'],'NOT_CHECKED')
        self.assertFalse(data['authorized_to_publish'])
        self.assertFalse(data['published'])
        self.assertFalse(data['pushed'])

    def test_validate_fails_closed_when_preview_modified(self):
        result=self.preview()
        yaml=Path(result['workflow'])
        yaml.write_text(yaml.read_text()+'\n# tamper\n')
        with self.assertRaisesRegex(GPBError,'differs from reviewed'):
            bootstrap_validate(result['plan'])

    def test_validate_refuses_uncommitted_changes(self):
        result=self.preview()
        (self.repo/'new-file.txt').write_text('untracked')
        with self.assertRaisesRegex(GPBError,'uncommitted'):
            bootstrap_validate(result['plan'])

    def test_validate_detects_changed_head(self):
        result=self.preview()
        (self.repo/'README.md').write_text('new commit')
        git(self.repo,'add','README.md');git(self.repo,'commit','-m','newhead')
        with self.assertRaisesRegex(GPBError,'Repository changed'):
            bootstrap_validate(result['plan'])

    def test_validate_optional_read_only_remote_existing_version_is_block(self):
        result=self.preview()
        class FakeResult:
            returncode=0
            stdout='owner/new-repo\n'
        with patch('gpb.core.call', side_effect=lambda argv,**kwargs: FakeResult() if argv[0]=='gh' else __import__('subprocess').run(argv,text=True,capture_output=True,**kwargs)), \
             patch('gpb.safety.package_version_status',return_value={'status':'EXISTS'}):
            d=bootstrap_validate(result['plan'],check_remote=True)
        self.assertEqual(d['status'],'PREFLIGHT_BLOCKED_ALREADY_PUBLISHED')
        self.assertFalse(d['authorized_to_publish'])

    @staticmethod
    def _remote_unavailable_call(argv, **kwargs):
        if argv[0] == 'gh':
            raise GPBError('gh missing')
        return __import__('subprocess').run(argv,text=True,capture_output=True,**kwargs)

    def test_validate_unknown_remote_is_not_authorization(self):
        result=self.preview()
        with patch('gpb.core.call',side_effect=self._remote_unavailable_call), \
             patch('gpb.safety.package_version_status',return_value={'status':'UNKNOWN'}):
            data=bootstrap_validate(result['plan'],check_remote=True)
        self.assertEqual(data['remote_repository']['status'],'UNVERIFIED')
        self.assertEqual(data['package_registry']['status'],'UNKNOWN')
        self.assertFalse(data['authorized_to_publish'])

    def test_cli_validate_command_json(self):
        result=self.preview()
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc=main(['bootstrap','validate','--plan',result['plan']])
        self.assertEqual(rc,0)
        self.assertEqual(json.loads(buf.getvalue())['status'],'LOCAL_BOOTSTRAP_PREFLIGHT_PASSED')

    def test_menu_compact_audit_omits_yaml_and_full_validation(self):
        result=self.preview()
        with patch('builtins.input',side_effect=['13',result['plan'],'14',result['plan'],'0']), contextlib.redirect_stdout(io.StringIO()) as out:
            guided_actions_menu(self.repo)
        self.assertIn('BOOTSTRAP_AUDIT_PASSED',out.getvalue())
        self.assertIn('LOCAL_BOOTSTRAP_PREFLIGHT_PASSED',out.getvalue())
        self.assertNotIn('npm publish --ignore-scripts',out.getvalue())
        self.assertIn('workflow_path',out.getvalue())

    def test_reject_menu_number_at_local_path_prompt(self):
        with patch('builtins.input',return_value='15'):
            with self.assertRaisesRegex(GPBError,'menu number'):
                _required_local_repo_path('Local repo: ')

    def test_reject_owner_repo_for_local_folder(self):
        with patch('builtins.input',return_value='owner/repository'):
            with self.assertRaisesRegex(GPBError,'GitHub owner/repository'):
                _required_local_repo_path('Local repo: ')

    def test_reject_local_path_at_github_repo_prompt(self):
        with patch('builtins.input',return_value=r'C:\Example\Repo'):
            with self.assertRaisesRegex(GPBError,'Expected GitHub owner/repository'):
                _required_github_repo('GitHub: ')

    def test_reject_api_contract_as_bootstrap_plan(self):
        with patch('builtins.input',return_value='D:/GPB-Output/gpb-api-test-015.json'):
            with self.assertRaisesRegex(GPBError,'gpb-bootstrap-plan.json'):
                _required_bootstrap_plan('Plan: ')

    def test_reject_bootstrap_plan_as_api_contract(self):
        with patch('builtins.input',return_value='D:/GPB-Output/gpb-bootstrap-plan.json'):
            with self.assertRaisesRegex(GPBError,'functional API contract'):
                _required_contract_path('API: ')


if __name__=='__main__': unittest.main()
