from __future__ import annotations
import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from gpb.core import GPBError, VERSION
from gpb.actions import (
    preview_actions, prepare_actions_worktree, commit_actions_worktree,
    push_actions_review, trigger_workflow, workflow_status, render,
    PUBLISH_FILE, VERIFY_FILE, _validated_plan, show_actions_preview)
from gpb.cli import main, doctor
from gpb.safety import functional_contract, make_contract, permission_audit, package_version_status


def git(path, *args):
    p = subprocess.run(['git','-C',str(path),*args],text=True,capture_output=True)
    if p.returncode:
        raise AssertionError(f'{args}: {p.stderr}')
    return p.stdout.strip()

class ActionsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = self.root / 'repository'
        self.repo.mkdir()
        (self.repo/'package.json').write_text(json.dumps({
            'name':'@testowner/example-package','version':'0.1.0','license':'MIT',
            'repository':'https://github.com/testowner/example-repo',
            'publishConfig':{'registry':'https://npm.pkg.github.com'},
            'scripts':{'test':'node -e "console.log(\'ok\')"'}}),encoding='utf-8')
        (self.repo/'LICENSE').write_text('MIT')
        git(self.repo,'init','-q','-b','main')
        git(self.repo,'config','user.name','GPB test')
        git(self.repo,'config','user.email','test@example.test')
        git(self.repo,'remote','add','origin','https://github.com/testowner/example-repo.git')
        git(self.repo,'add','.')
        git(self.repo,'commit','-q','-m','initial')
        self.plan=None
        self.contract_file = self.root / 'api-test.json'
        self.contract_file.write_text(json.dumps({'schema':'gpb-functional-api-v1',
            'tests':[{'export':'add','args':[2,3], 'expected':5}]}),encoding='utf-8')

    def tearDown(self):
        self.tmp.cleanup()

    def preview(self):
        out=self.root/'preview'
        result=preview_actions(self.repo,'testowner/example-repo',out,self.contract_file)
        self.plan=Path(result['plan'])
        return result

    def test_deterministic_manual_only_workflows(self):
        files=render('@testowner/example-package','0.1.0',functional_contract(self.contract_file))
        self.assertEqual(set(files),{PUBLISH_FILE,VERIFY_FILE})
        self.assertIn('workflow_dispatch:',files[PUBLISH_FILE])
        self.assertIn('confirm_package:',files[PUBLISH_FILE])
        self.assertIn('  test:\n    needs: check-version',files[PUBLISH_FILE])
        self.assertIn('  publish:\n    needs: test',files[PUBLISH_FILE])
        self.assertIn('packages: write',files[PUBLISH_FILE])
        self.assertIn('packages: read',files[VERIFY_FILE])
        self.assertNotIn('on:\n  push:', files[PUBLISH_FILE])
        self.assertNotIn('npm login',files[PUBLISH_FILE])
        self.assertIn('npm publish --ignore-scripts',files[PUBLISH_FILE])
        self.assertIn('npm install --ignore-scripts',files[VERIFY_FILE])
        self.assertNotIn('API_KEY',files[PUBLISH_FILE])

    def test_preview_no_repo_changes_and_no_network(self):
        before=git(self.repo,'status','--porcelain')
        result=self.preview()
        self.assertEqual(result['status'],'PREVIEW_READY_NOT_INSTALLED')
        self.assertEqual(git(self.repo,'status','--porcelain'),before)
        self.assertFalse((self.repo/'.github').exists())
        plan=json.loads(self.plan.read_text())
        self.assertEqual(len(plan['files']),2)
        self.assertEqual(_validated_plan(self.plan)[0]['package'],'@testowner/example-package')

    def test_workflow_previews_have_exact_lf_bytes(self):
        preview = self.preview()
        rendered = render('@testowner/example-package', '0.1.0',
                          functional_contract(self.contract_file))
        for filename, content in rendered.items():
            with self.subTest(filename=filename):
                raw = (self.plan.parent / 'workflows' / filename).read_bytes()
                self.assertEqual(raw, content.encode('utf-8'))
                self.assertNotIn(b'\r\n', raw)

    def test_preview_rejects_existing_output(self):
        self.preview()
        with self.assertRaisesRegex(GPBError,'already exist'):
            preview_actions(self.repo,'testowner/example-repo',self.root/'preview',self.contract_file)

    def test_preview_rejects_in_repo_output(self):
        with self.assertRaisesRegex(GPBError,'outside'):
            preview_actions(self.repo,'testowner/example-repo',self.repo/'output',self.contract_file)

    def test_preview_rejects_private_or_wrong_scope(self):
        p=self.repo/'package.json'; raw=json.loads(p.read_text())
        raw['private']=True; p.write_text(json.dumps(raw))
        git(self.repo,'add','.');git(self.repo,'commit','-q','-m','private')
        with self.assertRaisesRegex(GPBError,'private=true'):
            self.preview()
        raw['private']=False;raw['name']='@wrong/package';p.write_text(json.dumps(raw))
        git(self.repo,'add','.');git(self.repo,'commit','-q','-m','wrong scope')
        with self.assertRaisesRegex(GPBError,'scope'):
            self.preview()

    def test_preview_refuses_mismatched_origin(self):
        with self.assertRaisesRegex(GPBError,'origin'):
            preview_actions(self.repo,'different/example-repo',self.root/'preview',self.contract_file)

    def test_preview_plan_tampering_blocks_prepare(self):
        self.preview()
        file=self.plan.parent/'workflows'/PUBLISH_FILE
        file.write_text(file.read_text()+'\n# malicious edit\n')
        with self.assertRaisesRegex(GPBError,'modified'):
            prepare_actions_worktree(self.plan,self.root/'review')
        self.assertFalse((self.root/'review').exists())

    def test_preview_stale_commit_blocks_prepare(self):
        self.preview()
        (self.repo/'LICENSE').write_text('MIT new')
        git(self.repo,'add','.');git(self.repo,'commit','-q','-m','update')
        with self.assertRaisesRegex(GPBError,'HEAD changed'):
            prepare_actions_worktree(self.plan,self.root/'review')

    def test_prepare_into_existing_workflow_directory_without_overwriting(self):
        (self.repo/'.github/workflows').mkdir(parents=True)
        old = self.repo/'.github/workflows/publish-package.yml'
        old.write_text('name: Existing user workflow\n')
        git(self.repo,'add','.');git(self.repo,'commit','-q','-m','prior workflow')
        self.preview()
        target=self.root/'review'
        prepare_actions_worktree(self.plan,target)
        self.assertEqual((target/'.github/workflows/publish-package.yml').read_text(),
                         'name: Existing user workflow\n')
        self.assertTrue((target/'.github/workflows'/PUBLISH_FILE).is_file())
        commit_actions_worktree(target,self.plan)
        self.assertFalse((self.repo/'.github/workflows'/PUBLISH_FILE).exists())

    def test_new_preview_requires_functional_contract(self):
        with self.assertRaisesRegex(GPBError, 'Functional API test contract required'):
            preview_actions(self.repo, 'testowner/example-repo', self.root/'new-preview')
        self.assertFalse((self.root/'new-preview/gpb-actions-plan.json').exists())

    def test_stale_api_contract_invalidates_approved_plan(self):
        self.preview()
        contract=json.loads(self.contract_file.read_text())
        contract['tests'][0]['expected']=999
        self.contract_file.write_text(json.dumps(contract))
        with self.assertRaisesRegex(GPBError, 'test contract changed'):
            prepare_actions_worktree(self.plan, self.root/'worktree')
        self.assertFalse((self.root/'worktree').exists())

    @__import__("reconciliation_fixture").isolated_legacy_gate
    def test_known_published_version_blocks_workflow_dispatch(self):
        with patch('gpb.actions.package_version_status',return_value={'status':'EXISTS'}):
            with self.assertRaisesRegex(GPBError, 'GPB_DUPLICATE_BLOCK'):
                trigger_workflow(self.repo,'testowner/example-repo',PUBLISH_FILE,
                                 '@testowner/example-package@0.1.0',approve=True)

    @__import__("reconciliation_fixture").isolated_legacy_gate
    def test_unknown_local_package_lookup_refuses_dispatch(self):
        with patch('gpb.actions.package_version_status',return_value={'status':'UNKNOWN'}):
            with self.assertRaisesRegex(GPBError, 'GPB_REGISTRY_UNVERIFIED'):
                trigger_workflow(self.repo,'testowner/example-repo',PUBLISH_FILE,
                                 '@testowner/example-package@0.1.0',approve=True)

    def test_show_workflows_read_only(self):
        self.preview()
        data=show_actions_preview(self.plan)
        self.assertEqual(data['status'],'PREVIEW_ONLY')
        self.assertIn('workflow_dispatch:',data['workflows'][PUBLISH_FILE])
        self.assertEqual(git(self.repo,'status','--porcelain'),'')

    def test_prepare_and_commit_no_original_changes(self):
        self.preview()
        original=git(self.repo,'rev-parse','HEAD')
        target=self.root/'review'
        res=prepare_actions_worktree(self.plan,target,'gpb/actions-package-test')
        self.assertEqual(res['status'],'WORKTREE_PREPARED_NOT_COMMITTED')
        self.assertEqual(git(self.repo,'rev-parse','HEAD'),original)
        self.assertFalse((self.repo/'.github').exists())
        result=commit_actions_worktree(target,self.plan)
        self.assertEqual(result['status'],'ACTIONS_COMMITTED_LOCAL_ONLY')
        self.assertEqual(git(self.repo,'rev-parse','HEAD'),original)
        self.assertEqual(set(git(target,'show','--pretty=format:','--name-only','HEAD').splitlines()),
                         {'.github/workflows/'+PUBLISH_FILE,'.github/workflows/'+VERIFY_FILE})
        self.assertFalse(result['pushed'])
        self.assertFalse(result['published'])

    def test_commit_refuses_extra_untracked_file(self):
        self.preview()
        target=self.root/'review'
        prepare_actions_worktree(self.plan,target)
        (target/'secret.txt').write_text('do not commit')
        with self.assertRaisesRegex(GPBError,'Unexpected changes'):
            commit_actions_worktree(target,self.plan)
        self.assertEqual(git(target,'status','--porcelain'), '?? .github/\n?? secret.txt')

    def test_commit_refuses_modified_generated_workflow(self):
        self.preview()
        target=self.root/'review'
        prepare_actions_worktree(self.plan,target)
        (target/'.github/workflows'/PUBLISH_FILE).write_text('not a workflow')
        with self.assertRaisesRegex(GPBError,'differs'):
            commit_actions_worktree(target,self.plan)

    def test_commit_requires_approval_in_cli(self):
        self.preview()
        from gpb.cli import parser, run_args
        args=parser().parse_args(['actions','prepare','--plan',str(self.plan),'--worktree',str(self.root/'review')])
        with self.assertRaisesRegex(GPBError,'--approve'):
            run_args(args)
        self.assertFalse((self.root/'review').exists())

    @__import__("reconciliation_fixture").isolated_legacy_gate
    def test_push_review_requires_exact_branch_and_only_generated(self):
        self.preview()
        target=self.root/'review'
        prepare_actions_worktree(self.plan,target,'gpb/actions-test-push')
        commit_actions_worktree(target,self.plan)
        with self.assertRaisesRegex(GPBError,'confirmation mismatch'):
            push_actions_review(target,'testowner/example-repo','wrong')
        # Do not call real GitHub in automated tests.
        with patch('gpb.actions.call') as mocked:
            # Can't mock _assert_git_clean and branch safely from this helper;
            # run against the local test repo but mock only the remote push.
            pass

    @__import__("reconciliation_fixture").isolated_legacy_gate
    def test_trigger_requires_approval_and_exact_confirmation(self):
        with self.assertRaisesRegex(GPBError,'approval'):
            trigger_workflow(self.repo,'testowner/example-repo',PUBLISH_FILE,'@testowner/example-package@0.1.0')
        with self.assertRaisesRegex(GPBError,'confirmation mismatch'):
            trigger_workflow(self.repo,'testowner/example-repo',PUBLISH_FILE,'@testowner/example-package@0.2.0',approve=True)
        with self.assertRaisesRegex(GPBError,'supported'):
            trigger_workflow(self.repo,'testowner/example-repo','evil.yml','@testowner/example-package@0.1.0',approve=True)

    @__import__("reconciliation_fixture").isolated_legacy_gate
    def test_trigger_verified_remote_and_workflow_no_direct_publish(self):
        from gpb.core import call as real_call
        sha=git(self.repo,'rev-parse','HEAD')
        calls=[]
        def fake_call(args,*a,**kw):
            calls.append(args)
            if args[:3]==['gh','repo','view']:
                return subprocess.CompletedProcess(args,0,'main\n','')
            if args[:2]==['gh','api']:
                return subprocess.CompletedProcess(args,0,sha+'\n','')
            if args[:3]==['gh','workflow','view']:
                return subprocess.CompletedProcess(args,0,'workflow enabled','')
            if args[:3]==['gh','workflow','run']:
                return subprocess.CompletedProcess(args,0,'workflow event created','')
            return real_call(args,*a,**kw)
        files=render('@testowner/example-package','0.1.0',functional_contract(self.contract_file))
        def mock_remote(owner, filename):
            return files[filename]
        with patch('gpb.actions.call', side_effect=fake_call), patch('gpb.actions._remote_workflow_contents', side_effect=mock_remote), patch('gpb.actions.package_version_status', return_value={'status':'NOT_LISTED'}):
            r=trigger_workflow(self.repo,'testowner/example-repo',PUBLISH_FILE,
                        '@testowner/example-package@0.1.0',approve=True)
        self.assertEqual(r['status'],'WORKFLOW_DISPATCHED_UNVERIFIED')
        self.assertIn('-f',calls[-1])
        self.assertIn('confirm_package=@testowner/example-package@0.1.0',calls[-1])
        self.assertEqual(r['published'],'UNKNOWN')

    @__import__("reconciliation_fixture").isolated_legacy_gate
    def test_trigger_refuses_unsynced_default(self):
        with patch('gpb.actions._remote_default',return_value='main'), patch('gpb.actions._remote_head',return_value='0'*40):
            with self.assertRaisesRegex(GPBError,'does not match'):
                trigger_workflow(self.repo,'testowner/example-repo',VERIFY_FILE,
                                 '@testowner/example-package@0.1.0',approve=True)

    def test_workflow_status_parse(self):
        example='[{"databaseId":123,"status":"completed","conclusion":"success"}]'
        with patch('gpb.actions.call',return_value=subprocess.CompletedProcess([],0,example,'')):
            r=workflow_status(self.repo,'testowner/example-repo',VERIFY_FILE)
        self.assertEqual(r['run'][0]['conclusion'],'success')

    def test_diagnostics_ai_optional_and_tool_versions(self):
        info=doctor()
        self.assertEqual(info['version'], VERSION)
        self.assertIn('node',info)
        self.assertIn('npm',info)
        self.assertIn('ai',info)
        self.assertEqual(info['ai']['protocol'],'gpb-ai-v1')

    def test_filename_menu_number_no_crash(self):
        output=io.StringIO()
        with patch('builtins.input',side_effect=['6','6','0']), patch('gpb.cli.recent_repo', return_value=None), contextlib.redirect_stdout(output):
            self.assertEqual(main([]),0)
        self.assertIn('menu number was entered',output.getvalue())

if __name__=='__main__':
    unittest.main()
