from __future__ import annotations
import contextlib
import io
import os
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from gpb.bootstrap import BOOTSTRAP_FILE, bootstrap_preview, bootstrap_show, bootstrap_audit, _workflow
from gpb.actions import CHECKOUT_SHA, SETUP_NODE_SHA, render, _validated_plan
from gpb.cli import main, doctor
from gpb.core import GPBError, VERSION
from gpb.safety import functional_contract


def git(folder, *args):
    r=subprocess.run(['git','-C',str(folder),*args],text=True,capture_output=True)
    if r.returncode: raise AssertionError(r.stderr)
    return r.stdout.strip()


def git_blob_sha(data: bytes):
    import hashlib
    return hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()


class BootstrapTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.repo=self.root/'repo';self.repo.mkdir()
        (self.repo/'package.json').write_text(json.dumps({
            'name':'@owner/new-library','version':'0.1.0',
            'repository':'https://github.com/owner/new-repo',
            'publishConfig':{'registry':'https://npm.pkg.github.com'},
            'scripts':{'test':'node -e "console.log(1)"'}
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
        return bootstrap_preview(self.repo,'owner/new-repo',self.root/'bootstrap-preview',self.contract)

    def test_bootstrap_preview_is_purely_local_and_reviewable(self):
        before=git(self.repo,'status','--porcelain')
        out=self.preview()
        self.assertEqual(out['status'],'BOOTSTRAP_REVIEW_ONLY')
        self.assertFalse(out['pushed']);self.assertFalse(out['published'])
        self.assertEqual(git(self.repo,'status','--porcelain'),before)
        shown=bootstrap_show(out['plan'])
        self.assertEqual(shown['audit']['status'],'BOOTSTRAP_AUDIT_PASSED')
        self.assertEqual(shown['audit']['attestations'],3)
        self.assertFalse(shown['audit']['registry_404_proves_absence'])

    def test_generated_bootstrap_workflow_exact_lf_bytes_for_git_parity(self):
        # A Windows Path.write_text() historically turned rendered LF into CRLF,
        # producing a different Git blob SHA despite identical YAML semantics.
        result = self.preview()
        expected = _workflow('@owner/new-library', '0.1.0', 'owner/new-repo',
                             functional_contract(self.contract)).encode('utf-8')
        disk = Path(result['workflow']).read_bytes()
        self.assertEqual(disk, expected)
        self.assertNotIn(b'\r\n', disk)
        self.assertEqual(git(self.repo, 'hash-object', '--', str(result['workflow'])),
                         git_blob_sha(expected))

    def test_safe_registry_bootstrap_checks_and_pinned_action_runtime(self):
        yaml=self.preview()
        txt=Path(yaml['workflow']).read_text()
        self.assertIn('actions/checkout@'+CHECKOUT_SHA,txt)
        self.assertIn('actions/setup-node@'+SETUP_NODE_SHA,txt)
        self.assertIn('GPB_BOOTSTRAP_EXISTING_PACKAGE',txt)
        self.assertIn('GPB_BOOTSTRAP_AUTH_FAILURE',txt)
        self.assertIn('GPB_BOOTSTRAP_UNVERIFIED',txt)
        self.assertIn('unknown registry visibility',txt)
        self.assertIn('GPB_CONFIRM_REPOSITORY:',txt)
        self.assertIn('test "$GITHUB_REF" = "refs/heads/$GPB_DEFAULT_BRANCH"',txt)
        self.assertIn('needs: inspect-registry',txt)
        self.assertNotIn('  push:',txt)
        self.assertNotIn('on:\n  pull_request:',txt)
        self.assertNotIn('secrets.PAT',txt)
        self.assertEqual(txt.count('packages: write'),1)
        self.assertEqual(set(__import__('re').findall(r'(?m)^\s*(?:- )?uses:\s*(\S+)',txt)),{
            'actions/checkout@'+CHECKOUT_SHA,'actions/setup-node@'+SETUP_NODE_SHA})

    def test_ordinary_publishing_stays_fail_closed(self):
        files=render('@owner/new-library','0.1.0',functional_contract(self.contract))
        pub=files['gpb-publish-package.yml']
        self.assertIn('GPB_REGISTRY_UNVERIFIED',pub)
        self.assertIn('  test:\n    needs: check-version',pub)
        self.assertNotIn('I_ACCEPT_FIRST_PUBLICATION_RISK',pub)
        self.assertIn('actions/checkout@'+CHECKOUT_SHA,pub)
        self.assertIn('actions/setup-node@'+SETUP_NODE_SHA,pub)

    def test_unreviewed_existing_output_is_refused(self):
        self.preview()
        with self.assertRaisesRegex(GPBError,'fresh output'):
            self.preview()

    def test_unsafe_destination_is_refused(self):
        with self.assertRaisesRegex(GPBError,'outside'):
            bootstrap_preview(self.repo,'owner/new-repo',self.repo/'preview',self.contract)

    def test_changed_git_head_invalidates_plan(self):
        result=self.preview()
        (self.repo/'README.md').write_text('change')
        git(self.repo,'add','.');git(self.repo,'commit','-q','-m','changed')
        with self.assertRaisesRegex(GPBError,'Repository changed'):
            bootstrap_show(result['plan'])

    def test_changed_api_contract_invalidates_plan(self):
        result=self.preview()
        doc=json.loads(self.contract.read_text());doc['tests'][0]['expected']=20
        self.contract.write_text(json.dumps(doc))
        with self.assertRaisesRegex(GPBError,'contract changed'):
            bootstrap_show(result['plan'])

    def test_tampered_generated_yaml_is_refused(self):
        result=self.preview()
        f=Path(result['workflow'])
        f.write_text(f.read_text()+'\n# extra change\n')
        with self.assertRaisesRegex(GPBError,'differs from reviewed'):
            bootstrap_show(result['plan'])

    def test_tampered_approval_gates_are_rejected(self):
        txt=_workflow('@owner/new-library','0.1.0','owner/new-repo',functional_contract(self.contract))
        mutations=[
            txt.replace('  workflow_dispatch:','  push:'),
            txt.replace('I_ACCEPT_FIRST_PUBLICATION_RISK','I_ACCEPT_DIFFERENT_RISK'),
            txt.replace('  publish:\n    needs: inspect-registry','  publish:\n    needs: review'),
            txt.replace('packages: write','contents: write'),
            txt.replace('actions/checkout@'+CHECKOUT_SHA,'actions/checkout@v6'),
            txt.replace('GPB_BOOTSTRAP_EXISTING_PACKAGE','GPB_DISABLE_CHECK'),
        ]
        for changed in mutations:
            with self.subTest(changed=changed[:120]):
                with self.assertRaises(GPBError):
                    bootstrap_audit(changed)

    def test_bootstrap_command_and_readonly_audit(self):
        args=['--repo',str(self.repo),'bootstrap','preview','--owner-repo','owner/new-repo',
              '--out',str(self.root/'cli-preview'),'--api-test',str(self.contract)]
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            code=main(args)
        self.assertEqual(code,0,buf.getvalue())
        value=json.loads(buf.getvalue());self.assertEqual(value['status'],'BOOTSTRAP_REVIEW_ONLY')
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            code=main(['bootstrap','audit','--plan',value['plan']])
        self.assertEqual(code,0)
        self.assertEqual(json.loads(buf.getvalue())['status'],'BOOTSTRAP_AUDIT_PASSED')

    def test_numbered_bootstrap_submenu_preview_and_review(self):
        from gpb.cli import guided_actions_menu
        out=self.root/'menu-preview'
        fake=[
            '12', 'owner/new-repo', str(self.contract), str(out),
            '13', str(out/'gpb-bootstrap-plan.json'), '0',
        ]
        with patch('builtins.input', side_effect=fake), contextlib.redirect_stdout(io.StringIO()) as buf:
            guided_actions_menu(self.repo)
        self.assertIn('BOOTSTRAP_REVIEW_ONLY',buf.getvalue())
        self.assertTrue((out/'gpb-bootstrap-plan.json').exists())
        self.assertFalse((self.repo/'.github').exists())

    def test_doctor_explains_runtime_separation(self):
        d=doctor()
        self.assertEqual(d['version'], VERSION)
        self.assertEqual(d['github_actions']['runtime'],'Node 24')
        self.assertEqual(d['github_actions']['project_node'],'22')
        self.assertIn('Existing GitHub workflows are not updated',d['github_actions']['note'])

    def test_bootstrap_review_requires_all_confirmations_and_default_branch(self):
        if os.name == 'nt':
            self.skipTest('POSIX GitHub Actions shell fixture; validated on Linux CI, not Windows')
        if not __import__('shutil').which('bash'):
            self.skipTest('POSIX bash not installed; workflow shell check requires Linux/Bash')
        try:
            import yaml
        except ImportError:
            self.skipTest('PyYAML unavailable')
        content=_workflow('@owner/new-library','0.1.0','owner/new-repo',functional_contract(self.contract))
        doc=yaml.load(content,Loader=yaml.BaseLoader)
        script=doc['jobs']['review']['steps'][0]['run']
        env=dict(os.environ,GITHUB_REPOSITORY='owner/new-repo',GITHUB_REF='refs/heads/main',
                 GPB_DEFAULT_BRANCH='main',GPB_CONFIRM_REPOSITORY='owner/new-repo',
                 GPB_CONFIRM_PACKAGE='@owner/new-library@0.1.0',
                 GPB_CONFIRM_BOOTSTRAP='I_ACCEPT_FIRST_PUBLICATION_RISK')
        result=subprocess.run(['bash','-c',script],env=env,capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        for key, wrong in [('GPB_CONFIRM_REPOSITORY','other/repo'),
                           ('GPB_CONFIRM_PACKAGE','@owner/new-library@0.1.1'),
                           ('GPB_CONFIRM_BOOTSTRAP','YES'),
                           ('GITHUB_REF','refs/heads/other')]:
            with self.subTest(key=key):
                bad=dict(env);bad[key]=wrong
                run=subprocess.run(['bash','-c',script],env=bad,capture_output=True,text=True)
                self.assertNotEqual(run.returncode,0)

    def test_bootstrap_registry_probe_refuses_existing_and_auth_errors(self):
        if os.name == 'nt':
            self.skipTest('POSIX GitHub Actions shell fixture; validated on Linux CI, not Windows')
        if not __import__('shutil').which('bash'):
            self.skipTest('POSIX bash not installed; workflow shell check requires Linux/Bash')
        try:
            import yaml
        except ImportError:
            self.skipTest('PyYAML unavailable')
        content=_workflow('@owner/new-library','0.1.0','owner/new-repo',functional_contract(self.contract))
        doc=yaml.load(content,Loader=yaml.BaseLoader)
        script=doc['jobs']['inspect-registry']['steps'][1]['run']
        root=self.root/'bin';root.mkdir()
        npm=root/'npm'
        env=dict(os.environ,PATH=str(root)+os.pathsep+os.environ['PATH'],RUNNER_TEMP=str(self.root),
                 NODE_AUTH_TOKEN='test-token-for-stub')
        # Stub npm completely: local unit tests must never contact any registry.
        cases=[(0,'[]','GPB_BOOTSTRAP_EXISTING_PACKAGE',1),
               (1,'npm ERR! code E403','GPB_BOOTSTRAP_AUTH_FAILURE',1),
               (1,'npm ERR! code E401','GPB_BOOTSTRAP_AUTH_FAILURE',1),
               (1,'npm ERR! code E503','GPB_BOOTSTRAP_UNEXPECTED_REGISTRY_ERROR',1),
               (1,'npm ERR! code E404','GPB_BOOTSTRAP_UNVERIFIED',0)]
        for rc, output, marker, expected in cases:
            with self.subTest(rc=rc,output=output):
                npm.write_text('#!/bin/sh\n'+f'echo {json.dumps(output)} 1>&2\nexit {rc}\n')
                npm.chmod(0o755)
                run=subprocess.run(['bash','-c',script],env=env,capture_output=True,text=True)
                self.assertEqual(run.returncode==0,expected==0,run.stdout+run.stderr)
                self.assertIn(marker,run.stdout+run.stderr)
        # HTTP 404 never produces any claim that a package is definitely absent.
        self.assertNotIn('PACKAGE_ABSENT',script)

    def test_bootstrap_yaml_parses_with_yaml_library_when_available(self):
        try:
            import yaml
        except ImportError:
            self.skipTest('PyYAML unavailable')
        doc=yaml.load(Path(self.preview()['workflow']).read_text(),Loader=yaml.BaseLoader)
        self.assertIn('workflow_dispatch',doc['on'])
        self.assertEqual(set(doc['jobs']),{'review','inspect-registry','publish'})
        self.assertEqual(doc['jobs']['publish']['needs'],'inspect-registry')


if __name__=='__main__':unittest.main()
