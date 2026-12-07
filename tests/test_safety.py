"""Regression tests for the four v0.1.5 gates (never contact GitHub)."""
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from gpb.core import GPBError
from gpb.actions import render, PUBLISH_FILE, VERIFY_FILE, trigger_workflow
from gpb.safety import (CONTRACT_SCHEMA, functional_contract, make_contract, permission_audit,
                        package_version_status, contract_b64, api_test_node_code, registry_preflight_node_code)
from gpb.settings import recent_repo, remember_repo

CONTRACT = {'schema': CONTRACT_SCHEMA, 'tests': [{'export': 'add', 'args': [2,3], 'expected':5}]}

class SafetyTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)
        self.path=self.root/'api-test.json'
        self.path.write_text(json.dumps(CONTRACT))

    def test_cli_json_string_expectation_keeps_quotes(self):
        from gpb.cli import _required
        with patch('builtins.input',return_value='"hello"'):
            self.assertEqual(_required('Expected JSON: ',strip_quotes=False),'"hello"')

    def test_contract_create_and_refuse_overwrite(self):
        target=self.root/'new.json'
        result=make_contract(target,'add','[2,3]','5')
        self.assertEqual(result['tests'],1)
        self.assertEqual(functional_contract(target), CONTRACT)
        with self.assertRaisesRegex(GPBError,'never be overwritten'):
            make_contract(target,'add','[2,3]','5')

    def test_contract_rejects_script_or_prototype_names(self):
        for candidate in ['constructor','__proto__','a();system("rm")','is-valid?']:
            with self.subTest(candidate=candidate):
                self.path.write_text(json.dumps({'schema':CONTRACT_SCHEMA,'tests':[{'export':candidate,'args':[], 'expected':0}]}))
                with self.assertRaisesRegex(GPBError,'export name'):
                    functional_contract(self.path)

    def test_contract_rejects_unbounded_and_malformed(self):
        self.path.write_text(json.dumps({'schema':CONTRACT_SCHEMA,'tests':[]}))
        with self.assertRaisesRegex(GPBError,'1–12'):
            functional_contract(self.path)
        self.path.write_text('not json')
        with self.assertRaisesRegex(GPBError,'Invalid functional'):
            functional_contract(self.path)

    def test_functional_assertion_executes_against_real_node(self):
        # Proves the emitted JavaScript exercises an actual export, not just metadata.
        if not __import__('shutil').which('node'):
            self.skipTest('Node unavailable')
        repo=self.root/'pkg';repo.mkdir()
        (repo/'package.json').write_text('{"name":"demo","main":"index.js"}')
        module=repo/'index.js';module.write_text('module.exports={add:(a,b)=>a+b};')
        env=os.environ.copy();env['GPB_API_TEST_B64']=contract_b64(CONTRACT)
        snippet=api_test_node_code('@sample/demo').replace("require('@sample/demo')","require('./')")
        passed=subprocess.run(['node','-'],input=snippet,text=True,capture_output=True,cwd=repo,env=env,timeout=12)
        self.assertEqual(passed.returncode,0,passed.stderr)
        self.assertIn('PASS: 1',passed.stdout)
        module.write_text('module.exports={add:(a,b)=>a-b};')
        failed=subprocess.run(['node','-'],input=snippet,text=True,capture_output=True,cwd=repo,env=env,timeout=12)
        self.assertNotEqual(failed.returncode,0)
        self.assertIn('Unexpected result',failed.stderr)

    def test_generator_has_duplicate_version_and_api_gates(self):
        files=render('@testowner/example-package','0.1.0',CONTRACT)
        audit=permission_audit(files)
        self.assertEqual(audit['status'],'WORKFLOW_PERMISSIONS_VERIFIED')
        self.assertIn("npm view '@testowner/example-package' versions --json", files[PUBLISH_FILE])
        self.assertIn('GPB_DUPLICATE_BLOCK',files[PUBLISH_FILE])
        self.assertIn('concurrency:',files[PUBLISH_FILE])
        self.assertIn('assert.deepStrictEqual',files[VERIFY_FILE])
        self.assertIn('persist-credentials: false',files[PUBLISH_FILE])

    def test_permissions_audit_rejects_unsafe_top_level(self):
        files=render('@testowner/example-package','0.1.0',CONTRACT)
        files[PUBLISH_FILE] = files[PUBLISH_FILE].replace('  contents: read\n\nconcurrency:', '  contents: write\n\nconcurrency:',1)
        with self.assertRaisesRegex(GPBError,'Forbidden'):
            permission_audit(files)

    def test_permissions_audit_rejects_write_in_test_job(self):
        files=render('@testowner/example-package','0.1.0',CONTRACT)
        files[PUBLISH_FILE]=files[PUBLISH_FILE].replace('  test:\n    needs: check-version\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read',
                                                         '  test:\n    needs: check-version\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n      packages: write',1)
        with self.assertRaisesRegex(GPBError,'Package write permissions'):
            permission_audit(files)

    def test_permissions_audit_rejects_auto_trigger_and_unpinned_action(self):
        files=render('@testowner/example-package','0.1.0',CONTRACT)
        files[PUBLISH_FILE]=files[PUBLISH_FILE].replace('  workflow_dispatch:', '  push:\n  workflow_dispatch:',1)
        with self.assertRaisesRegex(GPBError,'Forbidden'):
            permission_audit(files)
        files=render('@testowner/example-package','0.1.0',CONTRACT)
        files[PUBLISH_FILE]=files[PUBLISH_FILE].replace('actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd','actions/checkout@v4')
        with self.assertRaisesRegex(GPBError,'full commit SHA'):
            permission_audit(files)

    def test_permissions_audit_rejects_missing_duplicate_gate(self):
        files=render('@testowner/example-package','0.1.0',CONTRACT)
        files[PUBLISH_FILE]=files[PUBLISH_FILE].replace('GPB_DUPLICATE_BLOCK','BLOCK_REMOVED')
        with self.assertRaisesRegex(GPBError,'Required publishing'):
            permission_audit(files)

    def test_preflight_node_rejects_duplicate_and_bad_payloads(self):
        if not __import__('shutil').which('node'):
            self.skipTest('Node unavailable')
        script=registry_preflight_node_code()
        path=self.root/'versions.json'
        env=os.environ.copy()
        env['GPB_EXPECTED_VERSION']='0.1.0'
        cases=[('["0.1.0","0.1.1"]', False, 'GPB_DUPLICATE_BLOCK'),
               ('"0.1.0"', False, 'GPB_DUPLICATE_BLOCK'),
               ('["0.1.1","0.2.0"]', True, 'GPB_VERSION_NOT_LISTED'),
               ('"0.2.0"', True, 'GPB_VERSION_NOT_LISTED'),
               ('{}', False, 'GPB_REGISTRY_UNVERIFIED'),
               ('[]', False, 'GPB_REGISTRY_UNVERIFIED'),
               ('{"error":"404"}', False, 'GPB_REGISTRY_UNVERIFIED'),
               ('', False, 'GPB_REGISTRY_UNVERIFIED'),
               ('["0.2.0",42]', False, 'GPB_REGISTRY_UNVERIFIED')]
        for payload, success, marker in cases:
            with self.subTest(payload=payload):
                path.write_text(payload,encoding='utf-8')
                r=subprocess.run(['node','-',str(path)],input=script,text=True,
                                 capture_output=True,env=env,timeout=10)
                self.assertEqual(r.returncode==0,success,r.stderr)
                self.assertIn(marker,r.stdout+r.stderr)

    def test_preflight_shell_fails_closed_on_404_and_auth_errors(self):
        if os.name == 'nt':
            self.skipTest('POSIX GitHub Actions shell fixture; validated on Linux CI, not Windows')
        if not __import__('shutil').which('bash'):
            self.skipTest('POSIX bash not installed; workflow shell check requires Linux/Bash')
        if not __import__('shutil').which('node'):
            self.skipTest('Node unavailable')
        import yaml
        files=render('@testowner/example-package','0.1.0',CONTRACT)
        workflow=yaml.load(files[PUBLISH_FILE],Loader=yaml.BaseLoader)
        script=workflow['jobs']['check-version']['steps'][-1]['run']
        tools=self.root/'fakebin';tools.mkdir()
        npm=tools/'npm';npm.write_text('#!/usr/bin/env bash\n'+
                                     'echo "${FAKE_NPM_STDOUT-}"\n'+
                                     'echo "${FAKE_NPM_STDERR-}" >&2\n'+
                                     'exit "${FAKE_NPM_STATUS-0}"\n',encoding='utf-8')
        npm.chmod(0o755)
        env=os.environ.copy();env['PATH']=str(tools)+os.pathsep+env.get('PATH','')
        env['RUNNER_TEMP']=str(self.root);env['GPB_EXPECTED_VERSION']='0.1.0'
        for code,payload,stderr,success,marker in [
            (1,'','E404 package not found',False,'GPB_REGISTRY_UNVERIFIED'),
            (1,'','E403 forbidden',False,'GPB_REGISTRY_UNVERIFIED'),
            (0,'["0.1.0"]','',False,'GPB_DUPLICATE_BLOCK'),
            (0,'["0.1.2"]','',True,'GPB_VERSION_NOT_LISTED'),
            (0,'not json','',False,'GPB_REGISTRY_UNVERIFIED')]:
            with self.subTest(code=code,payload=payload,stderr=stderr):
                env.update(FAKE_NPM_STATUS=str(code),FAKE_NPM_STDOUT=payload,FAKE_NPM_STDERR=stderr)
                r=subprocess.run(['bash','-c',script],capture_output=True,text=True,
                                 env=env,timeout=15)
                self.assertEqual(r.returncode==0,success,r.stderr)
                self.assertIn(marker,r.stdout+r.stderr)

    def test_audit_rejects_404_as_absence_and_wrong_job_order(self):
        files=render('@testowner/example-package','0.1.0',CONTRACT)
        files[PUBLISH_FILE]=files[PUBLISH_FILE].replace('GPB_REGISTRY_UNVERIFIED','E404',1)
        with self.assertRaisesRegex(GPBError,'HTTP 404'):
            permission_audit(files)
        files=render('@testowner/example-package','0.1.0',CONTRACT)
        files[PUBLISH_FILE]=files[PUBLISH_FILE].replace('  test:\n    needs: check-version','  test:',1)
        with self.assertRaisesRegex(GPBError,'Version check must precede'):
            permission_audit(files)

    def test_version_lookup_exists(self):
        responses=[('testowner',''),('User',''),('[{"name":"0.1.0"},{"name":"0.1.1"}]','')]
        # gh --slurp returns pages, each of which is an array of versions.
        responses[2]=('[[{"name":"0.1.0"},{"name":"0.1.1"}]]','')
        seen=[]
        def fake_call(cmd, **kw):
            seen.append(cmd)
            val,err=responses[len(seen)-1]
            return subprocess.CompletedProcess(cmd,0,val,err)
        with patch('gpb.safety.call',side_effect=fake_call):
            data=package_version_status('testowner/repo','@testowner/example-package','0.1.0')
        self.assertEqual(data['status'],'EXISTS')
        self.assertTrue(any('user/packages/npm/example-package/versions' in ' '.join(c) for c in seen))
        self.assertFalse(any('%40testowner%2Fexample-package' in ' '.join(c) for c in seen))
        self.assertEqual(data['rest_package_name'], 'example-package')
        self.assertNotIn('-f',seen[-1])


    def test_version_lookup_uses_unscoped_rest_package_name_for_org(self):
        seen=[]
        def fake(cmd, **kw):
            seen.append(cmd)
            if cmd[2]=='user': return subprocess.CompletedProcess(cmd,0,'someone-else','')
            if cmd[2].startswith('users/'): return subprocess.CompletedProcess(cmd,0,'Organization','')
            return subprocess.CompletedProcess(cmd,0,'[[{"name":"0.1.0"}]]','')
        with patch('gpb.safety.call',side_effect=fake):
            result=package_version_status('exampleorg/project','@exampleorg/my-library','0.1.0')
        self.assertEqual(result['status'],'EXISTS')
        self.assertIn('orgs/exampleorg/packages/npm/my-library/versions',seen[-1][2])
        self.assertNotIn('%40exampleorg', seen[-1][2])

    def test_registry_uses_full_scoped_name_not_rest_short_name(self):
        files=render('@testowner/example-package','0.1.0',CONTRACT)
        self.assertIn("npm view '@testowner/example-package' versions --json", files[PUBLISH_FILE])
        self.assertNotIn("npm view 'example-package' versions --json", files[PUBLISH_FILE])
        self.assertEqual(permission_audit(files)['status'], 'WORKFLOW_PERMISSIONS_VERIFIED')

    def test_version_lookup_404_reports_diagnostic_but_remains_unknown(self):
        def fake(cmd, **kw):
            if cmd[2]=='user': return subprocess.CompletedProcess(cmd,0,'testowner','')
            if cmd[2].startswith('users/'): return subprocess.CompletedProcess(cmd,0,'User','')
            return subprocess.CompletedProcess(cmd,1,'','gh: Package not found. (HTTP 404)')
        with patch('gpb.safety.call',side_effect=fake):
            result=package_version_status('testowner/repo','@testowner/example-package','0.1.0')
        self.assertEqual(result['status'],'UNKNOWN')
        self.assertEqual(result['http_status'],404)
        self.assertEqual(result['rest_package_name'],'example-package')

    def test_version_lookup_not_listed_vs_unknown(self):
        vals=['testowner','User','[[{"name":"0.1.1"}]]']
        def fake(cmd, **kw):
            idx=0 if cmd[2]=='user' else 1 if cmd[2].startswith('users/') else 2
            return subprocess.CompletedProcess(cmd,0,vals[idx],'')
        with patch('gpb.safety.call',side_effect=fake):
            self.assertEqual(package_version_status('testowner/repo','@testowner/example-package','0.1.0')['status'],'NOT_LISTED')
        with patch('gpb.safety.call',side_effect=GPBError('no gh')):
            self.assertEqual(package_version_status('testowner/repo','@testowner/example-package','0.1.0')['status'],'UNKNOWN')

    def test_version_lookup_404_is_unknown_not_absent(self):
        def fake(cmd, **kw):
            if cmd[2]=='user': return subprocess.CompletedProcess(cmd,0,'testowner','')
            if cmd[2].startswith('users/'): return subprocess.CompletedProcess(cmd,0,'User','')
            return subprocess.CompletedProcess(cmd,1,'','HTTP 404')
        with patch('gpb.safety.call',side_effect=fake):
            result=package_version_status('testowner/repo','@testowner/example-package','0.1.0')
        self.assertEqual(result['status'],'UNKNOWN')

    def test_local_setting_remembers_and_recovers(self):
        repo=self.root/'repository';repo.mkdir()
        with patch('gpb.settings.settings_path',return_value=self.root/'config'/'settings.json'):
            self.assertTrue(remember_repo(repo))
            # Windows can return a canonical long path for an equivalent 8.3 short path.
            # Compare filesystem identity rather than path spelling.
            recovered = recent_repo()
            self.assertIsNotNone(recovered)
            self.assertTrue(recovered.samefile(repo))
            (self.root/'config'/'settings.json').write_text('corrupted')
            self.assertIsNone(recent_repo())

if __name__=='__main__': unittest.main()
