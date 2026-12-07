"""v0.1.11 regression: npm package leakage, lifecycle guards, Windows npm."""
from __future__ import annotations
import json
import io
import tarfile
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from gpb.package_audit import npm_pack_audit_js, npm_lifecycle_guard_js, reject_packaging_lifecycle_hooks
from gpb.bootstrap import _workflow, bootstrap_audit
from gpb.actions import render
from gpb.safety import permission_audit
from gpb.core import GPBError


class PackageAuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root/'src').mkdir()
        (self.root/'src/index.js').write_text('module.exports={add:(a,b)=>a+b};\n', encoding='utf-8')
        self.meta = {'name': '@owner/lib', 'version': '0.1.0', 'main': 'src/index.js'}
        (self.root/'package.json').write_text(json.dumps(self.meta),encoding='utf-8')
        self.contract = {'schema':'gpb-functional-api-v1',
                         'tests':[{'export':'add','args':[2,3],'expected':5}]}

    def audit(self, relfiles, name='@owner/lib', version='0.1.0'):
        if not shutil.which('node'):
            self.skipTest('Node.js unavailable for local gate execution')
        listing=[{'name':name,'version':version,
                  'files':[{'path':f} for f in relfiles]}]
        path=self.root/'preview.json'
        path.write_text(json.dumps(listing),encoding='utf-8')
        return subprocess.run(['node','-',str(path),'@owner/lib','0.1.0'],
                              input=npm_pack_audit_js(), cwd=self.root,
                              text=True, capture_output=True,timeout=20)

    def test_allowlisted_release_package_passes(self):
        r=self.audit(['package.json','src/index.js'])
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn('GPB_PACK_AUDIT_PASSED',r.stdout)

    def test_blocks_github_workflow_files_from_archive(self):
        r=self.audit(['package.json','src/index.js','.github/workflows/bootstrap.yml'])
        self.assertNotEqual(r.returncode,0)
        self.assertIn('GPB_PACK_CONTENT_BLOCK',r.stderr)

    def test_blocks_sensitive_archive_entries(self):
        files=['.env','.env.local','.npmrc','nested/.pypirc','private.key',
               'auth.pem','node_modules/index.js','.git/config','nested/../secret.js',
               'credentials.json','id_rsa','private.p12']
        for name in files:
            with self.subTest(file=name):
                result=self.audit(['package.json','src/index.js',name])
                self.assertNotEqual(result.returncode,0)
                self.assertIn('GPB_PACK_CONTENT_BLOCK',result.stderr)

    def test_blocks_unexpected_package_identity(self):
        r=self.audit(['package.json','src/index.js'],version='0.2.0')
        self.assertNotEqual(r.returncode,0)
        self.assertIn('wrong package version',r.stderr)

    def test_blocks_missing_declared_main(self):
        r=self.audit(['package.json'])
        self.assertNotEqual(r.returncode,0)
        self.assertIn('main entry point missing',r.stderr)

    def test_blocks_missing_package_json(self):
        r=self.audit(['src/index.js'])
        self.assertNotEqual(r.returncode,0)
        self.assertIn('missing package.json',r.stderr)

    def test_rejects_packaging_hooks_but_allows_test_script(self):
        allowed={'name':'@owner/lib','version':'0.1.0','scripts':{'test':'node test.js'}}
        reject_packaging_lifecycle_hooks(allowed)
        for hook in ('prepack','postpack','prepare','prepublish','prepublishOnly',
                     'publish','postpublish','preinstall','install','postinstall',
                     'pretest','posttest'):
            with self.subTest(hook=hook):
                with self.assertRaisesRegex(GPBError, 'GPB_LIFECYCLE_BLOCK'):
                    reject_packaging_lifecycle_hooks({'scripts':{hook:'echo UNSAFE'}})

    def test_node_lifecycle_guard_rejects_hooks_before_pack(self):
        if not shutil.which('node'):
            self.skipTest('Node.js unavailable')
        for scripts,expected_success in [({'test':'node test.js'},True),
                                         ({'prepack':'exit 1'},False),
                                         ({'prepare':'exit 1'},False)]:
            with self.subTest(scripts=scripts):
                self.meta['scripts']=scripts
                (self.root/'package.json').write_text(json.dumps(self.meta),encoding='utf-8')
                r=subprocess.run(['node','-'],input=npm_lifecycle_guard_js(),cwd=self.root,
                                 text=True,capture_output=True,timeout=15)
                self.assertEqual(r.returncode==0,expected_success,r.stdout+r.stderr)
                self.assertIn('GPB_LIFECYCLE_AUDIT_PASSED' if expected_success
                              else 'GPB_LIFECYCLE_BLOCK',r.stdout+r.stderr)

    def test_generated_workflows_have_lifecycle_gate_before_npm(self):
        normal=render('@owner/lib','0.1.0',self.contract)['gpb-publish-package.yml']
        bootstrap=_workflow('@owner/lib','0.1.0','owner/repo',self.contract)
        for y in (normal,bootstrap):
            with self.subTest(bootstrap=(y==bootstrap)):
                self.assertIn('GPB_LIFECYCLE_BLOCK',y)
                self.assertIn('GPB_LIFECYCLE_GUARD',y)
                self.assertLess(y.index('GPB_LIFECYCLE_GUARD'),y.index('npm ci --ignore-scripts'))
                self.assertLess(y.index('GPB_LIFECYCLE_GUARD'),y.index('npm pack --dry-run'))

    def test_publish_preview_rejects_archived_packaging_hooks_before_remote_checks(self):
        from gpb.publisher import npm_publish_preview
        archive=self.root/'unsafe.tgz'
        content=json.dumps({
            'name':'@owner/lib','version':'0.1.0',
            'scripts':{'prepack':'node unsafe.js'}
        }).encode('utf8')
        with tarfile.open(archive,'w:gz') as tf:
            member=tarfile.TarInfo(name='package/package.json')
            member.size=len(content)
            tf.addfile(member, io.BytesIO(content))
        record={'format':'npm-tgz','artifact':str(archive),'sha256':'0'*64}
        with patch('gpb.publisher.verify_artifact',return_value=record), \
             patch('gpb.publisher._remote_matches') as remote_check:
            with self.assertRaisesRegex(GPBError,'GPB_LIFECYCLE_BLOCK'):
                npm_publish_preview(self.root,self.root/'unused-manifest.json','owner/repo')
            remote_check.assert_not_called()

    def test_generated_bootstrap_audits_contents_before_registry(self):
        y=_workflow('@owner/lib','0.1.0','owner/repo',self.contract)
        self.assertIn('GPB_PACK_CONTENT_BLOCK',y)
        self.assertIn('npm pack --dry-run --json --ignore-scripts',y)
        self.assertLess(y.index('npm pack --dry-run --json --ignore-scripts'),y.index('  inspect-registry:'))
        self.assertEqual(bootstrap_audit(y)['status'],'BOOTSTRAP_AUDIT_PASSED')
        with self.assertRaisesRegex(GPBError,'mandatory gate'):
            bootstrap_audit(y.replace('GPB_LIFECYCLE_BLOCK','BLOCK_REMOVED'))
        with self.assertRaisesRegex(GPBError,'mandatory gate'):
            bootstrap_audit(y.replace('GPB_PACK_CONTENT_BLOCK','DISABLE_CHECK'))

    def test_generated_normal_publish_audits_contents_before_publish(self):
        files=render('@owner/lib','0.1.0',self.contract)
        pub=files['gpb-publish-package.yml']
        self.assertIn('GPB_PACK_CONTENT_BLOCK',pub)
        self.assertIn('npm pack --dry-run --json --ignore-scripts',pub)
        self.assertLess(pub.index('npm pack --dry-run --json --ignore-scripts'),pub.index('  publish:'))
        self.assertEqual(permission_audit(files)['status'],'WORKFLOW_PERMISSIONS_VERIFIED')
        changed_guard=files.copy()
        changed_guard['gpb-publish-package.yml']=pub.replace('GPB_LIFECYCLE_BLOCK','BLOCK_REMOVED')
        with self.assertRaisesRegex(GPBError,'safety gate'):
            permission_audit(changed_guard)
        changed=files.copy()
        changed['gpb-publish-package.yml']=pub.replace('GPB_PACK_CONTENT_BLOCK','DISABLE_CHECK')
        with self.assertRaisesRegex(GPBError,'safety gate'):
            permission_audit(changed)

    def test_generated_bootstrap_shell_gate_rejects_workflow_leak(self):
        # The emitted workflow runs on ubuntu-latest and uses POSIX shell paths.
        # Git Bash on Windows can be found but does not replicate that runner.
        if __import__('os').name == 'nt':
            self.skipTest('POSIX GitHub Actions script fixture runs on Linux CI; Windows uses the direct npm audit tests')
        if not (shutil.which('bash') and shutil.which('node') and shutil.which('npm')):
            self.skipTest('Node/npm/bash unavailable for generated workflow smoke test')
        try:
            import yaml
        except ImportError:
            self.skipTest('PyYAML unavailable')
        (self.root/'.github/workflows').mkdir(parents=True)
        (self.root/'.github/workflows/bootstrap.yml').write_text('name: fixture\n',encoding='utf-8')
        spec=yaml.load(_workflow('@owner/lib','0.1.0','owner/repo',self.contract),Loader=yaml.BaseLoader)
        step=next(x for x in spec['jobs']['review']['steps'] if x.get('name')=='Check actual npm archive contents (no publishing)')
        env=dict(__import__('os').environ,RUNNER_TEMP=str(self.root))
        bad=subprocess.run(['bash','-c',step['run']],cwd=self.root,env=env,
                           capture_output=True,text=True,timeout=45)
        if bad.returncode and ('npm ERR!' in bad.stderr and 'GPB_PACK_CONTENT_BLOCK' not in bad.stderr):
            self.skipTest('npm runtime unavailable: '+bad.stderr[:160])
        self.assertNotEqual(bad.returncode,0)
        self.assertIn('GPB_PACK_CONTENT_BLOCK',bad.stderr)
        self.meta['files']=['src/index.js']
        (self.root/'package.json').write_text(json.dumps(self.meta),encoding='utf-8')
        good=subprocess.run(['bash','-c',step['run']],cwd=self.root,env=env,
                            capture_output=True,text=True,timeout=45)
        self.assertEqual(good.returncode,0,good.stderr)
        self.assertIn('GPB_PACK_AUDIT_PASSED',good.stdout)

    def test_real_npm_dry_run_detects_github_files_without_allowlist(self):
        if not shutil.which('npm'):
            self.skipTest('npm unavailable')
        (self.root/'.github/workflows').mkdir(parents=True)
        (self.root/'.github/workflows/test.yml').write_text('name: fixture\n',encoding='utf-8')
        try:
            r=subprocess.run(['npm','pack','--dry-run','--json','--ignore-scripts','--offline'],
                              cwd=self.root,text=True,capture_output=True,timeout=30)
        except (OSError,subprocess.TimeoutExpired):
            self.skipTest('npm dry-run unavailable')
        if r.returncode:
            self.skipTest('npm dry-run unavailable: '+r.stderr[:160])
        files=[f['path'] for f in json.loads(r.stdout)[0]['files']]
        self.assertIn('.github/workflows/test.yml',files)
        self.assertIn('GPB_PACK_CONTENT_BLOCK',self.audit(files).stderr)
        self.meta['files']=['src/index.js']
        (self.root/'package.json').write_text(json.dumps(self.meta),encoding='utf-8')
        good=subprocess.run(['npm','pack','--dry-run','--json','--ignore-scripts','--offline'],
                            cwd=self.root,text=True,capture_output=True,timeout=30)
        self.assertEqual(good.returncode,0,good.stderr)
        files=[f['path'] for f in json.loads(good.stdout)[0]['files']]
        self.assertEqual(sorted(files),['package.json','src/index.js'])
        self.assertEqual(self.audit(files).returncode,0)
        self.assertEqual(list(self.root.glob('*.tgz')),[])
