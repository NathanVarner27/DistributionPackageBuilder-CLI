import contextlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from dbp import distribution_center as dc, winget_manifest as w
from dbp.distribution_safety import SafetyError,digest


SCHEMA=w.Schema('1.28.0')
POLICY={'required':True,'url':w.PROJECTSHELL_PRIVACY}
NO_POLICY={'required':False,'url':''}
BASE={'identifier':'NathanVarner.ProjectShell','version':'1.3.0','publisher':'NathanVarner27',
      'name':'ProjectShell','license':'Apache-2.0','description':'Local reviewed project tooling.',
      'url':'https://github.com/NathanVarner27/ProjectShell/releases/download/v1.3.0/Setup.exe',
      'sha256':'a'*64,'architecture':'x64','silent':'--silent','progress':'--silent-with-progress'}


def reply_versions(versions):
    def fetch(url):
        if url==w.SCHEMA_INDEX:
            return 200,json.dumps([{'name':x,'type':'dir'} for x in versions]).encode()
        version=next(v for v in versions if '/v'+v+'/' in url)
        kind=next(k for k in w.KINDS if '/manifest.'+k+'.' in url)
        return 200,json.dumps({'$id':w.schema_header(kind,version).lower(),'properties':{}}).encode()
    return fetch


class WinGetGuard(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)

    def set(self,privacy=POLICY,**changes):
        folder=self.root/('set-'+str(len(list(self.root.iterdir()))))
        folder.mkdir()
        fields={**BASE,**changes}
        for name,text in w.documents(SCHEMA,privacy,**fields).items():
            (folder/name).write_text(text,encoding='utf-8')
        return folder

    def edit(self,folder,suffix,old,new):
        f=next(x for x in folder.iterdir() if x.name.endswith(suffix))
        f.write_text(f.read_text(encoding='utf-8').replace(old,new),encoding='utf-8')

    def test_latest_official_not_lexical_or_pinned(self):
        self.assertEqual(w.current_schema(reply_versions(['1.6.0','1.28.0','1.30.0','1.31.0-preview'])).version,'1.30.0')

    def test_old_index_and_offline_fail_closed(self):
        for fetch in (reply_versions(['1.6.0','1.12.0']),lambda _: (403,b''),lambda _: (200,b'[]')):
            with self.subTest(fetch=fetch),self.assertRaises(SafetyError):
                w.current_schema(fetch)

    def test_verified_json_schema_identity_required(self):
        actual=reply_versions(['1.28.0'])
        with self.assertRaises(SafetyError):
            w.current_schema(lambda url:actual(url) if url==w.SCHEMA_INDEX else (200,b'{"$id":"https://evil.test/schema","properties":{}}'))

    def test_unknown_privacy_or_invalid_url_refused(self):
        for required,url in ((None,''),(True,''),(True,'http://example.com/policy'),(True,'https://localhost/policy'),
                             (True,'https://10.0.0.1/privacy'),(True,'https://example.com/policy?token=private'),
                             (False,'https://example.com/policy')):
            with self.subTest(required=required,url=url),self.assertRaises(SafetyError):
                w.privacy_review(required,url)

    def test_projectshell_not_applicable_refused(self):
        with self.assertRaises(SafetyError):
            w.privacy_review(False,'',projectshell=True)
        with self.assertRaises(SafetyError):
            w.check_manifest_set(self.set(NO_POLICY),SCHEMA,NO_POLICY)

    def test_exact_three_generated_headers_policy_and_native_validation(self):
        folder=self.set()
        found=w.check_manifest_set(folder,SCHEMA,POLICY,identifier=BASE['identifier'],version='1.3.0')
        self.assertEqual(set(found['files']),set(w.KINDS))
        locale=found['files']['defaultLocale'].read_text()
        self.assertIn(w.PROJECTSHELL_PRIVACY,locale)
        self.assertNotIn('PrivacyUrl',found['files']['installer'].read_text())
        calls=[]
        def run(args,**kw):
            calls.append(args)
            return SimpleNamespace(returncode=0)
        checked=w.validate_set(folder,POLICY,schema=SCHEMA,which=lambda _: 'fake-winget',run=run)
        self.assertTrue(checked['schema_validation_passed'])
        self.assertEqual(calls,[['fake-winget','validate','--manifest',str(folder)]])
        self.assertEqual(checked['catalog_relative_path'],'manifests/n/NathanVarner/ProjectShell/1.3.0')
        self.assertFalse(checked['submission_ready'])

    def test_case_sensitive_default_locale_header(self):
        folder=self.set()
        path=folder/(BASE['identifier']+'.locale.en-US.yaml')
        self.assertIn('winget-manifest.defaultLocale.1.28.0.schema.json',path.read_text())
        self.edit(folder,'.locale.en-US.yaml','winget-manifest.defaultLocale.','winget-manifest.defaultlocale.')
        with self.assertRaises(SafetyError):
            w.check_manifest_set(folder,SCHEMA,POLICY)

    def test_missing_header_old_version_and_wrong_header(self):
        for old,new in (('# yaml-language-server: $schema='+SCHEMA.url('installer'),'# header removed'),
                        ('ManifestVersion: 1.28.0','ManifestVersion: 1.6.0'),
                        (SCHEMA.url('installer'),SCHEMA.url('version'))):
            folder=self.set()
            self.edit(folder,'.installer.yaml',old,new)
            with self.subTest(old=old),self.assertRaises(SafetyError):
                w.check_manifest_set(folder,SCHEMA,POLICY)

    def test_privacy_missing_wrong_duplicate(self):
        for old,new in (('PrivacyUrl: "'+w.PROJECTSHELL_PRIVACY+'"',''),
                        (w.PROJECTSHELL_PRIVACY,'https://example.org/privacy'),
                        ('PrivacyUrl:','PrivacyUrl: "https://example.org/privacy"\nPrivacyUrl:')):
            folder=self.set()
            self.edit(folder,'.locale.en-US.yaml',old,new)
            with self.subTest(new=new),self.assertRaises(SafetyError):
                w.check_manifest_set(folder,SCHEMA,POLICY)

    def test_stale_release_and_future_schema_rejected(self):
        folder=self.set()
        for schema,version in ((SCHEMA,'1.4.0'),(w.Schema('1.30.0'),'1.3.0')):
            with self.subTest(schema=schema),self.assertRaises(SafetyError):
                w.check_manifest_set(folder,schema,POLICY,identifier=BASE['identifier'],version=version)

    def test_singleton_partial_extra_or_renamed_manifest_rejected(self):
        folder=self.set()
        (folder/'NathanVarner.ProjectShell.locale.en-US.yaml').unlink()
        with self.assertRaises(SafetyError):w.check_manifest_set(folder,SCHEMA,POLICY)
        folder=self.set()
        (folder/'old.yaml').write_text('ManifestType: singleton')
        with self.assertRaises(SafetyError):w.check_manifest_set(folder,SCHEMA,POLICY)
        folder=self.set()
        f=folder/'NathanVarner.ProjectShell.installer.yaml'
        f.rename(folder/'Renamed.installer.yaml')
        with self.assertRaises(SafetyError):w.check_manifest_set(folder,SCHEMA,POLICY)

    def test_native_validation_absent_and_failure_do_not_pass(self):
        folder=self.set()
        absent=w.validate_set(folder,POLICY,schema=SCHEMA,which=lambda _: None)
        self.assertFalse(absent['schema_validation_passed'])
        failed=w.validate_set(folder,POLICY,schema=SCHEMA,which=lambda _: 'fake-winget',
                              run=lambda *a,**k:SimpleNamespace(returncode=1))
        self.assertFalse(failed['schema_validation_passed'])
        self.assertFalse(failed['submission_ready'])

    def test_changed_bytes_during_native_validation_blocked(self):
        folder=self.set()
        def run(*a,**k):
            f=folder/'NathanVarner.ProjectShell.installer.yaml'
            f.write_text(f.read_text()+'\n# changed\n')
            return SimpleNamespace(returncode=0)
        with self.assertRaises(SafetyError):
            w.validate_set(folder,POLICY,schema=SCHEMA,which=lambda _: 'fake-winget',run=run)

    def test_explicit_privacy_confirmation_required(self):
        for inputs in ([''],['NO',''],['YES','https://example.org/privacy','']):
            it=iter(inputs)
            with contextlib.redirect_stdout(io.StringIO()),self.assertRaises(SafetyError):
                w.prompt_privacy(ask=lambda _:next(it))
        with contextlib.redirect_stdout(io.StringIO()):
            it=iter(['NO','PRIVACY NOT APPLICABLE'])
            self.assertEqual(w.prompt_privacy(ask=lambda _:next(it)),NO_POLICY)

    def test_export_preflight_refuses_old_or_unreviewed_attachments(self):
        folder=self.set()
        p={'meta':{'name':'ProjectShell','version':'1.3.0','privacy':w.PROJECTSHELL_PRIVACY},
           'channels':{'winget':{'id':BASE['identifier'],'version':'1.3.0'}},'artifacts':[]}
        for file in folder.iterdir():dc.register(p,'winget',file)
        with self.assertRaises(dc.CenterError):dc.review_bundle(p,True)
        p['channels']['winget']['version']='1.4.0'
        with patch.object(w,'current_schema',return_value=SCHEMA),self.assertRaises(dc.CenterError):
            dc.review_bundle(p,True,winget_privacy=POLICY)

    def test_real_distribution_center_prepare_entrypoint(self):
        exe=self.root/'Setup.exe';exe.write_bytes(b'synthetic fixture')
        trusted=digest(exe)
        p={'meta':{'name':'ProjectShell','version':'1.3.0','publisher':'NathanVarner27',
                   'license':'Apache-2.0','summary':'Local tooling','privacy':w.PROJECTSHELL_PRIVACY},
           'channels':{'winget':{'id':BASE['identifier'],'version':'1.3.0'},
                       'github':{'id':'NathanVarner27/ProjectShell','version':'v1.3.0'}},'artifacts':[]}
        out=self.root/'review';out.mkdir()
        inputs=iter([trusted,'--silent','--silent-with-progress','','VERIFY PRIVACY URL','PREPARE WINGET MANIFESTS'])
        selected=iter(['winget','create','x64','user'])
        with patch.object(dc,'choose',side_effect=lambda *a:next(selected)),patch.object(dc,'ask',side_effect=lambda *a:next(inputs)),\
             patch.object(dc,'prompt_path',return_value=exe),patch.object(dc,'verify_github_bytes',return_value=(True,exe.stat().st_size)),\
             patch.object(dc,'fresh',return_value=out),patch.object(w,'current_schema',return_value=SCHEMA),\
             patch.object(w.shutil,'which',return_value='fake-winget'),patch.object(w.subprocess,'run',return_value=SimpleNamespace(returncode=0)),\
             contextlib.redirect_stdout(io.StringIO()) as log:
            dc.prepare(p,None)
        data=json.loads((out/'WinGet-Preflight.json').read_text())
        self.assertTrue(data['schema_validation_passed'])
        self.assertTrue(data['public_installer_hash_verified'])
        self.assertIn('Current Microsoft schema: 1.28.0',log.getvalue())
        self.assertFalse(data['submission_ready'])


if __name__=='__main__':
    unittest.main()
