import contextlib, csv, io, json, os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile
from dbp import cli, distribution_center as d


def reply(data, status=200):
    return lambda *args: (status,json.dumps(data).encode())


class Checks(unittest.TestCase):
    def test_github_exact_release_and_uploaded_assets(self):
        c={'id':'n/p','version':'v1.2.0'}
        r=d.verify('github',c,'1.2.0',reply({'tag_name':'v1.2.0','draft':False,'assets':[{}]}))
        self.assertEqual(r.status,'Public listing confirmed')
        self.assertIn('1 uploaded',r.detail)
        self.assertEqual(d.verify('github',c,'1.2.0',reply({'tag_name':'v1.2.0','draft':True})).status,'Unable to verify')

    def test_missing_is_not_rejection_or_not_uploaded(self):
        r=d.verify('github',{'id':'n/p'},'1',reply({},404))
        self.assertEqual(r.status,'Exact version not found')
        self.assertIn('does not prove rejection',r.detail)

    def test_provider_error_not_no_package(self):
        for code in (301,401,403,429,500):
            self.assertEqual(d.verify('github',{'id':'n/p'},'1',reply({},code)).status,'Unable to verify')

    def test_public_checks_cannot_fetch_a_saved_link(self):
        calls=[]
        def fetch(url):calls.append(url);return 404,b''
        d.verify('github',{'id':'n/p','link':'https://example.org/other'},'1',fetch)
        self.assertEqual(calls,['https://api.github.com/repos/n/p/releases/tags/1'])
        self.assertEqual(d.verify('github',{'id':'https://example.org/q'},'1',fetch).status,'Unable to verify')
        self.assertEqual(len(calls),1)
        with self.assertRaises(ValueError):d.fetch('https://localhost/')

    def test_scoop_public_manifest_status_does_not_claim_install(self):
        c={'id':'n/bucket','package':'demo'}
        m={'version':'1','architecture':{'64bit':{'url':'https://example.org/a.zip','hash':'0'*64}},'description':'Demo'}
        r=d.verify('scoop',c,'1',reply(m))
        self.assertEqual(r.status,'Public manifest confirmed')
        self.assertIn('bytes were not checked',r.detail)
        self.assertEqual(d.verify('scoop',c,'2',reply(m)).status,'Exact version not found')

    def test_winget_catalog_is_not_client_availability(self):
        r=d.verify('winget',{'id':'NathanVarner.ProjectShell'},'1.2.0',reply([{'name':'NathanVarner.ProjectShell.yaml'}]))
        self.assertEqual(r.status,'Listed in catalog source')
        self.assertIn('may not have received',r.detail)

    def test_winget_review_must_match_project_and_version(self):
        for title, expected in [('New package: Owner.App version 1.2.0','Pending approval'),('New package: Owner.App version 1.2.01','Unable to verify')]:
            def get(url):
                return reply({'state':'open','draft':False,'title':title})() if '/pulls/' in url else (404,b'')
            self.assertEqual(d.verify('winget',{'id':'Owner.App','review':'123'},'1.2.0',get).status,expected)

    def test_chocolatey_pending_is_not_public_discovery(self):
        xml=b'<entry xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices"><title>p</title><d:Version>1</d:Version><d:PackageStatus>Submitted</d:PackageStatus></entry>'
        self.assertEqual(d.verify('choco',{'id':'p'},'1',lambda u:(200,xml)).status,'Pending approval')
        self.assertEqual(d.verify('choco',{'id':'p'},'1',lambda u:(200,b'<!DOCTYPE e>'+xml)).status,'Unable to verify')

    def test_store_does_not_guess_private_status(self):
        r=d.verify('store',{'id':'9N6ZWW792GSS','private':'Awaiting approval'},'1',lambda u:self.fail('unexpected fetch'))
        self.assertEqual(r.status,'Manual check needed')
        self.assertIn('Partner Center',r.detail)

    def test_sourceforge_checks_exact_link_not_project_page(self):
        c={'id':'test','asset':'one.exe'}
        good=b'<a href="/projects/test/files/1/one.exe/download">File</a>'
        self.assertEqual(d.verify('sf',c,'1',lambda u:(200,good)).status,'Public asset link confirmed')
        self.assertEqual(d.verify('sf',c,'1',lambda u:(200,b'Test Project')).status,'Manual check needed')

    def test_exact_index_results(self):
        self.assertEqual(d.verify('pypi',{'id':'demo'},'1',reply({'info':{'version':'1','name':'demo'},'urls':[{'yanked':False}]})).status,'Public listing confirmed')
        self.assertEqual(d.verify('npm',{'id':'@n/p'},'1',reply({'version':'1','name':'@n/p','dist':{'tarball':'data'}})).status,'Public listing confirmed')
        self.assertEqual(d.verify('nuget',{'id':'q'},'1',reply({'listed':False,'packageContent':'data'})).status,'Unlisted')

    def test_public_download_only_checks_real_bytes(self):
        url='https://github.com/n/p/releases/download/v1.2.0/package.zip'
        import hashlib
        class Response(io.BytesIO):
            status=200
        op=lambda req,timeout: Response(b'package bytes')
        h=hashlib.sha256(b'package bytes').hexdigest()
        self.assertEqual(d.verify_github_bytes(url,h,op),(True,13))
        self.assertEqual(d.verify_github_bytes(url,'0'*64,op),(False,13))
        with self.assertRaises(ValueError):
            d.verify_github_bytes('https://example.org/package.zip',h,op)
        with self.assertRaises(ValueError):
            d.DownloadRedirect().redirect_request(None,None,302,'',{},'https://example.org/a')

    def test_ghcr_only_sends_ephemeral_read_token_to_registry(self):
        def get(url, headers=None):
            self.assertTrue(url.startswith('https://ghcr.io/'))
            if '/token?' in url:
                self.assertIsNone(headers)
                return reply({'token':'anon'})()
            self.assertEqual(headers['Authorization'],'Bearer anon')
            return reply({'schemaVersion':2,'layers':[]})()
        self.assertEqual(d.verify('ghcr',{'id':'n/pkg'},'1',get).status,'Public artifact confirmed')


class Workspace(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.addCleanup(patch.stopall)
        patch.dict(os.environ,{'LOCALAPPDATA':t.name}).start()
        self.p={'meta':{'name':'Demo','version':'1.2.0'},'channels':{'github':{'id':'n/demo'}},'artifacts':[]}

    def test_local_profiles_and_export_no_private_status_guess(self):
        self.p['channels']['github']['private']='Draft'
        d.save({'one':self.p})
        self.assertEqual(d.load()['one'],self.p)
        r=d.report_rows(self.p)[0]
        self.assertEqual((r['Submission (your record)'],r['Public result']),('Not applicable','Not checked'))
        out=d.report(self.p)
        with (out/'Distribution-Status.csv').open(encoding='utf-8-sig',newline='') as f:
            self.assertEqual(next(csv.DictReader(f))['Channel'],'GitHub Releases')
        self.assertIn('Not applicable',(out/'Distribution-Status.txt').read_text())

    def test_csv_formula_escaping(self):
        self.assertEqual(d.spreadsheet_value(' =2+2'),"' =2+2")
        self.assertEqual(d.spreadsheet_value('Some label'),'Some label')

    def test_local_artifact_copy_requires_exact_bytes(self):
        path=self.root/'demo.zip';path.write_bytes(b'original')
        d.register(self.p,'github',path)
        out=d.review_bundle(self.p,True)
        self.assertEqual((out/'github/demo.zip').read_bytes(),b'original')
        self.assertIn('github/demo.zip',(out/'SHA256SUMS.txt').read_text())
        path.write_bytes(b'new contents')
        with self.assertRaisesRegex(ValueError,'changed'):
            d.review_bundle(self.p,True)

    def test_attachment_cannot_claim_hash_not_compared(self):
        path=self.root/'demo.zip';path.write_bytes(b'original')
        with self.assertRaises(ValueError):d.register(self.p,'github',path,'0'*64)
        self.assertFalse(self.p['artifacts'])
        self.assertTrue(d.register(self.p,'github',path,d.sha(path))['checked'])

    def test_create_scoop_candidate_uses_real_zip_hash(self):
        path=self.root/'demo.zip'
        with ZipFile(path,'w') as z:z.writestr('Demo.ps1','fixture')
        m=dict(self.p['meta'],summary='Example',homepage='https://github.com/n/p',license='Apache-2.0')
        url='https://github.com/n/p/releases/download/v1.2.0/demo.zip'
        row=d.scoop_manifest(m,path,url,'Demo.ps1','demo')
        self.assertEqual(row['architecture']['64bit']['hash'],d.sha(path))
        with self.assertRaises(ValueError):d.scoop_manifest(m,path,url,'Missing.exe','demo')
        with self.assertRaises(ValueError):d.scoop_manifest(m,path,url.replace('/n/p/','/someone/else/'),'Demo.ps1','demo')

    def test_real_cli_tracks_metadata_channel_and_ai_placeholder(self):
        out=io.StringIO()
        inputs=['25','Sample','1.2.0','2','2','A local tool','11','0',
                '3','4','demo.portable','1.2.0','','7','1','4','1','8','12','0','0']
        with patch.object(cli,'recent_repo',return_value=None),patch('builtins.input',side_effect=inputs),contextlib.redirect_stdout(out):
            self.assertEqual(cli.main([]),0)
        self.assertIn('Distribution Center (start here',out.getvalue())
        self.assertIn('AI coming soon',out.getvalue())
        self.assertEqual(d.load()['sample | 1.2.0']['meta']['summary'],'A local tool')
        self.assertEqual(d.load()['sample | 1.2.0']['channels']['choco']['private'],'Submitted')
        self.assertEqual(len(list(self.root.rglob('Distribution-Status.csv'))),1)

    def test_real_cli_verification_requires_explicit_permission(self):
        d.save({'one':self.p})
        out=io.StringIO()
        inputs=['25','1','6','1','','6','1','CHECK','1','0','0']
        m=reply({'tag_name':'1.2.0','draft':False,'assets':[]})
        with patch.object(cli,'recent_repo',return_value=None),patch('builtins.input',side_effect=inputs),patch.object(d,'fetch',side_effect=m) as fetch,contextlib.redirect_stdout(out):
            self.assertEqual(cli.main([]),0)
        fetch.assert_called_once()
        self.assertIn('Public listing confirmed',out.getvalue())

    def test_group_checks_are_explicit_and_exclude_private_channels(self):
        self.p['channels']['store']={'id':'9N6ZWW792GSS','private':'Awaiting approval'}
        checks=reply({'tag_name':'1.2.0','draft':False,'assets':[]})
        with patch('builtins.input',side_effect=['','CHECK']),patch.object(d,'fetch',side_effect=checks) as fetch,contextlib.redirect_stdout(io.StringIO()):
            d.check_all(self.p)
            fetch.assert_not_called()
            d.check_all(self.p)
        fetch.assert_called_once()
        self.assertEqual(self.p['channels']['github']['check']['status'],'Public listing confirmed')
        self.assertNotIn('check',self.p['channels']['store'])

    def test_new_version_is_separate_profile(self):
        d.save({'one':self.p})
        with patch('builtins.input',side_effect=['2','Demo','2.0','1','0']),contextlib.redirect_stdout(io.StringIO()):
            d.menu()
        data=d.load()
        self.assertEqual(len(data),2)
        self.assertFalse(data['demo | 2.0']['channels'])

    def test_source_builder_creates_a_real_zip_from_the_menu(self):
        source=self.root/'demo'
        source.mkdir()
        (source/'README.md').write_text('# Demo')
        (source/'hello.py').write_text('print("hello")\n')
        with patch('builtins.input',side_effect=['1','YES','BUILD','ATTACH','1']),contextlib.redirect_stdout(io.StringIO()):
            d.prepare(self.p,source)
        row,=self.p['artifacts']
        self.assertFalse(row['checked'])
        with ZipFile(row['path']) as z:self.assertIn('demo/hello.py',z.namelist())
