import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile
from dbp import cli, distribution_center as dc, msix_store as s

def manifest(name='NathanVarner27.ProjectShell',arch='x64',version='1.2.1.0'):
    return f'''<Package xmlns="{s.PACKAGE_NS}" xmlns:rescap="{s.RESTRICTED_NS}">
<Identity Name="{name}" Publisher="CN=1FFDF845-F97E-45FB-9F58-B0BE9D443336" Version="{version}" ProcessorArchitecture="{arch}"/>
<Properties><Logo>Assets/Logo.png</Logo></Properties>
<Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0"/></Dependencies>
<Applications><Application Id="App" Executable="Manager.exe" EntryPoint="Windows.FullTrustApplication"/></Applications>
<Capabilities><rescap:Capability Name="runFullTrust"/></Capabilities></Package>'''.encode()

class StoreMSIX(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.stage=self.root/'Source';self.stage.mkdir()
        (self.stage/'AppxManifest.xml').write_bytes(manifest())
        (self.stage/'Manager.exe').write_bytes(b'placeholder; never executed')
        (self.stage/'Assets').mkdir()
        (self.stage/'Assets'/'Logo.png').write_bytes(b'fixture')
        self.out=self.root/'Out';self.out.mkdir()

    def pack(self,sdk,stage,pkg,extra=None):
        with ZipFile(pkg,'w') as z:
            for p in stage.rglob('*'):
                if p.is_file():z.write(p,p.relative_to(stage).as_posix())
            for n in ('AppxBlockMap.xml','[Content_Types].xml'):
                z.writestr(n,'fixture')
            if extra:z.writestr(extra,b'bad')

    def test_manifest_identity_and_restricted_capability(self):
        data=s.parse_manifest(manifest())
        self.assertEqual(data['architecture'],'x64')
        self.assertEqual(data['restricted_capabilities'],['runFullTrust'])
        self.assertIn('Manager.exe',data['referenced_files'])
        self.assertEqual(s.parse_manifest(manifest().decode().encode('utf-16')),data)

    def test_rejects_dtd_path_traversal_and_invalid_version(self):
        for payload in (b'<!DOCTYPE Package>'+manifest(),
                        manifest().replace(b'Manager.exe',b'../evil.exe'),
                        manifest(version='1.2.3.65536')):
            with self.assertRaises(ValueError):s.parse_manifest(payload)

    def test_build_matches_snapshot_and_keeps_original(self):
        original=(self.stage/'AppxManifest.xml').read_bytes()
        path,res=s.build(self.stage,Path('makeappx.exe'),self.out,self.pack)
        self.assertEqual(res['staged_members_verified'],3)
        self.assertFalse(res['uploaded'])
        self.assertEqual((self.stage/'AppxManifest.xml').read_bytes(),original)
        self.assertTrue((self.out/'MSIX-Verification.json').is_file())
        self.assertEqual(s.inspect(path,res['package_sha256'])['expected_hash_status'],'MATCH')
        self.assertEqual(s.inspect(path,'0'*64)['expected_hash_status'],'MISMATCH')

    def test_makeappx_encoded_spaces_match_literal_stage_bytes(self):
        nested = self.stage / 'Review Tools'
        nested.mkdir()
        (nested / 'review_tools.py').write_bytes(b'unchanged contents')

        def encoded_packer(_sdk, stage, package):
            with ZipFile(package, 'w') as z:
                for path in stage.rglob('*'):
                    if path.is_file():
                        name = path.relative_to(stage).as_posix().replace(' ', '%20')
                        z.write(path, name)
                for name in ('AppxBlockMap.xml','[Content_Types].xml'):
                    z.writestr(name, 'fixture')

        package, receipt = s.build(self.stage, Path('makeappx.exe'), self.out, encoded_packer)
        self.assertEqual(receipt['staged_members_verified'], 4)
        self.assertIn('review tools/review_tools.py', receipt['staged_sha256'])
        self.assertEqual(s.inspect(package)['manifest_references_missing'], [])

    def test_encoded_unsafe_names_and_collisions_are_rejected(self):
        invalid = ('%2e%2e/escape', 'Review%2fTools/x.py', 'Review%5cTools/x.py',
                   'bad%00.exe', 'bad%3A.exe', 'bad%ff.exe', 'bad%2.exe',
                   'name%20', 'Appx%4danifest.xml')
        for index, name in enumerate(invalid):
            with self.subTest(name=name):
                package = self.root / f'unsafe{index}.msix'
                self.pack(None, self.stage, package, name)
                with self.assertRaises(ValueError):
                    s.inspect(package)
        self.assertEqual(s.package_member_name('literal%2520name.txt'), 'literal%20name.txt')

    def test_package_diff_fails_and_no_receipt(self):
        def extra(sdk,stage,pkg):self.pack(sdk,stage,pkg,'unapproved.exe')
        with self.assertRaisesRegex(ValueError,'does not match'):
            s.build(self.stage,Path('makeappx.exe'),self.out,extra)
        self.assertFalse((self.out/'MSIX-Verification.json').exists())

    def test_stage_rejects_missing_file_signature_and_other_arch(self):
        (self.stage/'AppxSignature.p7x').write_bytes(b'bare')
        with self.assertRaisesRegex(ValueError,'signed'):
            s.stage_files(self.stage)
        (self.stage/'AppxSignature.p7x').unlink()
        (self.stage/'AppxManifest.xml').write_bytes(manifest(arch='arm64'))
        with self.assertRaisesRegex(ValueError,'x64'):
            s.stage_files(self.stage)
        (self.stage/'AppxManifest.xml').write_bytes(manifest())
        (self.stage/'Manager.exe').unlink()
        with self.assertRaisesRegex(ValueError,'missing'):
            s.stage_files(self.stage)

    def test_package_rejects_duplicate_case_or_bad_path(self):
        for k,n in enumerate(('appxmanifest.xml','../escape')):
            p=self.root/f'demo{k}.msix'
            self.pack(None,self.stage,p,n)
            with self.assertRaises(ValueError):s.inspect(p)

    def test_specific_worksheet_never_auto_applies_to_other_apps(self):
        text=s.worksheet(s.parse_manifest(manifest()))
        self.assertIn('ProjectShell example',text)
        self.assertIn('Standard',text.title())
        t=s.worksheet(s.parse_manifest(manifest(name='Other.Application')))
        self.assertIn('[describe',t)
        self.assertNotIn('ProjectShell is a local',t)

    def test_store_readiness_names_privacy_blocker_and_never_certifies_link(self):
        data=s.parse_manifest(manifest())
        text=s.worksheet(data)
        self.assertIn('BLOCKED: no public privacy policy URL supplied',text)
        self.assertIn('Win32/Desktop Bridge apps always need one',text)
        url='https://example.com/privacy'
        text=s.worksheet(data,url)
        self.assertIn('Privacy policy URL: '+url,text)
        self.assertIn('signed-out reachability and exact-build coverage still require review',text)
        self.assertNotIn('Privacy review status: BLOCKED',text)
        with self.assertRaises(ValueError):s.worksheet(data,'file:///C:/private.txt')

    def test_store_privacy_menu_reuses_saved_policy_only_when_selected(self):
        url='https://example.com/privacy'
        for number,expected in [('3',url),('', '')]:
            with patch('builtins.input',side_effect=['n','n','n','n',number,'']),contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(s.privacy_menu(None,url),expected)
            self.assertIn('Use the saved policy link',out.getvalue())
            self.assertIn('Privacy policy URL: '+(expected or '[not supplied]'),out.getvalue())

    def test_distribution_center_passes_existing_policy_to_privacy_menu(self):
        url='https://example.com/privacy'
        profile={'meta':{'name':'Demo','version':'1.0','privacy':url},'artifacts':[],'channels':{}}
        out=io.StringIO()
        with patch.dict('os.environ',{'LOCALAPPDATA':str(self.root)}),patch.object(cli,'recent_repo',return_value=None):
            dc.save({'demo | 1.0':profile})
            with contextlib.redirect_stdout(out),patch('builtins.input',side_effect=['25','1','13','n','n','n','n','3','EXPORT','0','0']):
                self.assertEqual(cli.main([]),0)
        f,=self.root.rglob('Privacy-Policy-Link.txt')
        self.assertIn('Privacy policy URL: '+url,f.read_text())
        self.assertIn('Pending signed-out and exact-build review',f.read_text())

    def test_store_privacy_policy_not_reused_for_a_new_package_implicitly(self):
        p=self.root/'demo.msix'; self.pack(None,self.stage,p)
        url='https://example.com/privacy'
        out=io.StringIO()
        inputs=['24','1',str(p),'','5','n','n','n','n','1',url,'','1',str(p),'','4','0','0']
        with patch.dict('os.environ',{'LOCALAPPDATA':str(self.root)}),patch.object(cli,'recent_repo',return_value=None),contextlib.redirect_stdout(out),patch('builtins.input',side_effect=inputs):
            self.assertEqual(cli.main([]),0)
        f,=self.root.rglob('Store-Capability-Worksheet.txt')
        self.assertIn('BLOCKED: no public privacy policy URL supplied',f.read_text())
        self.assertNotIn(url,f.read_text())

    def test_real_menu_inspect_and_export_without_repo(self):
        p=self.root/'demo.msix'; self.pack(None,self.stage,p)
        out=io.StringIO()
        with patch.dict('os.environ',{'LOCALAPPDATA':str(self.root)}),patch.object(cli,'recent_repo',return_value=None),contextlib.redirect_stdout(out),patch('builtins.input',side_effect=['24','1',str(p),'','4','0','0']):
            self.assertEqual(cli.main([]),0)
        self.assertIn('runFullTrust',out.getvalue())
        f,=self.root.rglob('Store-Capability-Worksheet.txt')
        self.assertIn('Reviewer test',f.read_text())

    def test_privacy_yes_requires_url_in_guidance(self):
        t=s.privacy_review('yes','no','no','no',policy='https://example.com/privacy')
        self.assertIn('Provide a public privacy-policy URL',t)
        self.assertIn('not fetched or verified',t)

    def test_privacy_unknown_or_capabilities_not_declared_optional(self):
        self.assertIn('Do not treat this result as optional',s.privacy_review('no','unsure','no','no'))
        self.assertIn('Win32 products still need a privacy policy',s.privacy_review('no','no','no','no',capabilities=['runFullTrust']))
        self.assertIn('package not inspected',s.privacy_review('no','no','no','no'))
        with self.assertRaises(ValueError):s.privacy_review('bad','no','no','no')

    def test_github_policy_url_is_specific_to_file(self):
        self.assertEqual(s.github_policy('NathanVarner27/ProjectShell','main','docs/PRIVACY.md'),
                         'https://github.com/NathanVarner27/ProjectShell/blob/main/docs/PRIVACY.md')
        for name in ('../a','..','https://evil','file?q=token'):
            with self.assertRaises(ValueError):s.github_policy('n/p','main',name)

    def test_privacy_menu_exports_without_package_or_network(self):
        out=io.StringIO()
        with patch.dict('os.environ',{'LOCALAPPDATA':str(self.root)}),patch.object(cli,'recent_repo',return_value=None),contextlib.redirect_stdout(out),patch('builtins.input',side_effect=['24','5','y','n','n','u','2','n/p','','','EXPORT','0','0']):
            self.assertEqual(cli.main([]),0)
        f,=self.root.rglob('Privacy-Policy-Link.txt')
        self.assertIn('https://github.com/n/p/blob/main/PRIVACY.md',f.read_text())
