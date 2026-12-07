import contextlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from dbp import cli, distribution_center as c, distribution_discovery as d


def fixture(signed=False, overlay=False, managed=False, flags=2):
    data=bytearray(1024)
    data[:2]=b'MZ'
    struct.pack_into('<I',data,60,128)
    data[128:132]=b'PE\0\0'
    struct.pack_into('<HHIIIHH',data,132,0x8664,1,0,0,0,240,flags)
    opt=152
    struct.pack_into('<H',data,opt,0x020b)
    struct.pack_into('<I',data,opt+16,4096)
    struct.pack_into('<I',data,opt+60,512)
    struct.pack_into('<H',data,opt+68,3)
    struct.pack_into('<I',data,opt+108,16)
    if signed:struct.pack_into('<II',data,opt+112+4*8,1000,24)
    if managed:
        struct.pack_into('<II',data,opt+112+14*8,4096+64,72)
        struct.pack_into('<I',data,512+64+16,8)
    data[392:400]=b'.text\0\0\0'
    struct.pack_into('<IIII',data,400,512,4096,512,512)
    struct.pack_into('<I',data,428,0x60000020)
    data[512:518]=b'\xb8\x2a\0\0\0\xc3'
    if overlay:data+=b'fixture only'
    return bytes(data)


def profile():
    return {
        'meta':{'name':'ProjectShell','version':'1.2.0','summary':'Windows project launcher.',
                'description':'Keyboard-friendly & local-first.','publisher':'Nathan','platform':'Windows x64','license':'Apache-2.0'},
        'channels':{'scoop':{'id':'n/bucket','check':{'status':'Public manifest confirmed','link':'https://github.com/n/bucket'}},
                    'store':{'id':'9N6ZWW792GSS','private':'Draft','link':'https://example.org/internal'}},
        'artifacts':[{'channel':'scoop','path':'C:/private/skip.exe'}],
    }


class Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.exe=self.root/'demo.exe'
        self.exe.write_bytes(fixture())
        self.dest=self.root/'out'
        self.dest.mkdir()

    def test_pe_bounds_flags_and_checks(self):
        a=d.parse_pe(fixture())
        self.assertEqual((a.architecture,a.subsystem,a.entry),('x64',3,4096))
        self.assertFalse(a.certificate or a.overlay or a.strong_name)
        self.assertTrue(d.parse_pe(fixture(signed=True)).certificate)
        self.assertTrue(d.parse_pe(fixture(overlay=True)).overlay)
        self.assertTrue(d.parse_pe(fixture(managed=True)).strong_name)
        for data in (b'plain',fixture()[:550],fixture(flags=0x2002)):
            with self.assertRaises(ValueError):d.parse_pe(data)

    def test_versioninfo_is_aligned_and_encodes_windows_version(self):
        fields=d.build_metadata('ProjectShell','1.2.0','A Windows tool','Nathan')
        b=d.version_resource(fields)
        size,n,type_=struct.unpack_from('<HHH',b)
        self.assertEqual((size,n,type_),(len(b),52,0))
        self.assertIn('040904B0'.encode('utf-16le'),b)
        self.assertIn('ProductName'.encode('utf-16le'),b)
        self.assertIn('ProjectShell'.encode('utf-16le'),b)
        self.assertIn(struct.pack('<II',0xfeef04bd,0x10000),b)
        self.assertEqual(fields['FileVersion'],'1.2.0.0')
        for v in ('1.0.0-rc1','65536','1.2.3.4.5','X'):
            with self.assertRaises(ValueError):d.version_tuple(v)

    def test_audit_does_not_modify_or_execute(self):
        original=self.exe.read_bytes()
        fields={'ProductName':'Demo'}
        r=d.inspect_exe(self.exe,details=lambda p:(True,fields),sig=lambda p:'NotSigned')
        self.assertEqual(r['fields']['ProductName'],'Demo')
        self.assertFalse(r['executed'] or r['independently_searchable'])
        self.assertEqual(self.exe.read_bytes(),original)

    def test_candidate_proves_readback_and_hash_in_new_file(self):
        original=self.exe.read_bytes()
        fields=d.build_metadata('ProjectShell','1.2','A Windows tool')
        calls=[]
        def fake_details(p):
            return (True,fields) if calls else (False,{})
        def fake_write(p,resource):
            self.assertTrue(p.name.endswith('-FileDetails.exe'))
            self.assertIn('ProductName'.encode('utf-16le'),resource)
            data=bytearray(p.read_bytes());data[100]=42;p.write_bytes(data)
            calls.append(p)
        out,r=d.candidate(self.exe,self.dest,fields,read_details=fake_details,
                           read_signature=lambda p:'NotSigned',write_resource=fake_write)
        self.assertEqual(self.exe.read_bytes(),original)
        self.assertTrue(r['executable_sections_match'])
        self.assertFalse(r['ready_to_publish'])
        self.assertTrue(out.is_file())
        self.assertTrue((self.dest/'EXE-Audit.json').is_file())

    def test_existing_resource_or_signature_or_payload_is_never_changed(self):
        fields=d.build_metadata('Demo','1','A demo')
        def no_write(*a):self.fail('Must never write the resource')
        for options in ({'signed':True},{'overlay':True},{'managed':True}):
            self.exe.write_bytes(fixture(**options))
            with self.assertRaisesRegex(ValueError,'signed or has'):
                d.candidate(self.exe,self.dest,fields,write_resource=no_write)
        self.exe.write_bytes(fixture())
        with self.assertRaisesRegex(ValueError,'unsigned'):
            d.candidate(self.exe,self.dest,fields,read_signature=lambda p:'Valid',write_resource=no_write)
        with self.assertRaisesRegex(ValueError,'already has'):
            d.candidate(self.exe,self.dest,fields,read_signature=lambda p:'NotSigned',
                        read_details=lambda p:(True,{}),write_resource=no_write)
        self.assertFalse(list(self.dest.iterdir()))

    def test_code_change_blocks_output(self):
        fields=d.build_metadata('Demo','1','A demo')
        def mutate(p,r):
            data=bytearray(p.read_bytes()); data[518]=5; p.write_bytes(data)
        with self.assertRaisesRegex(ValueError,'Executable sections changed'):
            d.candidate(self.exe,self.dest,fields,read_signature=lambda p:'NotSigned',
                        read_details=lambda p:(False,{}),write_resource=mutate)
        self.assertFalse(list(self.dest.iterdir()))
        self.assertEqual(self.exe.read_bytes(),fixture())

    def test_html_escapes_markup_and_only_shows_verified_channels(self):
        p=profile()
        p['meta']['summary']='A </script><iframe> example'
        html=d.listing(p,self.dest,'https://example.org/app','https://example.org/app.zip').read_text(encoding='utf-8')
        self.assertEqual(html.count('</script>'),1)
        self.assertNotIn('<iframe>',html)
        self.assertIn('&lt;iframe&gt;',html)
        self.assertIn('application/ld+json',html)
        self.assertIn('https://github.com/n/bucket',html)
        self.assertNotIn('example.org/internal',html)
        self.assertNotIn('C:/private',html)
        self.assertIn('not a published listing',(self.dest/'Listing-Review.txt').read_text())

    def test_bad_listing_link_does_not_get_written(self):
        with self.assertRaises(ValueError):d.listing(profile(),self.dest,'javascript:bad','')
        self.assertFalse(list(self.dest.iterdir()))

    def test_extras_check_uses_its_own_public_manifest(self):
        seen=[]
        def get(u):
            seen.append(u)
            return 404,b''
        p=profile()
        self.assertTrue(d.own_bucket_check(p))
        self.assertEqual(d.extras_check('projectshell','1.2.0',get).status,'Exact version not found')
        self.assertEqual(seen,['https://raw.githubusercontent.com/ScoopInstaller/Extras/master/bucket/projectshell.json'])
        self.assertEqual(c.verify('extras',{'id':'projectshell'},'1.2.0',get).status,'Exact version not found')
        p['channels']['extras']={'id':'projectshell'}
        self.assertIn('Scoop Extras (optional)',[r['Channel'] for r in c.report_rows(p)])

    def test_extras_handoff_is_copy_not_submission(self):
        p=self.root/'projectshell.json'
        contents={'version':'1.2.0','description':'Project helper','homepage':'https://example.org',
                  'license':'Apache-2.0','architecture':{'64bit':{'hash':'0'*64,'url':'https://example.org/app.zip'}},
                  'bin':['App.exe']}
        p.write_text(json.dumps(contents),encoding='utf-8')
        copy=d.lift_manifest(profile(),p,self.dest)
        self.assertEqual(copy.read_bytes(),p.read_bytes())
        guide=(self.dest/'Scoop-Extras-Review.txt').read_text()
        self.assertIn('Extras is optional',guide)
        self.assertIn('projectshell: Add version 1.2.0',guide)
        self.assertIn('did not run the manifest',guide)

    def test_launcher_reaches_discovery_export(self):
        out=io.StringIO()
        with patch.dict(os.environ,{'LOCALAPPDATA':str(self.root)}),patch.object(cli,'recent_repo',return_value=None),contextlib.redirect_stdout(out):
            c.save({'project':profile()})
            with patch('builtins.input',side_effect=['25','1','18','3','','https://example.org/app.zip','0','0','0']):
                self.assertEqual(cli.main([]),0)
        self.assertIn('Open your local listing preview',out.getvalue())
        self.assertIn('Nothing was uploaded',out.getvalue())
        self.assertEqual(len(list(self.root.rglob('index.html'))),1)

    def test_in_app_walkthrough_explains_workflow_and_official_help(self):
        output=io.StringIO()
        with contextlib.redirect_stdout(output):d.walkthrough(profile())
        text=output.getvalue()
        for word in ('Start with one application','A prepared file is not a public release','private','Scoop Extras is optional',
                     'https://partner.microsoft.com/dashboard'):
            self.assertIn(word,text.replace('account-only','private'))

    def test_signature_probe_uses_only_windows_powershell_modules(self):
        env={'PSModulePath':'somewhere', 'psmodulepath':'somewhere-else','TEST':'keep'}
        system=self.root/'Windows'
        def fake(script,args,env,operation):
            self.assertIn("Import-Module -Name $security",script)
            self.assertIn("Microsoft.PowerShell.Security.psd1",script)
            self.assertIn(r"Microsoft.PowerShell.Security\Get-AuthenticodeSignature",script)
            self.assertNotIn('Bypass',script)
            self.assertEqual(args,(str(self.exe),))
            self.assertEqual(env['PSModulePath'],str(system/'System32'/'WindowsPowerShell'/'v1.0'/'Modules'))
            self.assertNotIn('psmodulepath',env)
            self.assertEqual(env['TEST'],'keep')
            return 'NotSigned'
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(d.signature_probe(self.exe,system,fake,env),'NotSigned')
        self.assertEqual(env['PSModulePath'],'somewhere')

    def test_signature_failure_preserves_readonly_audit_but_blocks_preparation(self):
        def unavailable(path):
            raise ValueError('Module could not be loaded.')
        read=lambda path:(False,{})
        original=self.exe.read_bytes()
        r=d.inspect_exe(self.exe,details=read,sig=unavailable)
        self.assertEqual(r['windows_signature_status'],d.SIGNATURE_UNAVAILABLE)
        with self.assertRaisesRegex(ValueError,'Module could not'):
            d.candidate(self.exe,self.dest,d.build_metadata('Demo','1.2','Example'),
                        read_details=read,read_signature=unavailable,write_resource=lambda *a:self.fail('must not stamp'))
        self.assertFalse(list(self.dest.iterdir()))
        self.assertEqual(self.exe.read_bytes(),original)

    @unittest.skipUnless(os.name=='nt','Native Windows security module required')
    def test_windows_audit_never_guesses_signature_when_module_unavailable(self):
        p=Path(sys.executable).resolve()
        with patch.dict(os.environ,{'PSModulePath':str(self.root/'not-a-module-path')}):
            r=d.inspect_exe(p)
        s=r['windows_signature_status']
        self.assertTrue(s==d.SIGNATURE_UNAVAILABLE or (s.isascii() and s.isalpha() and len(s)<=40))
        self.assertFalse(r['executed'])

    @unittest.skipUnless(os.name=='nt','Native Windows version resources required')
    def test_windows_reads_version_details_without_launching(self):
        p=Path(sys.executable).resolve()
        has,v=d.native_verinfo(p)
        self.assertTrue(has)
        self.assertTrue(v.get('FileVersion') or v.get('ProductVersion'))
