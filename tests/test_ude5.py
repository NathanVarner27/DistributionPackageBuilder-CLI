import hashlib,io,unittest,urllib.error
from unittest.mock import patch
from dbp import safety_v43 as m, winget_manifest as w
from dbp.distribution_safety import SafetyError
class Response(io.BytesIO):
    def geturl(self):return 'https://release-assets.githubusercontent.com/test'
class UDE5(unittest.TestCase):
    def setUp(self):
        self.p={'repository':'Owner/Repo','version':'1.2.0','git_tag':'v1.2.0'};self.row={'name':'Setup.exe','size':3,'sha256':hashlib.sha256(b'abc').hexdigest()}
    def test_url(self):self.assertEqual(m.installer_url(self.p,'Setup.exe'),'https://github.com/Owner/Repo/releases/download/v1.2.0/Setup.exe')
    def test_bad_filename(self):
        with self.assertRaises(SafetyError):m.installer_url(self.p,'../setup.exe')
    def test_readback(self):self.assertTrue(m.public_readback(m.installer_url(self.p,'Setup.exe'),self.row,lambda *a,**k:Response(b'abc'))['verified'])
    def test_mismatch(self):
        with self.assertRaises(SafetyError):m.public_readback(m.installer_url(self.p,'Setup.exe'),self.row,lambda *a,**k:Response(b'abd'))
    def test_oversize(self):
        with self.assertRaises(SafetyError):m.public_readback(m.installer_url(self.p,'Setup.exe'),self.row,lambda *a,**k:Response(b'abcd'))
    def test_404(self):
        def op(*a,**k):raise urllib.error.HTTPError('https://github.com',404,'not found',{},None)
        self.assertFalse(m.public_readback(m.installer_url(self.p,'Setup.exe'),self.row,op)['verified'])
    def test_manifest(self):
        body=m.manifest_text(self.p,self.row,'Owner.Repo','Owner','Repo','MIT','A tool','x64','--silent','--progress',privacy={'required':False,'url':''},schema=w.Schema('1.28.0'));self.assertEqual(len(body),3);self.assertIn(self.row['sha256'].upper(),body['Owner.Repo.installer.yaml']);self.assertIn('v1.2.0/Setup.exe',body['Owner.Repo.installer.yaml'])
    def test_bad_arch(self):
        with self.assertRaises(SafetyError):m.manifest_text(self.p,self.row,'Owner.Repo','Owner','Repo','MIT','A tool','unknown','--silent','--progress')
    def test_newline(self):
        with self.assertRaises(SafetyError):m.scalar('name\nInstallerType: msi')
    def test_store_no_approval(self):
        with self.assertRaises(SafetyError):m.store_packet('x','y','z','YES')
    @patch.object(m.v,'save',return_value='receipt.json')
    @patch.object(m.m,'store_handoff',return_value={'preview_identity_detected':True,'matches_entered_identity':True,'signature_verified':False})
    def test_store_preview_blocked(self,*args):
        r=m.store_packet('x','y','z','PREPARE STORE HANDOFF');self.assertFalse(r['submission_authorized']);self.assertIn('Preview identity is not production',r['blockers'])
