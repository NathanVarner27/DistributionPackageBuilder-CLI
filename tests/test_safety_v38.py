import unittest, json, io, urllib.error
from unittest.mock import patch
from dbp import safety_v38 as m
from dbp.distribution_safety import SafetyError
class Response(io.BytesIO):
    def geturl(self):return 'https://api.github.com/repos/microsoft/winget-pkgs/contents/test'
class IntegrationTests(unittest.TestCase):
    def test_identifier(self):self.assertEqual(m.identifier_path('NathanVarner.ProjectShell'),'manifests/n/NathanVarner/ProjectShell')
    def test_bad_identifier(self):
        for x in ('../a','a/b.c','a..b','a','a.%2f'):
            with self.assertRaises(SafetyError):m.identifier_path(x)
    def test_present(self):
        r=m.winget_lookup('A.B',lambda *a,**k:Response(b'[{"path":"manifests/a/A/B/1.0"}]'))
        self.assertEqual(r['status'],'exact-path-present');self.assertFalse(r['identifier_uniqueness_verified'])
    def test_missing(self):
        def op(*a,**k):raise urllib.error.HTTPError('https://api.github.com',404,'missing',{},None)
        self.assertEqual(m.winget_lookup('A.B',op)['status'],'exact-path-not-found')
    def test_rate_limit(self):
        def op(*a,**k):raise urllib.error.HTTPError('https://api.github.com',403,'forbidden',{},None)
        with self.assertRaises(SafetyError):m.winget_lookup('A.B',op)
    def test_invalid_response(self):
        with self.assertRaises(SafetyError):m.winget_lookup('A.B',lambda *a,**k:Response(b'[{"path":"wrong"}]'))
    def fixture(self):
        p={'repository':m.pub.repo,'tag':m.pub.tag,'assets':{n:{'sha256':'a'*64} for n in ('a.zip','b.exe','SHA256SUMS.txt')}};ref=m.execution.ghcr_ref(p)
        return {'plan':p,'authorization':{'destination':'ghcr','target':ref,'plan_sha256':m.pub.fingerprint(p)},'reference':ref,'status':'approved-before-publication','hashes':{n:'a'*64 for n in p['assets']}},{'reference':ref,'digest':'sha256:'+'b'*64}
    def test_recovery_binding(self):
        r,u=self.fixture();self.assertEqual(m.recovery_plan(r,u)[-1],u['digest'])
    def test_recovery_mismatch(self):
        r,u=self.fixture();u['reference']='other';
        with self.assertRaises(SafetyError):m.recovery_plan(r,u)
    def test_recovery_hashes(self):
        r,u=self.fixture();r['hashes']['a.zip']='c'*64
        with self.assertRaises(SafetyError):m.recovery_plan(r,u)
    def test_recovery_no_approval(self):
        r,u=self.fixture();r['status']='draft'
        with self.assertRaises(SafetyError):m.recovery_plan(r,u)
