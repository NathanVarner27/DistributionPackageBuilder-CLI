import unittest
from dbp import safety_v27 as m
from dbp.distribution_safety import SafetyError
class INT8(unittest.TestCase):
    def setUp(self): self.controls={k:True for k in m.pub.CONTROLS}
    def test_missing_shared(self):
        for d in m.DESTINATIONS:self.assertFalse(m.destination_gate(d,{},adapter_accepted=True,signed=True)['eligible'])
    def test_unsigned(self):
        self.assertFalse(m.destination_gate('github-release',self.controls,adapter_accepted=True,unsigned_approved=True)['eligible'])
        self.assertTrue(m.destination_gate('github-release',self.controls,adapter_accepted=True,unsigned_approved=True,disclosed=True)['eligible'])
    def test_store_independent(self):
        self.assertFalse(m.destination_gate('microsoft-store',self.controls,adapter_accepted=True,unsigned_approved=True,disclosed=True)['eligible'])
        self.assertTrue(m.destination_gate('microsoft-store',self.controls,adapter_accepted=True,signed=True,store_identity=True,store_certified=True)['eligible'])
    def test_winget(self):
        self.assertFalse(m.destination_gate('winget',self.controls,adapter_accepted=True,signed=True,public_url=True)['eligible'])
        self.assertTrue(m.destination_gate('winget',self.controls,adapter_accepted=True,signed=True,public_url=True,identifier_verified=True)['eligible'])
    def test_adapter(self):self.assertFalse(m.destination_gate('local',self.controls)['eligible'])
    def test_unknown(self):
        with self.assertRaises(SafetyError):m.destination_gate('unknown',self.controls)
    def test_no_approval(self):
        with self.assertRaises(SafetyError):m.collect(None,[], '')
