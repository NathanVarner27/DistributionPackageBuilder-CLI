import unittest,tempfile,hashlib
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v16 as n
from dbp.distribution_safety import SafetyError
class INT4(unittest.TestCase):
    def test_approval(self):
        with self.assertRaises(SafetyError): n.commit_proposal(None,None,None,'')
        with self.assertRaises(SafetyError): n.run_test(None,None,None,'')
    def test_revision(self):
        with patch.object(n.life,'source',return_value=('x','wrong',{})),patch.object(n.receipts,'receipt',return_value={}):
            with self.assertRaises(SafetyError): n.proposal_bytes('x','y')
    def test_runtime_required(self):
        with patch.object(n,'proposal_bytes',return_value=('sha',b'bytes')),patch.object(n,'run_test',side_effect=SafetyError('failed')),patch.object(n.git,'git') as g:
            with self.assertRaises(SafetyError): n.commit_proposal('x','y','z','TEST AND COMMIT REVIEWED INSTALLER')
            g.assert_not_called()
    def test_runtime_mismatch(self):
        with patch.object(n,'proposal_bytes',return_value=('sha',b'bytes')),patch.object(n,'run_test',return_value={'proposal_sha256':'wrong'}):
            with self.assertRaises(SafetyError): n.commit_proposal('x','y','z','TEST AND COMMIT REVIEWED INSTALLER')
    def test_no_native_on_linux(self):
        if n.os.name!='nt':
            with self.assertRaises(SafetyError): n.run_test(None,None,None,'TEST REVIEWED UNATTENDED SCRIPT')
if __name__=='__main__': unittest.main()
