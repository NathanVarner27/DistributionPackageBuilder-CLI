import unittest
from unittest.mock import patch, Mock
from dbp import safety_v34 as m
from dbp.distribution_safety import SafetyError

class Tests(unittest.TestCase):
    def setUp(self):
        self.d={'evidence':dict.fromkeys(m.CONTROLS,{}),'formal_accepted':0,'release_ready':False,'public_mutations':False}
        self.prepared=(['a'],{'source_sha':'x'},self.d)
    def test_bulk(self):
        with patch.object(m,'prepare',return_value=self.prepared),patch.object(m,'commit') as c:
            m.bulk(None,Mock(return_value=m.BULK));c.assert_called_once_with(None,self.prepared,dict.fromkeys(m.CONTROLS,True))
    def test_bulk_wrong(self):
        with patch.object(m,'prepare',return_value=self.prepared),patch.object(m,'commit') as c:
            with self.assertRaises(SafetyError):m.bulk(None,Mock(return_value='A'))
            c.assert_not_called()
    def test_individual_retry(self):
        with patch.object(m,'prepare',return_value=self.prepared),patch.object(m,'commit') as c:
            m.individual(None,Mock(side_effect=['A','','D','A','A','A','wrong',m.SAVE]));self.assertFalse(c.call_args.args[2]['S02'])
    def test_cancel(self):
        with patch.object(m,'prepare',return_value=self.prepared),patch.object(m,'commit') as c:
            with self.assertRaises(SafetyError):m.individual(None,Mock(side_effect=['A','CANCEL']))
            c.assert_not_called()
    def test_changed(self):
        with patch.object(m.old.pub,'preview',return_value={}),patch.object(m.old.v,'save') as s:
            with self.assertRaisesRegex(SafetyError,'changed'):m.commit(None,self.prepared,dict.fromkeys(m.CONTROLS,True))
            s.assert_not_called()
    def test_save_scope(self):
        with patch.object(m.old.pub,'preview',return_value=self.prepared[1]),patch.object(m.old,'reviewable',return_value=self.d),patch.object(m.old.v,'root_path'),patch.object(m.old.v,'save',return_value='record'):
            r=m.commit(None,self.prepared,dict.fromkeys(m.CONTROLS,True));self.assertEqual(r['scoped_evidence_accepted'],5);self.assertFalse(r['release_ready']);self.assertEqual(r['formal_accepted'],0)
    def test_wrong_decisions(self):
        with self.assertRaises(SafetyError):m.commit(None,self.prepared,{'S01':True})
