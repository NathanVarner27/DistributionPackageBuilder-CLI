import unittest
from unittest.mock import patch
from dbp import safety_v45 as m
from dbp.distribution_safety import SafetyError

class Recovery(unittest.TestCase):
    def test_restart_approval(self):
        with self.assertRaises(SafetyError):m.restart('x','yes')
    def test_github_approval(self):
        with self.assertRaises(SafetyError):m.github_recovery('p','f','x','yes')
    def test_ghcr_approval(self):
        with self.assertRaises(SafetyError):m.ghcr_recovery('p','f','x','y','yes')
    @patch.object(m.prior,'batch',return_value={'all_prepared':True})
    @patch.object(m,'digest',return_value='h')
    @patch.object(m.profiles,'private_record',return_value=({'profile':'p','folder':'f','selected':['local'],'public_mutations':False,'execution_authorized':False},'path'))
    def test_restart(self,read,digest,batch):
        out=m.restart('du05ude6-batch-x.json','RESTART REVIEWED PREPARATION')
        self.assertFalse(out['reused_authorization']);batch.assert_called_once_with('p','f',['local'],'PREPARE SELECTED DESTINATIONS',None)
    @patch.object(m.prior,'batch')
    @patch.object(m.profiles,'private_record',return_value=({'public_mutations':True,'execution_authorized':False},'path'))
    def test_reject_mutation_checkpoint(self,read,batch):
        with self.assertRaises(SafetyError):m.restart('x','RESTART REVIEWED PREPARATION')
        batch.assert_not_called()
    @patch.object(m.profiles,'prepare_saved')
    @patch.object(m.profiles,'private_record',return_value=({'plan':{},'status':'bad','authorization':{}},'path'))
    def test_bad_checkpoint(self,read,prep):
        with self.assertRaises(SafetyError):m.bound_plan('p','f','x','ghcr')
        prep.assert_not_called()
    @patch.object(m,'bound_plan',return_value=({}, {'target':'t'},'h'))
    @patch.object(m.profiles,'private_record',return_value=({'checkpoint':'wrong'},'path'))
    def test_wrong_upload(self,read,bound):
        with self.assertRaises(SafetyError):m.ghcr_recovery('p','f','x','y','INSPECT GHCR RECOVERY')
