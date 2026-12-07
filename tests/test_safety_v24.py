import unittest
from unittest.mock import patch
from dbp import safety_v24 as m
class Promotion(unittest.TestCase):
    def setUp(self):
        self.o=dict(name='a',id=1,digest='old',size=1); self.s=dict(name='temp',id=2,digest='new',size=2)
    def state(self,c):return m.classify(self.o,self.s,c,'a','temp','prev')
    def test_pending(self):self.assertEqual(self.state({'a':self.o,'temp':self.s}),'pending')
    def test_archived(self):self.assertEqual(self.state({'prev':dict(self.o,name='prev'),'temp':self.s}),'archived')
    def test_promoted(self):self.assertEqual(self.state({'prev':dict(self.o,name='prev'),'a':dict(self.s,name='a')}),'promoted')
    def test_drift(self):
        with self.assertRaises(m.SafetyError):self.state({'a':dict(self.o,id=5),'temp':self.s})
    def test_collision(self):
        with self.assertRaises(m.SafetyError):self.state({'a':self.o,'temp':self.s,'prev':self.o})
    def test_approval(self):
        with patch.object(m,'rename') as r:
            with self.assertRaises(m.SafetyError):m.promote(None,None,None,None,'')
            r.assert_not_called()
    def test_resume(self):
        row=dict(name='a',original=self.o,staged=self.s,previous='prev',state='archived'); done=dict(row,state='promoted')
        with patch.object(m,'plan',side_effect=[{'rows':[row]},{'rows':[row]},{'rows':[done]},{'rows':[done]}]),patch.object(m,'rename') as rename,patch.object(m.v,'save',return_value='receipt'):
            self.assertEqual(m.promote(None,None,None,None,'PROMOTE REVIEWED DRAFT ASSETS')['record'],'receipt');rename.assert_called_once_with(2,'a')
