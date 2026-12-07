import unittest
from dbp import safety_v25 as m
from dbp.distribution_safety import SafetyError
class Cleanup(unittest.TestCase):
    def setUp(self):
        self.o=dict(name='x',id=1,size=5,digest='sha256:old');self.s=dict(name='temp',id=2,size=6,digest='sha256:new');self.rows=[dict(name='x',previous='old',original=self.o,staged=self.s)];self.actual={'x':dict(self.s,name='x'),'old':dict(self.o,name='old')}
    def test_archived(self):self.assertEqual(m.classify_inventory(self.rows,self.actual),[self.actual['old']])
    def test_clean(self):self.actual.pop('old');self.assertEqual(m.classify_inventory(self.rows,self.actual),[])
    def test_unknown(self):self.actual['extra']=self.o;self.assertRaises(SafetyError,m.classify_inventory,self.rows,self.actual)
    def test_drift(self):self.actual['x']=self.o;self.assertRaises(SafetyError,m.classify_inventory,self.rows,self.actual)
    def test_archive_drift(self):self.actual['old']=self.s;self.assertRaises(SafetyError,m.classify_inventory,self.rows,self.actual)
    def test_approval(self):self.assertRaises(SafetyError,m.cleanup,None,None,None,None,None,'')
