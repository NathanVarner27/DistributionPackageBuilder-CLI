import unittest
from unittest.mock import patch
from dbp import safety_v48 as m
from dbp.distribution_safety import SafetyError
P={'repository':'owner/repo','git_tag':'v1','source_sha':'a'*40,'artifacts':[{'name':'a.zip','size':1,'sha256':'b'*64}],'checksum_file':None}
class UDE13Tests(unittest.TestCase):
    def setUp(self):
        for obj,name,value in [(m.profiles,'load_profile',({'source_folder':'root'},P)),(m.profiles,'prepare_saved',{'plan':P}),(m.gh,'tag_target',None)]:
            p=patch.object(obj,name,return_value=value);p.start();self.addCleanup(p.stop)
    def test_empty(self):
        with patch.object(m.gh,'api',return_value=[]):self.assertTrue(m.inspect('p','f')['creation_allowed'])
    def test_existing(self):
        row={'id':1,'tag_name':'v1','draft':True,'target_commitish':'a'*40}
        with patch.object(m.gh,'api',side_effect=[[row],row,[{'name':'a.zip','id':2,'size':1,'digest':'sha256:'+'b'*64,'state':'uploaded'}]]):
            r=m.inspect('p','f');self.assertFalse(r['creation_allowed']);self.assertEqual(r['matches'][0]['assets'][0]['status'],'exact-metadata-match')
    def test_incomplete(self):
        with patch.object(m.gh,'api',return_value=[{}]*100):self.assertRaises(SafetyError,m.inspect,'p','f')
    def test_approval(self):
        with patch.object(m.gh,'api') as api:self.assertRaises(SafetyError,m.create,'p','f','title','notes','NO');api.assert_not_called()
    def test_duplicate(self):
        with patch.object(m,'inspect',return_value={'distribution':P,'creation_allowed':False}),patch.object(m.gh,'api') as api:self.assertRaises(SafetyError,m.create,'p','f','title','notes','CREATE EMPTY REVIEWED DRAFT');api.assert_not_called()
    def test_tag_exists(self):
        with patch.object(m.gh,'api',return_value=[]),patch.object(m.gh,'tag_target',return_value='a'*40):self.assertFalse(m.inspect('p','f')['creation_allowed'])
