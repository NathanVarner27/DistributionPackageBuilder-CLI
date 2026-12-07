import unittest
from unittest.mock import patch
from dbp import safety_v23 as m
class INT7(unittest.TestCase):
    def test_checksums_exclude_preview(self):
        h,b=m.candidate_hashes({'hashes':{m.FILES[0]:'a'*64,m.FILES[1]:'b'*64,m.prev.MSIX:'c'*64}})
        self.assertEqual(set(h),set(m.FILES));self.assertNotIn(b'MSIX',b.upper())
    def test_approval(self):
        with self.assertRaises(m.SafetyError):m.stage(None,None,None,'')
    def test_collision(self):
        with patch.object(m,'context',return_value=({'hashes':{m.FILES[0]:'a'*64,m.FILES[1]:'b'*64}},None,{},{})),patch.object(m,'plan',return_value={'rows':[{'current':None,'original':None,'staged':{'digest':'wrong'},'sha256':'a'*64}]}),patch.object(m,'assets',return_value={}):
            with self.assertRaisesRegex(m.SafetyError,'collision'):m.stage(None,None,None,'UPLOAD REVIEWED DRAFT CANDIDATES')
