import unittest
from unittest.mock import patch
from dbp import safety_v11 as x
from dbp.distribution_safety import SafetyError
class V11(unittest.TestCase):
 def test_approval(self):
    with patch.object(x,'candidates') as c:
      with self.assertRaises(SafetyError): x.review('r','a','b','')
      c.assert_not_called()
 def test_match(self):
    self.assertEqual(x.compare_assets({'a':{'sha256':'b'}},[{'name':'a','digest':'sha256:b'}])[0]['status'],'matches')
 def test_missing_digest(self):
    self.assertIn('unverified',x.compare_assets({'a':{'sha256':'b'}},[{'name':'a'}])[0]['status'])
 def test_preserve(self):
    self.assertEqual(x.compare_assets({},[{'name':'other'}])[0]['status'],'preserve unrelated asset')
 def test_duplicate(self):
    with self.assertRaises(SafetyError): x.compare_assets({},[{'name':'a'},{'name':'a'}])
 def test_checksum(self):
    self.assertIn('regeneration',x.compare_assets({},[{'name':'SHA256SUMS.txt'}])[0]['status'])
 def test_receipt_choice(self):
    with patch('builtins.input',return_value=''):
      self.assertEqual(x.choose(['a'],'CI'),'a')
      with self.assertRaises(SafetyError): x.choose(['a','b'],'CI')
 def test_missing_receipts(self):
    with self.assertRaises(SafetyError): x.choose([],'CI')
 def test_review_read_only(self):
    import tempfile
    from pathlib import Path
    from contextlib import ExitStack
    from dbp.distribution_safety import digest
    with tempfile.TemporaryDirectory() as d:
      rows={}
      for n in (x.ci.ZIP,x.ci.EXE,x.MSIX):
        f=Path(d)/n; f.write_bytes(n.encode()); rows[n]={'path':str(f),'sha256':digest(f)}
      with ExitStack() as stack:
        stack.enter_context(patch.object(x,'candidates',return_value=('a'*40,rows)))
        for name in ('scanners','local_scan','inspect_archive','signature'):
          stack.enter_context(patch.object(x.v,name,return_value={'release_ready':False}))
        stack.enter_context(patch.object(x.ci,'release_plan',return_value={'source_sha':'a'*40}))
        api=stack.enter_context(patch.object(x.life,'api',side_effect=[[{'id':1,'tag_name':x.TAG,'draft':True}],[]]))
        stack.enter_context(patch.object(x.v,'save',return_value='receipt'))
        out=x.review('root','a','b','EXAMINE RELEASE CANDIDATES')
        self.assertFalse(out['release_ready']); self.assertEqual(out['production_draft_id'],1)
        self.assertEqual(api.call_count,2)
