import unittest,tempfile
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v13 as m
from dbp.distribution_safety import SafetyError,digest
class Integration(unittest.TestCase):
 def test_approval(self):
  for fn,args in [(m.save_profile,('x','')),(m.replay,('x','y','')),(m.stage_release,('x','a','b','c',''))]:
   with self.assertRaises(SafetyError):fn(*args)
 def test_profile(self):
  with tempfile.TemporaryDirectory() as d:
   f=Path(d)/'profile.json'; root=str(Path(d)/'repo')
   with patch.object(m,'profile_path',return_value=f),patch.object(m.life,'source',return_value=(root,'sha',{})):
    m.save_profile(root,'SAVE REVIEWED PROFILE'); self.assertEqual(m.load_profile(),root)
 def test_stale(self):
  with patch.object(m.life,'source',return_value=('root','new',{})),patch.object(m.review,'receipt',return_value={'source_sha':'old'}):
   with self.assertRaises(SafetyError):m.replay('root','receipt','REVALIDATE SAVED PLAN')
 def test_replay(self):
  with patch.object(m.life,'source',return_value=('root','sha',{})),patch.object(m.review,'receipt',return_value={'source_sha':'sha','remote_mutations':False,'release_ready':False,'selected':[1,4]}),patch.object(m.ef,'run_plan',return_value={'release_ready':False}) as run:
   self.assertFalse(m.replay('root','receipt','REVALIDATE SAVED PLAN')['release_ready']);run.assert_called_once_with('root',[1,4],'RUN SELECTED PREPARATION')
 def test_stage(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d)/'repo';root.mkdir(); parent=Path(d)/'out';parent.mkdir(); rows={}
   for n in (m.ci.ZIP,m.ci.EXE):
    f=root/n;f.write_bytes(n.encode());rows[n]={'path':str(f),'sha256':digest(f)}
   with patch.object(m.review,'candidates',return_value=('sha',rows)),patch.object(m.life,'source',return_value=(root,'sha',{})),patch.object(m.v,'save',return_value='receipt'):
    r=m.stage_release(root,'a','b',parent,'STAGE LOCAL RELEASE CANDIDATES');self.assertFalse(r['release_ready']);self.assertTrue(r['msix_excluded']);self.assertEqual(len(list(Path(r['folder']).iterdir())),3);self.assertIn(rows[m.ci.EXE]['sha256'],(Path(r['folder'])/'SHA256SUMS.txt').read_text())
 def test_store_locked(self):
  with patch.object(m.life,'source',return_value=('root','sha',{})):
   self.assertFalse(m.store('root')['release_ready'])
