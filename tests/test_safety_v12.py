import unittest, tempfile
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v12 as m, winget_manifest as w
from dbp.distribution_safety import SafetyError,digest
class EF(unittest.TestCase):
 def test_select(self): self.assertEqual(m.selection('1-3,5,2'),[1,2,3,5]);self.assertEqual(m.selection('all'),list(range(1,7)))
 def test_invalid(self):
  for s in ('','7','3-1','1;2','0'):
   with self.assertRaises(SafetyError):m.selection(s)
 def test_no_approval(self):
  with self.assertRaises(SafetyError):m.run_plan('',[1],'')
  with self.assertRaises(SafetyError):m.draft('','','','','','','','')
 def test_stop(self):
  with patch.object(m.life,'source',return_value=('root','sha',{})),patch.object(m.v,'save',return_value='receipt'):
   r=m.run_plan('root',[1,4,5,6],'RUN SELECTED PREPARATION');self.assertEqual(list(r['results']),['1','4']);self.assertFalse(r['release_ready']);self.assertFalse(r['remote_mutations'])
 def test_draft(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d)/'repo';root.mkdir();parent=Path(d)/'out';parent.mkdir();f=root/m.ci.EXE;f.write_bytes(b'test');h=digest(f)
   with patch.object(m.old,'candidates',return_value=('sha',{m.ci.EXE:{'sha256':h,'path':str(f)}})),patch.object(m.v,'save',return_value='receipt'):
    r=m.draft(root,'a','b',parent,'Example.ProjectShell','/test','/test2','PREPARE LOCAL WINGET DRAFT',privacy={'required':True,'url':w.PROJECTSHELL_PRIVACY},schema=w.Schema('1.28.0'));self.assertFalse(r['submission_ready']);self.assertIn(h.upper(),Path(r['manifest']).read_text())
 def test_bad_id(self):
  with self.assertRaises(SafetyError):m.draft('','','','','../bad','x','y','PREPARE LOCAL WINGET DRAFT')
 def test_missing_switch(self):
  with self.assertRaises(SafetyError):m.draft('','','','','Example.App','','y','PREPARE LOCAL WINGET DRAFT')
 def test_validate_approval(self):
  with self.assertRaises(SafetyError):m.validate('','')
