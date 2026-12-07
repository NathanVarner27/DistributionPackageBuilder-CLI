import unittest,tempfile,zipfile
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v14 as m
from dbp.distribution_safety import SafetyError,digest
class INT2(unittest.TestCase):
 def test_approval(self):
  with self.assertRaises(SafetyError):m.final_review('root','record','')
 def test_msix(self):
  with tempfile.TemporaryDirectory() as d:
   f=Path(d)/'a.msix'
   with zipfile.ZipFile(f,'w') as z:z.writestr('AppxManifest.xml','<Package xmlns="urn:test"><Identity Name="X" Publisher="CN=X" Version="1.2.0.0" ProcessorArchitecture="x64"/></Package>')
   r=m.msix_identity(f);self.assertEqual(r['identity']['Name'],'X');self.assertFalse(r['store_ready']);self.assertFalse(r['signature_present'])
 def test_xml(self):
  with tempfile.TemporaryDirectory() as d:
   f=Path(d)/'a.msix'
   with zipfile.ZipFile(f,'w') as z:z.writestr('AppxManifest.xml','<!DOCTYPE a><a/>')
   with self.assertRaises(SafetyError):m.msix_identity(f)
 def test_stale(self):
  with patch.object(m.life,'source',return_value=('root','new',{})),patch.object(m.review,'receipt',return_value={'source_sha':'old'}):
   with self.assertRaises(SafetyError):m.staged('root','record')
 def test_stage(self):
  with tempfile.TemporaryDirectory() as d:
   folder=Path(d); hashes={}
   for n in (m.ci.ZIP,m.ci.EXE):
    f=folder/n;f.write_bytes(n.encode());hashes[n]=digest(f)
   f=folder/'SHA256SUMS.txt';f.write_bytes(''.join(hashes[n]+'  '+n+'\n' for n in sorted(hashes)).encode('ascii'));hashes[f.name]=digest(f)
   row={'repository':m.ef.REPO,'source_sha':'sha','folder':d,'hashes':hashes,'msix_excluded':True}
   def attest(root,path):return {'attestation_verified':True,'source_sha':'sha','sha256':digest(path)}
   with patch.object(m.life,'source',return_value=('root','sha',{})),patch.object(m.review,'receipt',return_value=row),patch.object(m.life,'attest',side_effect=attest):
    self.assertEqual(m.staged('root','record'),row);(folder/m.ci.EXE).write_bytes(b'changed')
    with self.assertRaises(SafetyError):m.staged('root','record')
 def test_backup_approval(self):
  with self.assertRaises(SafetyError):m.backup_drafts('root','parent','')
 def test_backup(self):
  from types import SimpleNamespace
  import hashlib
  with tempfile.TemporaryDirectory() as d:
   root=Path(d)/'repo';root.mkdir();parent=Path(d)/'out';parent.mkdir();blob=b'asset';h='sha256:'+hashlib.sha256(blob).hexdigest()
   plan={'source_sha':'sha','drafts':{t:{'assets':[{'name':'safe.zip','id':i,'size':len(blob),'digest':h}]} for i,t in enumerate(('v1.2.0','dbp-v1.2.0-acceptance-01'),1)}}
   with patch.object(m,'draft_inventory',return_value=plan),patch.object(m.v,'run',return_value=SimpleNamespace(returncode=0,stdout=blob)),patch.object(m.v,'save',return_value='receipt'):
    r=m.backup_drafts(root,parent,'BACK UP BOTH REVIEWED DRAFTS');self.assertEqual(r['assets_verified'],2);self.assertFalse(r['remote_mutations']);self.assertEqual((Path(r['folder'])/'v1.2.0'/'safe.zip').read_bytes(),blob)
   with patch.object(m,'draft_inventory',return_value=plan),patch.object(m.v,'run',return_value=SimpleNamespace(returncode=0,stdout=b'wrong')):
    with self.assertRaises(SafetyError):m.backup_drafts(root,parent,'BACK UP BOTH REVIEWED DRAFTS')
