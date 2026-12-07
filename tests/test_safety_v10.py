import unittest, tempfile, io, zipfile, hashlib
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v10 as x
from dbp.distribution_safety import SafetyError
class V10(unittest.TestCase):
 def setUp(self):
    self.ci={'passed':True,'commit':'a'*40,'workflows':[{'workflow':'installer-build.yml','passed':True,'run':{'headSha':'a'*40,'event':'push','status':'completed','conclusion':'success','databaseId':12}}]}
    self.a={'name':x.BUNDLE,'expired':False,'id':13,'size_in_bytes':500,'workflow_run':{'id':12,'head_sha':'a'*40,'head_branch':'main'}}
 def archive(self,extra=None,bad=False):
    b=io.BytesIO(); data={x.ZIP:b'zip',x.EXE:b'exe'}
    sums=''.join(hashlib.sha256(d).hexdigest()+'  '+n+'\n' for n,d in data.items())
    if bad:sums=sums.replace(sums[:64],'0'*64)
    with zipfile.ZipFile(b,'w') as z:
      for n,d in data.items():z.writestr(n,d)
      z.writestr('SHA256SUMS.txt',sums)
      if extra:z.writestr(extra,b'bad')
    return b.getvalue()
 def test_bundle(self): self.assertEqual(x.select_bundle(self.ci,[self.a])['artifact_id'],13)
 def test_expired(self):
    self.a['expired']=True
    with self.assertRaises(SafetyError):x.select_bundle(self.ci,[self.a])
 def test_wrong_sha(self):
    self.a['workflow_run']['head_sha']='b'*40
    with self.assertRaises(SafetyError):x.select_bundle(self.ci,[self.a])
 def test_duplicate(self):
    with self.assertRaises(SafetyError):x.select_bundle(self.ci,[self.a,self.a])
 def test_unpack(self):
    with tempfile.TemporaryDirectory() as d:
      out=Path(d)/'new'; self.assertEqual(set(x.unpack(self.archive(),out)),{x.ZIP,x.EXE}); self.assertEqual((out/x.EXE).read_bytes(),b'exe')
 def test_traversal(self):
    with tempfile.TemporaryDirectory() as d:
      out=Path(d)/'new'
      with self.assertRaises(SafetyError):x.unpack(self.archive('../outside'),out)
      self.assertFalse(out.exists())
 def test_bad_hash(self):
    with tempfile.TemporaryDirectory() as d:
      out=Path(d)/'new'
      with self.assertRaises(SafetyError):x.unpack(self.archive(bad=True),out)
      self.assertFalse(out.exists())
 def test_no_approval(self):
    with patch.object(x,'inventory') as m:
      with self.assertRaises(SafetyError):x.retrieve('root','parent',{},'')
      m.assert_not_called()
 def test_drift(self):
    with patch.object(x,'inventory',return_value={'different':True}):
      with self.assertRaises(SafetyError):x.retrieve('root','parent',{},'RETRIEVE REVIEWED CI EVIDENCE')
 def test_unique(self):
    with tempfile.TemporaryDirectory() as d:
      a=x.destination(d,'test'); b=x.destination(d,'test'); self.assertNotEqual(a,b); self.assertFalse(a.exists())
 def test_retrieve_both(self):
    from types import SimpleNamespace
    plan={'source_sha':'a'*40,'bundle':{'artifact_id':13}}
    def attest(root,path):return {'source_sha':'a'*40,'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'attestation_verified':True}
    with tempfile.TemporaryDirectory() as d, patch.object(x,'inventory',return_value=plan), patch.object(x.v,'run',return_value=SimpleNamespace(returncode=0,stdout=self.archive())), patch.object(x.prev,'attest',side_effect=attest) as a, patch.object(x.v,'save',return_value='receipt'):
      result=x.retrieve('root',d,plan,'RETRIEVE REVIEWED CI EVIDENCE'); self.assertEqual(a.call_count,2); self.assertFalse(result['release_ready']); self.assertEqual(result['record'],'receipt')
 def test_release_plan_read_only(self):
    with patch.object(x.prev,'source',return_value=(Path('/repo'),'a'*40,self.ci)), patch.object(x.meta,'draft',return_value={'name':'draft','assets':[],'url':'https://example.com'} ) as d, patch.object(x.git,'txt',return_value='') as g:
      plan=x.release_plan('/repo'); self.assertEqual(d.call_count,2); self.assertEqual(g.call_count,2); self.assertFalse(plan['release_ready']); self.assertEqual(len(plan['drafts']),2)
