import hashlib,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v50 as m
from dbp.distribution_safety import SafetyError
class Tests(unittest.TestCase):
    def test_approval(self):
        with patch.object(m.old.prior,'inspect') as q:
            self.assertRaises(SafetyError,m.backup,'p','f',1,'NO');q.assert_not_called()
    def test_backup(self):
        data=b'old';h=hashlib.sha256(data).hexdigest();p={'repository':'o/r','source_sha':'a'*40,'artifacts':[{'name':'a.zip','size':3,'sha256':'b'*64}],'checksum_file':None};s={'distribution':p,'matches':[{'id':1,'assets':[{'name':'a.zip','id':2}]}],'tag_target':None};rows=[{'name':'a.zip','id':2,'size':3,'digest':'sha256:'+h,'state':'uploaded'}]
        with tempfile.TemporaryDirectory() as td,patch.object(m.storage,'state',return_value=Path(td)),patch.object(m.old.v,'root_path',side_effect=lambda x:x),patch.object(m.old.prior,'inspect',return_value=s),patch.object(m.old.gh,'identity',return_value={}),patch.object(m.old.gh,'api',side_effect=lambda repo,path,*args: data if path=='releases/assets/2' else rows if 'per_page' in path else {}),patch.object(m.old.v,'save',return_value='receipt'):
            r=m.backup('p','f',1,'BACK UP DRAFT 1');self.assertEqual(r['different'],['a.zip']);self.assertEqual((Path(td)/r['backup_folder']/'2.asset').read_bytes(),data);self.assertFalse(r['replacement_authorized'])
    def test_reconcile(self):
        a={'distribution':{},'draft_id':1,'identity':{},'tag_target':None,'assets':{'a':{'id':2}},'missing':[]};b=dict(a,assets={},missing=['a'])
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/'receipt';f.write_text('test')
            with patch.object(m.old.profiles,'private_record',return_value=({'snapshot':b,'publication_authorized':False},f)),patch.object(m.old,'snapshot',return_value=a),patch.object(m.old.v,'save',return_value='receipt'):
                self.assertEqual(m.reconcile('p','f',1,'receipt')['status'],'complete');b['missing']=[];self.assertRaises(SafetyError,m.reconcile,'p','f',1,'receipt')
