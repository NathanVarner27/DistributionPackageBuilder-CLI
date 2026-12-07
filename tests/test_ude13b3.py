import hashlib,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v51 as m
from dbp.distribution_safety import SafetyError
class Tests(unittest.TestCase):
    def run_case(self,mode):
        data=b'abc'; sha=hashlib.sha256(data).hexdigest(); a={'id':2,'size':3,'sha256':sha}; p={'artifacts':[{'name':'a.zip','size':3,'sha256':sha}],'checksum_file':None}
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); f=root/'receipt';f.write_text('receipt'); backup=root/'ude13b2-backup-test';backup.mkdir();(backup/'2.asset').write_bytes(b'bad' if mode=='tamper' else data)
            b={'draft_id':1,'replacement_authorized':False,'remote_mutations':False,'backup_folder':backup.name,'assets':{'a.zip':a},'distribution':p,'identity':{},'missing':[],'different':[],'unexpected':[],'record':'fresh.json'}
            if mode=='different':p['artifacts'][0]['sha256']='b'*64;b['different']=['a.zip']
            current=dict(b);
            if mode=='drift':current['identity']={'title':'changed'}
            with patch.object(m.old.profiles,'private_record',return_value=(b,f)),patch.object(m.prior,'backup',return_value=current) as remote,patch.object(m.old.profiles,'exact_folder',return_value=True),patch.object(m.old.v,'save',return_value='plan'):
                if mode in ('tamper','drift'):
                    self.assertRaises(SafetyError,m.plan,'p','f',1,'receipt')
                    if mode=='tamper':remote.assert_not_called()
                else:
                    result=m.plan('p','f',1,'receipt');self.assertFalse(result['replacement_authorized']);self.assertEqual(result['status'],'replacement-plan-only' if mode=='different' else 'already-complete');self.assertEqual(len(result['changes']),int(mode=='different'))
    def test_complete(self):self.run_case('complete')
    def test_different(self):self.run_case('different')
    def test_tamper(self):self.run_case('tamper')
    def test_drift(self):self.run_case('drift')
