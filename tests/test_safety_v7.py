import os, subprocess, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v7 as s, safety_v6 as m
from dbp.distribution_safety import SafetyError

class V7(unittest.TestCase):
    def test_unicode_body(self):
        self.assertEqual(m.normalized_body('é — 日本語\r\n'), 'é — 日本語')
        self.assertNotEqual(m.normalized_body('abc  \n'),m.normalized_body('abc\n'))
    def test_unicode_gh(self):
        with patch.object(m.v,'run',return_value=subprocess.CompletedProcess([],0,'{"name":"— 日本語"}'.encode('utf8'),b'')):
            self.assertIn('— 日本語',m.gh(['release','view']))
    def test_draft_normalized(self):
        old={'tagName':'v1.2.0','name':'old','body':'old','isDraft':True,'assets':[{'id':'1','name':'a','digest':'d','size':4,'downloadCount':1}]}
        new={'name':'—','body':'é\n'}; actual={**old,**new,'body':'é\r\n','assets':[{**old['assets'][0],'downloadCount':2}]}
        with patch.object(m,'context',return_value='abc'),patch.object(m,'draft',side_effect=[old,old,actual]),patch.object(m,'gh'),patch.object(m.v,'save',return_value='local'):
            self.assertEqual(m.apply('repo',{'head':'abc','draft':[old,new]},'APPLY PROJECTSHELL METADATA')['operations'][0]['status'],'verified')
    def test_direct_notes(self):
        with patch('builtins.input',side_effect=['3','Title —','日本語','END NOTES']): self.assertEqual(m.read_notes('old'),'Title —\n日本語\n')
    def test_refusals(self):
        with patch.object(s,'git') as g:
            with self.assertRaises(SafetyError): s.commit('repo',{},'NO')
            with self.assertRaises(SafetyError): s.push('repo',{},'NO')
            g.assert_not_called()
    def test_local_commit(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)/'repo';root.mkdir()
            def g(*args): return subprocess.check_output(['git','-C',str(root),*args],stderr=subprocess.DEVNULL).decode().strip()
            g('init','-b','main');g('config','user.name','Fixture');g('config','user.email','fixture@example.invalid')
            (root/'README.md').write_bytes(b'old\n');(root/'CHANGELOG.md').write_bytes(b'log\n');g('add','.');g('commit','-m','initial');head=g('rev-parse','HEAD')
            scans={'tools':{n:{'exit':0} for n in ('gitleaks','trivy','syft','MpCmdRun')}}
            with patch.object(s,'root_check',return_value=(root,head)),patch.object(s.v,'scanners',return_value=scans),patch.object(s.v,'save',return_value='fixture'):
                plan=s.proposal(root,{'README.md':'New — 日本語'},'Docs — update')
                result=s.commit(root,plan,'COMMIT REVIEWED DOCUMENTATION')
                self.assertEqual(g('rev-parse','HEAD'),head);self.assertEqual(g('status','--porcelain'),'');self.assertEqual((root/'README.md').read_bytes(),b'old\n');self.assertEqual(g('show',result['commit']+':README.md'),'New — 日本語');self.assertEqual(g('show',result['commit']+':CHANGELOG.md'),'log');self.assertEqual(g('show','-s','--format=%s',result['commit']),'Docs — update')
                self.assertEqual(s.push_preview(root,result['branch'])['commit'],result['commit'])
    def test_stale_commit(self):
        with patch.object(s,'root_check',return_value=(Path('/tmp'),'changed')):
            with self.assertRaises(SafetyError): s.commit('/tmp',{'head':'old'},'COMMIT REVIEWED DOCUMENTATION')
    def test_push_drift(self):
        with patch.object(s.v,'root_path',return_value=Path('/tmp')),patch.object(s,'push_preview',return_value={'branch':'x','commit':'new'}),patch.object(s,'git') as g:
            with self.assertRaises(SafetyError): s.push('/tmp',{'branch':'x','commit':'old'},'PUSH REVIEW BRANCH')
            g.assert_not_called()
