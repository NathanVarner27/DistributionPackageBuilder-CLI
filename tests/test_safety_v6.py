import unittest,tempfile
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v6 as m
from dbp.distribution_safety import SafetyError
class V6(unittest.TestCase):
    def setUp(self):
        self.old={'description':'old','topics':['cli']}; self.new={'description':'new','topics':['cli','windows']}; self.plan={'head':'abc','metadata':[self.old,self.new]}
    def test_refusal(self):
        with patch.object(m,'gh') as gh:
            with self.assertRaises(SafetyError): m.apply('repo',self.plan,'YES')
            gh.assert_not_called()
    def test_stale(self):
        with patch.object(m,'context',return_value='changed'),patch.object(m,'gh') as gh:
            with self.assertRaises(SafetyError): m.apply('repo',self.plan,'APPLY PROJECTSHELL METADATA')
            gh.assert_not_called()
    def test_metadata(self):
        with patch.object(m,'context',return_value='abc'),patch.object(m,'snapshot',side_effect=[self.old,self.old,self.new]),patch.object(m,'gh') as gh,patch.object(m.v,'save',return_value='local'):
            r=m.apply('repo',self.plan,'APPLY PROJECTSHELL METADATA')
            gh.assert_called_once_with(['repo','edit',m.REPO,'--description=new','--add-topic','windows']); self.assertFalse(r['publication']);self.assertEqual(r['operations'][0]['status'],'verified')
    def test_drift(self):
        with patch.object(m,'context',return_value='abc'),patch.object(m,'snapshot',return_value=self.new),patch.object(m,'gh') as gh:
            with self.assertRaises(SafetyError): m.apply('repo',self.plan,'APPLY PROJECTSHELL METADATA')
            gh.assert_not_called()
    def test_public_refused(self):
        with patch.object(m,'gh',return_value='{"tagName":"v1.2.0","isDraft":false}'):
            with self.assertRaises(SafetyError): m.draft('v1.2.0')
    def test_draft_edit(self):
        old={'tagName':'v1.2.0','name':'old','body':'old','isDraft':True,'assets':[]}; new={'name':'new','body':'notes'}; actual={**old,**new}
        def run(args):
            self.assertEqual(args[:6],['release','edit','v1.2.0','--repo',m.REPO,'--title=new']); self.assertEqual(args[6],'--notes-file'); self.assertEqual(Path(args[7]).read_text(),'notes')
        with patch.object(m,'context',return_value='abc'),patch.object(m,'draft',side_effect=[old,old,actual]),patch.object(m,'gh',side_effect=run),patch.object(m.v,'save',return_value='local'):
            self.assertEqual(m.apply('repo',{'head':'abc','draft':[old,new]},'APPLY PROJECTSHELL METADATA')['operations'][0]['status'],'verified')
    def test_topics(self):
        self.assertEqual(m.topics('windows,cli,cli'),['cli','windows'])
        with self.assertRaises(SafetyError): m.topics('bad topic')
    def test_doc_preview(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t); f=root/'README.md'; f.write_text('old\n'); proposed=root/'new.md'; proposed.write_text('new\n'); d=m.docdiff(root,'README.md',proposed); self.assertIn('+new',d); self.assertEqual(f.read_text(),'old\n')
