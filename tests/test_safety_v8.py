import json, os, unittest
from unittest.mock import patch
from dbp import safety_v8 as s
from dbp.distribution_safety import SafetyError

PLAN={'branch':'dbp-docs-725731c48d-791c4f82','commit':'c'*40,'base':s.BASE,'workflow_paths':['.github/workflows/'+x for x in s.INVENTORY]}
def run(name, **kw):
    return dict(databaseId=123,workflowName=name,status='completed',conclusion='success',headSha=PLAN['commit'],event='push',createdAt='2026-11-26T10:00:00Z',url='https://github.com/example',**{}) | kw

def pr(**kw):
    return dict(number=3,state='open',draft=True,html_url='https://github.com/NathanVarner27/ProjectShell/pull/3',head={'ref':PLAN['branch'],'sha':PLAN['commit'],'repo':{'full_name':s.m.REPO}},base={'ref':'main','sha':PLAN['base'],'repo':{'full_name':s.m.REPO}})|kw

class V8(unittest.TestCase):
    def test_pager_only(self):
        with patch.dict(os.environ,{'GIT_PAGER':'cat'},clear=True):
            s.check_env();self.assertNotIn('GIT_PAGER',os.environ)
    def test_sensitive_env(self):
        with patch.dict(os.environ,{'GIT_DIR':'secret'},clear=True):
            with self.assertRaisesRegex(SafetyError,'GIT_DIR'): s.check_env()
    def test_remote_branch(self):
        with patch.object(s,'check_env'),patch.object(s.s,'push_preview',return_value=PLAN),patch.object(s.s,'txt',return_value='wrong'):
            with self.assertRaises(SafetyError):s.reviewed('repo',PLAN['branch'])
    def test_workflow_drift(self):
        with patch.object(s,'check_env'),patch.object(s.s,'push_preview',return_value=PLAN|{'workflow_paths':[]}):
            with self.assertRaises(SafetyError):s.reviewed('repo',PLAN['branch'])
    def test_ci_success(self):
        with patch.object(s.m,'gh',side_effect=[json.dumps([run(name)]) for name in s.WORKFLOWS.values()]):
            self.assertTrue(s.ci(PLAN)['passed'])
    def test_missing_ci(self):
        with patch.object(s.m,'gh',return_value='[]'):self.assertFalse(s.ci(PLAN)['passed'])
    def test_latest_failed_ci(self):
        with patch.object(s.m,'gh',side_effect=[json.dumps([run(name),run(name,databaseId=124,conclusion='failure')]) for name in s.WORKFLOWS.values()]):self.assertFalse(s.ci(PLAN)['passed'])
    def test_wrong_sha_ci(self):
        with patch.object(s.m,'gh',return_value=json.dumps([run(next(iter(s.WORKFLOWS.values())),headSha='wrong')])):
            with self.assertRaises(SafetyError):s.ci(PLAN)
    def test_pr_drift(self):
        row=pr();row['base']['sha']='wrong'
        with self.assertRaises(SafetyError):s.pr_identity(row,PLAN)
    def test_pr_duplicate(self):
        with patch.object(s.m,'gh',return_value=json.dumps([pr(),pr()])):
            with self.assertRaises(SafetyError):s.pull_requests(PLAN)
    def test_no_approval(self):
        with patch.object(s.m,'gh') as gh:
            with self.assertRaises(SafetyError):s.create('repo',{},'NO')
            gh.assert_not_called()
    def test_no_ci_no_write(self):
        plan={'source':PLAN,'ci':{'passed':False},'existing_pr':None}
        with patch.object(s,'preview',return_value=plan),patch.object(s.m,'gh') as gh:
            with self.assertRaises(SafetyError):s.create('repo',plan,'CREATE REVIEWED DRAFT PR')
            gh.assert_not_called()
    def test_create_verified(self):
        plan={'source':PLAN,'ci':{'passed':True},'existing_pr':None,'title':'Title','body':'Notes'}
        identity=s.pr_identity(pr(),PLAN)
        with patch.object(s,'preview',return_value=plan),patch.object(s,'reviewed',return_value=PLAN),patch.object(s,'pull_requests',side_effect=[None,identity]),patch.object(s.v,'save',return_value='fixture'),patch.object(s.m,'gh',return_value=json.dumps(pr())) as gh:
            self.assertEqual(s.create('repo',plan,'CREATE REVIEWED DRAFT PR')['status'],'verified')
            self.assertIn('draft=true',gh.call_args.args[0])
    def test_pr_existing(self):
        plan={'source':PLAN,'ci':{'passed':True},'existing_pr':s.pr_identity(pr(),PLAN)}
        with patch.object(s,'preview',return_value=plan),patch.object(s.m,'gh') as gh:
            with self.assertRaises(SafetyError):s.create('repo',plan,'CREATE REVIEWED DRAFT PR')
            gh.assert_not_called()
