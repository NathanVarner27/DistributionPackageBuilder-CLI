import unittest
from unittest.mock import patch
from dbp import safety_v26 as m
from dbp.distribution_safety import SafetyError
class Publication(unittest.TestCase):
    def plan(self):return {'source_sha':'a'*40,'signature_verified':False}
    def accepted(self):
        r=m.acceptance_template(self.plan());r.update(binary_review_completed=True,scanner_freshness_and_coverage_reviewed=True,notes_reviewed=True,reviewer='Independent reviewer',unsigned_policy='allow-unsigned-github-release')
        for x in r['controls'].values():x.update(accepted=True,evidence='Reviewed documented evidence for this control')
        return r
    def test_blank_blocked(self):
        with self.assertRaises(SafetyError):m.validate_acceptance(self.plan(),m.acceptance_template(self.plan()))
    def test_complete_review(self):self.assertTrue(m.validate_acceptance(self.plan(),self.accepted()))
    def test_drift(self):
        with self.assertRaises(SafetyError):m.validate_acceptance(dict(self.plan(),source_sha='b'*40),self.accepted())
    def test_unsigned_blocked(self):
        r=self.accepted();r['unsigned_policy']='require-signed'
        with self.assertRaises(SafetyError):m.validate_acceptance(self.plan(),r)
    def test_binary_review(self):
        r=self.accepted();r['binary_review_completed']=False
        with self.assertRaises(SafetyError):m.validate_acceptance(self.plan(),r)
    def test_no_approval_no_write(self):
        with patch.object(m.stage.meta,'gh') as gh:
            with self.assertRaises(SafetyError):m.publish(None,[],None,'')
            gh.assert_not_called()
    def test_missing_control(self):
        r=self.accepted();del r['controls']['S13']
        with self.assertRaises(SafetyError):m.validate_acceptance(self.plan(),r)
    def test_publication_exact_draft_and_commit(self):
        from pathlib import Path
        import tempfile,json
        plan=dict(self.plan(),draft_id=457723590)
        r=self.accepted();r['plan_sha256']=m.fingerprint(plan)
        with tempfile.TemporaryDirectory() as t:
            f=Path(t)/'review.json';f.write_text(json.dumps(r))
            with patch('dbp.distribution_safety.require_release_gate',return_value=None),patch.object(m,'preview',return_value=plan),patch.object(m.v,'save',return_value='receipt'),patch.object(m,'tag_target',return_value=plan['source_sha']),patch.object(m,'verify_public',return_value={'public_readback_verified':3}),patch.object(m.stage.meta,'gh') as gh:
                out=m.publish(None,[],str(f),'PUBLISH REVIEWED PROJECTSHELL V1.2.0')
                self.assertTrue(out['published']);gh.assert_called_once_with(['api','repos/'+m.repo+'/releases/457723590','--method','PATCH','-F','draft=false','-f','tag_name='+m.tag,'-f','target_commitish='+plan['source_sha']])
    def test_plan_drift_no_mutation(self):
        from pathlib import Path
        import tempfile,json
        plan=dict(self.plan(),draft_id=457723590);r=self.accepted();r['plan_sha256']=m.fingerprint(plan)
        with tempfile.TemporaryDirectory() as t:
            f=Path(t)/'review.json';f.write_text(json.dumps(r))
            with patch('dbp.distribution_safety.require_release_gate',return_value=None),patch.object(m,'preview',side_effect=[plan,dict(plan,tag_target='b'*40)]),patch.object(m.v,'save',return_value='receipt'),patch.object(m.stage.meta,'gh') as gh:
                with self.assertRaises(SafetyError):m.publish(None,[],str(f),'PUBLISH REVIEWED PROJECTSHELL V1.2.0')
                gh.assert_not_called()
    def test_tag_query(self):
        from types import SimpleNamespace
        out=('a'*40+'\trefs/tags/'+m.tag+'\n'+'b'*40+'\trefs/tags/'+m.tag+'^{}\n').encode()
        with patch.object(m.v,'run',return_value=SimpleNamespace(returncode=0,stdout=out)):
            self.assertEqual(m.tag_target('.'),'b'*40)
