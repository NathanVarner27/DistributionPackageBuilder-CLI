import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v29 as m, safety_v28 as notes, safety_v26 as pub, safety_v22 as inventory
from dbp.distribution_safety import SafetyError

class NumericRecovery(unittest.TestCase):
    def setUp(self):
        self.assets=[{'id':i+1,'name':name,'size':100,'digest':'sha256:'+str(i+1)*64} for i,name in enumerate(pub.stage.FILES)]
        self.raw={'id':m.DRAFT_ID,'draft':True,'tag_name':m.PLACEHOLDER,'target_commitish':notes.STALE_SOURCE,'name':'ProjectShell v1.2.0','body':'Approved notes','prerelease':False,'assets':self.assets}
        self.other=dict(self.raw,id=m.ACCEPTANCE_ID,tag_name='dbp-v1.2.0-acceptance-01')
    def api(self,path):
        if path=='releases?per_page=100': return [self.raw,self.other]
        if path=='releases/'+str(m.DRAFT_ID): return self.raw
        if path=='releases/'+str(m.ACCEPTANCE_ID): return self.other
        if path.endswith('/assets?per_page=100'):return self.assets
        raise AssertionError(path)
    def test_placeholder_exact_id(self):
        with patch.object(inventory.native,'verified_assets',return_value={'source_sha':notes.REVIEWED_SOURCE}),patch.object(inventory.native.life,'api',side_effect=self.api):
            with self.assertRaisesRegex(SafetyError,'missing or ambiguous'):inventory.draft_inventory('root','repair','evidence')
            r=inventory.draft_inventory('root','repair','evidence',recovery=m.RECOVERY)
            self.assertEqual(r['drafts'][pub.tag]['id'],m.DRAFT_ID)
            self.assertEqual(r['drafts']['dbp-v1.2.0-acceptance-01']['id'],m.ACCEPTANCE_ID)
    def test_tag_collision_blocks(self):
        def api(path):
            return [self.raw,self.other,dict(self.raw,id=123,tag_name=pub.tag,draft=False)] if path=='releases?per_page=100' else self.api(path)
        with patch.object(inventory.native,'verified_assets',return_value={'source_sha':notes.REVIEWED_SOURCE}),patch.object(inventory.native.life,'api',side_effect=api):
            with self.assertRaisesRegex(SafetyError,'claimed'):inventory.draft_inventory('root','repair','evidence',recovery=m.RECOVERY)
    def test_exact_id_list_race(self):
        def api(path):return dict(self.raw,body='changed') if path=='releases/'+str(m.DRAFT_ID) else self.api(path)
        with patch.object(inventory.native,'verified_assets',return_value={'source_sha':notes.REVIEWED_SOURCE}),patch.object(inventory.native.life,'api',side_effect=api):
            with self.assertRaisesRegex(SafetyError,'changed'):inventory.draft_inventory('root','repair','evidence',recovery=m.RECOVERY)
    def test_public_draft_refused(self):
        self.raw['draft']=False
        with patch.object(m.p.native.life,'api',side_effect=self.api):
            with self.assertRaises(SafetyError):m.exact_draft(m.DRAFT_ID)
    def test_asset_drift(self):
        with patch.object(m.p.native.life,'api',side_effect=self.api):
            actual=m.exact_draft(m.DRAFT_ID)
        plan={'draft_id':m.DRAFT_ID,'title':actual['title'],'notes_sha256':actual['notes_sha256'],'assets':{a['name']:{'id':a['id'],'size':a['size'],'sha256':a['digest'][7:]} for a in actual['assets']}}
        m.check_draft(actual,plan);actual['assets'][0]['id']=900
        with self.assertRaises(SafetyError):m.check_draft(actual,plan)
    def test_patch_explicit_fields(self):
        with patch.object(m.p.native.life,'api',side_effect=self.api):actual=m.exact_draft(m.DRAFT_ID)
        with patch.object(pub.stage.meta,'gh') as gh:
            m.patch_draft(actual,pub.tag,notes.REVIEWED_SOURCE,'Approved notes')
            args=gh.call_args.args[0]
            self.assertEqual(args[:4],['api','repos/'+pub.repo+'/releases/'+str(m.DRAFT_ID),'--method','PATCH'])
            self.assertIn('draft=true',args);self.assertIn('prerelease=false',args);self.assertIn('tag_name='+pub.tag,args);self.assertIn('target_commitish='+notes.REVIEWED_SOURCE,args);self.assertIn('body=Approved notes',args)
            self.assertNotIn('draft=false',args)
    def test_no_approval(self):
        with patch.object(m,'patch_draft') as write,patch.object(m,'repair_plan') as plan:
            with self.assertRaises(SafetyError):m.repair(None,[],{},'')
            write.assert_not_called();plan.assert_not_called()
    def test_repair_plan_and_execution(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t); journal=root/'journal.json';journal.write_text('{}'); self.addCleanup(lambda:None)
            with patch.object(m.p.native.life,'api',side_effect=self.api),patch.object(m.v,'state',return_value=root):
                observed=m.exact_draft(m.DRAFT_ID);other=m.exact_draft(m.ACCEPTANCE_ID)
                plan={'repository':pub.repo,'draft_id':m.DRAFT_ID,'source_sha':notes.REVIEWED_SOURCE,'tag_target':None,'title':observed['title'],'notes_sha256':observed['notes_sha256'],'canonical_readback_verified':3,'assets':{a['name']:{'id':a['id'],'size':a['size'],'sha256':a['digest'][7:]} for a in observed['assets']}}
                current={'already_applied':True,'publication_plan':plan,'proposed_notes':'Approved notes'}
                def write(observed,tag,target,body):
                    self.raw.update(tag_name=tag,target_commitish=target,body=body)
                with patch.object(notes,'notes_plan',return_value=current),patch.object(notes,'matching_journal',return_value=('oldhash',journal)),patch.object(m,'acceptance_snapshot',return_value=other),patch.object(pub,'tag_target',return_value=None),patch.object(notes,'reconcile_notes',return_value={'draft_only':True}),patch.object(m,'patch_draft',side_effect=write) as writer:
                    args=['a','b','s','p','c']; reviewed=m.repair_plan(root,args)
                    self.assertTrue(reviewed['repair_required']);self.assertFalse(m.recover(root,args)['metadata_reconciled']);writer.assert_not_called()
                    result=m.repair(root,args,reviewed,m.APPROVAL);self.assertTrue(result['metadata_reconciled']);self.assertTrue(result['draft_metadata_repaired']);writer.assert_called_once()
                    self.assertTrue(m.recover(root,args)['metadata_reconciled']);writer.assert_called_once()
    def test_journal_required(self):
        with patch.object(notes,'notes_plan',return_value={}),patch.object(notes,'matching_journal',side_effect=SafetyError('No matching prior approval journal')),patch.object(m,'patch_draft') as writer:
            with self.assertRaisesRegex(SafetyError,'approval journal'):m.repair_plan(None,[])
            writer.assert_not_called()
    def test_changed_plan_blocks(self):
        with patch.object(m,'repair_plan',return_value={'different':True}),patch.object(m,'patch_draft') as writer:
            with self.assertRaisesRegex(SafetyError,'plan changed'):m.repair(None,[],{},m.APPROVAL)
            writer.assert_not_called()
