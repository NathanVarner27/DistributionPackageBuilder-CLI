"""No network or provider credentials. Exercise real coordinator action boundaries."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch, Mock
from zipfile import ZipFile
import hashlib
import json
import unittest

from dbp import everywhere_live as m, release_everywhere as planner
from dbp.distribution_center import CenterError

SRC='owner/project'
COMMIT='a'*40

class LiveTest(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(TemporaryDirectory()))
        self.file=self.root/'release.zip';self.file.write_bytes(b'tested exact artifact')
        self.profile={'meta':{'name':'Test','version':'2.0.0'},'channels':{'github':{'id':SRC,'version':'v2.0.0'}},'artifacts':[]}
        self.attach('github',self.file)

    def attach(self,key,path):
        self.profile['artifacts'].append({'channel':key,'name':path.name,'path':str(path),'checked':True,
                                           'sha256':hashlib.sha256(path.read_bytes()).hexdigest()})

    def start(self,mode='publish',prior=()):
        self.path=self.root/m.FILE
        rows=planner.plan(self.profile,list(prior),mode)
        return m.start(self.path,self.profile,list(prior),mode,rows,SRC,COMMIT)

    def absent(self,*_args):return 404,b''

    def test_local_queue_not_rehearsal_and_tamper_refused(self):
        s=self.start()
        self.assertEqual(m.read(self.path)['schema'],m.SCHEMA)
        m.validate(s,self.profile)
        self.file.write_bytes(b'changed')
        with self.assertRaises(CenterError):m.validate(s,self.profile)

    def test_existing_pending_and_missing_owner_gate_block(self):
        s=self.start()
        with patch.object(m,'_trusted_exe') as tool:
            with self.assertRaises(CenterError):m.execute(s,self.path,'github',self.profile,[],approve='EXECUTE github owner/project v2.0.0',get=self.absent)
            tool.assert_not_called()
        self.profile['channels']['github']['private']='Awaiting approval'
        with patch.object(m,'_trusted_exe') as tool:
            with self.assertRaises(CenterError):m.execute(s,self.path,'github',self.profile,[],approve='EXECUTE github owner/project v2.0.0',owner_absent=True,get=self.absent)
            tool.assert_not_called()

    def signed_tag_fixture(self, notes='Reviewed release — exact notes\n'):
        return {'tag':'v2.0.0','object':{'type':'commit','sha':COMMIT},
                'message':notes+'-----BEGIN SSH SIGNATURE-----\nsynthetic\n',
                'verification':{'verified':True,
                    'payload':'object '+COMMIT+'\ntype commit\ntag v2.0.0\n'
                              'tagger Test <test@example.invalid> 1 +0000\n\n'+notes}}

    def test_tag_notes_fail_closed_for_missing_mismatched_or_unsafe_payload(self):
        row={'version':'v2.0.0'}
        good=self.signed_tag_fixture()
        self.assertEqual(m._verified_tag_notes(good,row,COMMIT),'Reviewed release — exact notes\n')
        for payload in (None, '', good['verification']['payload'].replace(COMMIT,'b'*40),
                        good['verification']['payload'].replace('tag v2.0.0','tag v1.0.0'),
                        good['verification']['payload']+'\x00', good['verification']['payload']+'x'*17000):
            tag=self.signed_tag_fixture()
            tag['verification']['payload']=payload
            with self.subTest(payload_size=len(payload or '')), self.assertRaises(CenterError):
                m._verified_tag_notes(tag,row,COMMIT)
        bad=self.signed_tag_fixture();bad['verification']['verified']=False
        with self.assertRaises(CenterError):m._verified_tag_notes(bad,row,COMMIT)

    def test_missing_verified_tag_payload_blocks_before_provider_write(self):
        s=self.start()
        tag=self.signed_tag_fixture();tag['verification'].pop('payload')
        with patch.object(m,'_trusted_exe',return_value='gh'),patch.object(m,'_source_attestation'),patch.object(m,'_tag_auth',return_value=tag),patch.object(m,'_find_release',return_value=None),patch.object(m,'_command') as command:
            with self.assertRaisesRegex(CenterError,'payload missing'):
                m.execute(s,self.path,'github',self.profile,[],approve='EXECUTE github owner/project v2.0.0',owner_absent=True,get=self.absent)
            command.assert_not_called()
        self.assertEqual(m.read(self.path)['progress']['github']['state'],'NOT_FOUND')

    def test_real_command_bound_to_exact_approval_and_draft_then_publish(self):
        s=self.start()
        approve='EXECUTE github owner/project v2.0.0'
        with patch.object(m,'_trusted_exe',return_value='gh'), patch.object(m,'_source_attestation') as gate, patch.object(m,'_tag_auth',return_value=self.signed_tag_fixture()), patch.object(m,'_find_release',return_value=None), patch.object(m,'_command',return_value=SimpleNamespace(returncode=0)) as command:
            with self.assertRaises(CenterError):m.execute(s,self.path,'github',self.profile,[],approve='WRONG',owner_absent=True,get=self.absent)
            command.assert_not_called();gate.assert_not_called()
            def call(args,**_kw):
                self.assertEqual(m.read(self.path)['progress']['github']['state'],'ACTION_STARTED')
                self.assertEqual(args[:4],['gh','release','create','v2.0.0'])
                self.assertIn('--draft',args)
                self.assertIn('--verify-tag',args)
                # GitHub CLI 2.104.0 explicitly rejects --notes-from-tag with --repo.
                self.assertIn('--repo',args)
                self.assertNotIn('--notes-from-tag',args)
                notes_path=Path(args[args.index('--notes-file')+1])
                self.assertEqual(notes_path.read_bytes(),'Reviewed release — exact notes\n'.encode('utf-8'))
                self.assertEqual(len(args[4:args.index('--repo')]),1)
                self.assertEqual(Path(args[4]).name,self.file.name)
                self.assertNotIn(str(notes_path),args[4:args.index('--repo')])
                return SimpleNamespace(returncode=0)
            command.side_effect=call
            m.execute(s,self.path,'github',self.profile,[],approve=approve,owner_absent=True,get=self.absent)
            self.assertEqual(m.read(self.path)['progress']['github']['state'],'DRAFT_CREATED')
        draft={'tag_name':'v2.0.0','draft':True,'assets':[{'name':self.file.name,'digest':'sha256:'+hashlib.sha256(self.file.read_bytes()).hexdigest(),'size':self.file.stat().st_size}]}
        with patch.object(m,'_trusted_exe',return_value='gh'), patch.object(m,'_source_attestation'),patch.object(m,'_tag_auth'),patch.object(m,'_find_release',return_value=draft),patch.object(m,'_command',return_value=SimpleNamespace(returncode=0)) as command:
            m.execute(s,self.path,'github',self.profile,[],approve=approve,owner_absent=True,get=self.absent)
            self.assertEqual(command.call_args.args[0],['gh','release','edit','v2.0.0','--repo',SRC,'--draft=false'])
            self.assertEqual(s['progress']['github']['state'],'COMMAND_ACCEPTED')
            command.reset_mock()
            with self.assertRaises(CenterError):m.execute(s,self.path,'github',self.profile,[],approve=approve,owner_absent=True,get=self.absent)
            command.assert_not_called()

    def test_failed_provider_attempt_never_auto_repeated(self):
        s=self.start()
        with patch.object(m,'_trusted_exe',return_value='gh'),patch.object(m,'_source_attestation'),patch.object(m,'_tag_auth',return_value=self.signed_tag_fixture()),patch.object(m,'_find_release',return_value=None),patch.object(m,'_command',return_value=SimpleNamespace(returncode=1)) as command:
            with self.assertRaises(CenterError):m.execute(s,self.path,'github',self.profile,[],approve='EXECUTE github owner/project v2.0.0',owner_absent=True,get=self.absent)
            self.assertEqual(m.read(self.path)['progress']['github']['state'],'CHECK_REQUIRED')
            command.reset_mock()
            with self.assertRaises(CenterError):m.execute(s,self.path,'github',self.profile,[],approve='EXECUTE github owner/project v2.0.0',owner_absent=True,get=self.absent)
            command.assert_not_called()

    def test_exact_public_github_assets_and_signed_tag_metadata(self):
        s=self.start()
        def get(url,*_):
            if '/releases/tags/' in url:d={'tag_name':'v2.0.0','draft':False,'prerelease':False,'assets':[{'name':self.file.name,'digest':'sha256:'+hashlib.sha256(self.file.read_bytes()).hexdigest(),'size':self.file.stat().st_size}]}
            elif '/git/ref/tags/' in url:d={'object':{'type':'tag','sha':'b'*40}}
            else:d={'tag':'v2.0.0','object':{'type':'commit','sha':COMMIT},'verification':{'verified':True}}
            return 200,json.dumps(d).encode()
        obs=m.check(s,'github',get);self.assertEqual(obs['status'],'Public listing confirmed')
        self.assertEqual(s['progress']['github']['state'],'PUBLIC_HASH_MATCH')

    def test_winget_manual_receipt_is_not_public_approval(self):
        self.profile['channels']={'winget':{'id':'Example.App','version':'2.0.0'}}
        self.profile['artifacts']=[];self.attach('winget',self.file)
        s=self.start()
        with self.assertRaises(CenterError):m.submitted(s,self.path,'winget','https://evil.example/123','RECORD SUBMISSION winget 2.0.0')
        self.assertEqual(s['progress']['winget']['state'],'NOT_STARTED')
        m.submitted(s,self.path,'winget','https://github.com/microsoft/winget-pkgs/pull/123','RECORD SUBMISSION winget 2.0.0')
        self.assertEqual(s['progress']['winget']['state'],'SUBMISSION_REPORTED')
        self.assertEqual(s['progress']['winget']['review'],'123')
        m.check(s,'winget',self.absent)
        self.assertEqual(s['progress']['winget']['state'],'SUBMISSION_REPORTED')

    def test_store_exact_version_not_old_listing(self):
        row={'id':'9NP5FTG4996Z','version':'2.0.0.0'}
        d={'Products':[{'ProductId':row['id'],'DisplaySkuAvailabilities':[{'Sku':{'Properties':{'Packages':[{'PackageFullName':'Example_1.0.0.0_x64__abc','Architectures':['x64']}]}}}]}]}
        get=lambda *_:(200,json.dumps(d).encode())
        self.assertEqual(m.store_check(row,get).status,'Exact version not found')
        d['Products'][0]['DisplaySkuAvailabilities'][0]['Sku']['Properties']['Packages'][0]['PackageFullName']='Example_2.0.0.0_x64__abc'
        self.assertEqual(m.store_check(row,get).status,'Public listing confirmed')

    def test_standalone_actual_copy(self):
        self.profile['channels']={'file':{}}
        self.profile['artifacts']=[];self.attach('file',self.file)
        s=self.start()
        dest=m.deliver_local(s,self.path,self.profile,self.root,'DELIVER LOCAL FILES 2.0.0')
        self.assertEqual((dest/self.file.name).read_bytes(),self.file.read_bytes())
        self.assertEqual(s['progress']['file']['state'],'LOCAL_DELIVERED')

    def test_menu_dispatches_live_not_rehearsal(self):
        with patch.object(planner,'choose',side_effect=['publish','live',None]), patch.object(m,'menu') as live:
            planner.menu(self.profile,[])
            live.assert_called_once()

    def test_missing_attestation_never_enters_provider_command(self):
        s=self.start()
        with patch.object(m,'_trusted_exe',return_value='gh'), patch.object(m,'_source_attestation',side_effect=CenterError('attestation blocked')), patch.object(m,'_command') as command:
            with self.assertRaises(CenterError):m.execute(s,self.path,'github',self.profile,[],approve='EXECUTE github owner/project v2.0.0',owner_absent=True,get=self.absent)
            command.assert_not_called()
        self.assertEqual(s['progress']['github']['state'],'NOT_FOUND')

    def test_actual_chocolatey_command_uses_pinned_package_and_official_source(self):
        self.profile['channels']={'choco':{'id':'example','version':'2.0.0'}}
        self.profile['artifacts']=[]
        f=self.root/'example.2.0.0.nupkg'
        with ZipFile(f,'w') as z:z.writestr('test.nuspec','<package><metadata><id>example</id><version>2.0.0</version></metadata></package>')
        self.attach('choco',f);s=self.start()
        def call(args,**kw):
            self.assertEqual(args[0:2],['choco','push'])
            self.assertEqual(args[-1],'https://push.chocolatey.org/')
            self.assertEqual(Path(args[2]).read_bytes(),f.read_bytes())
            self.assertEqual(m.read(self.path)['progress']['choco']['state'],'ACTION_STARTED')
            return SimpleNamespace(returncode=0)
        with patch.object(m,'_trusted_exe',side_effect=lambda x:x),patch.object(m,'_source_attestation'),patch.object(m,'_command',side_effect=call):
            m.execute(s,self.path,'choco',self.profile,[],approve='EXECUTE choco example 2.0.0',owner_absent=True,get=self.absent)
        self.assertEqual(s['progress']['choco']['state'],'COMMAND_ACCEPTED')

    def test_scoop_and_ghcr_exact_metadata_mismatch_is_not_verified(self):
        raw=b'{"version":"2.0.0"}'
        self.file.write_bytes(raw)
        f={'name':'test.json','sha256':hashlib.sha256(raw).hexdigest(),'size':len(raw),'path':str(self.file)}
        row={'key':'scoop','id':'owner/bucket','version':'2.0.0','options':{'package':'test'},'files':[f]}
        self.assertTrue(m.public_payload_match(row,lambda *_:(200,raw)))
        self.assertFalse(m.public_payload_match(row,lambda *_:(200,b'{"version":"2.0.0","fake":1}')))
        row={'key':'ghcr','id':'owner/app','version':'2.0.0','files':[f],'options':{}}
        def get(url,*_):
            if 'token?' in url:return 200,b'{"token":"synthetic"}'
            return 200,json.dumps({'schemaVersion':2,'layers':[{'digest':'sha256:'+f['sha256'],'size':f['size'],'annotations':{'org.opencontainers.image.title':f['name']}}]}).encode()
        self.assertTrue(m.public_payload_match(row,get))

    def workflow_fixture(self):
        import base64
        self.profile['channels']={'ghcr':{'id':'owner/project','version':'2.0.0'}}
        self.profile['artifacts']=[];self.attach('ghcr',self.file)
        state=self.start();raw=b'name: Reviewed workflow\non: workflow_dispatch\n'
        digest=hashlib.sha256(raw).hexdigest();commit='c'*40
        workflow='publish-ghcr.yml'
        def api(_gh,path):
            if path=='repos/'+SRC:return {'full_name':SRC,'visibility':'public','default_branch':'main','permissions':{'push':True}}
            if path=='user':return {'login':'owner'}
            if '/git/ref/heads/main' in path:return {'object':{'type':'commit','sha':commit}}
            if '/commits/' in path:return {'sha':commit,'commit':{'verification':{'verified':True}}}
            if '/contents/' in path:return {'type':'file','encoding':'base64','content':base64.b64encode(raw).decode()}
            if '/actions/workflows/' in path:return {'path':'.github/workflows/'+workflow,'state':'active'}
            raise AssertionError(path)
        # verify() treats provider 404 as exact tag absent.
        kw=dict(workflow=workflow,commit=commit,workflow_sha256=digest,
                approve='DISPATCH ghcr.io/owner/project:2.0.0 '+digest,owner_absent=True,get=self.absent)
        return state,kw,api

    def test_owner_workflow_dispatch_is_actual_and_checkpointed(self):
        state,kw,api=self.workflow_fixture()
        def command(args,**_):
            if args[1]=='api':
                return SimpleNamespace(returncode=0,stdout=json.dumps([[{'metadata':{'container':{'tags':['1.0.0']}}}]]))
            self.assertEqual(m.read(self.path)['progress']['ghcr']['state'],'ACTION_STARTED')
            self.assertEqual(args,['gh','workflow','run','publish-ghcr.yml','--repo',SRC,'--ref','main',
                                   '-f','approval=UPLOAD ghcr.io/owner/project:2.0.0','-f','owner_inventory=existing-package'])
            return SimpleNamespace(returncode=0)
        with patch.object(m,'_trusted_exe',return_value='gh'),patch.object(m,'_api',side_effect=api),patch.object(m,'_source_attestation'),patch.object(m,'_command',side_effect=command) as cmd:
            m.dispatch_ghcr_workflow(state,self.path,self.profile,[],**kw)
            self.assertEqual(cmd.call_count,2)
            progress=m.read(self.path)['progress']['ghcr']
            self.assertEqual(progress['state'],'COMMAND_ACCEPTED')
            self.assertEqual(progress['workflow_sha256'],kw['workflow_sha256'])
            cmd.reset_mock()
            with self.assertRaises(CenterError):m.dispatch_ghcr_workflow(state,self.path,self.profile,[],**kw)
            cmd.assert_not_called()

    def test_workflow_run_tracking_is_not_publication(self):
        state,kw,api=self.workflow_fixture()
        inventory=SimpleNamespace(returncode=0,stdout=json.dumps([[{'metadata':{'container':{'tags':['1.0.0']}}}]]))
        queued=SimpleNamespace(returncode=0,stdout='https://github.com/owner/project/actions/runs/1234\n')
        with patch.object(m,'_trusted_exe',return_value='gh'),patch.object(m,'_api',side_effect=api),patch.object(m,'_source_attestation'),patch.object(m,'_command',side_effect=[inventory,queued]):
            m.dispatch_ghcr_workflow(state,self.path,self.profile,[],**kw)
        p=m.read(self.path)['progress']['ghcr'];self.assertEqual(p['workflow_run_id'],'1234')
        run={'id':1234,'head_sha':kw['commit'],'head_branch':'main','event':'workflow_dispatch',
             'repository':{'full_name':SRC},'path':'.github/workflows/publish-ghcr.yml','status':'completed','conclusion':'success'}
        with patch.object(m,'_trusted_exe',return_value='gh'),patch.object(m,'_api',return_value=run):
            self.assertEqual(m.verify_workflow_run(state,self.path,self.profile),('completed','success'))
            self.assertEqual(state['progress']['ghcr']['state'],'COMMAND_ACCEPTED')
            with self.assertRaises(CenterError):m.verify_workflow_run(state,self.path,self.profile,'1235')
            run['head_sha']='d'*40
            with self.assertRaises(CenterError):m.verify_workflow_run(state,self.path,self.profile)
            run['head_sha']=kw['commit'];run['conclusion']='failure'
            m.verify_workflow_run(state,self.path,self.profile)
            self.assertEqual(state['progress']['ghcr']['state'],'CHECK_REQUIRED')

    def test_workflow_digest_and_existing_registry_tag_fail_closed(self):
        state,kw,api=self.workflow_fixture()
        wrong=dict(kw,workflow_sha256='0'*64,approve='DISPATCH ghcr.io/owner/project:2.0.0 '+'0'*64)
        with patch.object(m,'_trusted_exe',return_value='gh'),patch.object(m,'_api',side_effect=api),patch.object(m,'_source_attestation') as gate,patch.object(m,'_command') as command:
            with self.assertRaisesRegex(CenterError,'differs'):m.dispatch_ghcr_workflow(state,self.path,self.profile,[],**wrong)
            gate.assert_not_called();command.assert_not_called()
            command.return_value=SimpleNamespace(returncode=0,stdout=json.dumps([[{'metadata':{'container':{'tags':['2.0.0']}}}]]))
            with self.assertRaisesRegex(CenterError,'fresh version'):m.dispatch_ghcr_workflow(state,self.path,self.profile,[],**kw)
            gate.assert_not_called();self.assertEqual(command.call_count,1)

    def test_dispatch_ambiguous_result_blocks_repeat(self):
        state,kw,api=self.workflow_fixture()
        inventory=SimpleNamespace(returncode=0,stdout=json.dumps([[{'metadata':{'container':{'tags':['1.0.0']}}}]]))
        with patch.object(m,'_trusted_exe',return_value='gh'),patch.object(m,'_api',side_effect=api),patch.object(m,'_source_attestation'),patch.object(m,'_command',side_effect=[inventory,CenterError('timeout')]) as cmd:
            with self.assertRaises(CenterError):m.dispatch_ghcr_workflow(state,self.path,self.profile,[],**kw)
            self.assertEqual(m.read(self.path)['progress']['ghcr']['state'],'CHECK_REQUIRED')
            cmd.reset_mock()
            with self.assertRaises(CenterError):m.dispatch_ghcr_workflow(state,self.path,self.profile,[],**kw)
            cmd.assert_not_called()

    def test_separate_chocolatey_recipe_provenance_requires_exact_approval(self):
        self.profile['channels']={'choco':{'id':'example','version':'2.0.0'}}
        self.profile['artifacts']=[];f=self.root/'example.2.0.0.nupkg'
        with ZipFile(f,'w') as z:z.writestr('test.nuspec','<package><metadata><id>example</id><version>2.0.0</version></metadata></package>')
        self.attach('choco',f);s=self.start();commit='c'*40;workflow='package-review.yml'
        with patch.object(m,'_trusted_exe',side_effect=lambda x:x),patch.object(m,'_source_attestation') as gate,patch.object(m,'_command',return_value=SimpleNamespace(returncode=0)) as command:
            with self.assertRaises(CenterError):m.execute(s,self.path,'choco',self.profile,[],approve='EXECUTE choco example 2.0.0',owner_absent=True,get=self.absent,build_commit=commit,signer_workflow=workflow)
            gate.assert_not_called();command.assert_not_called()
            def dispatch(args,**kwargs):
                p=m.read(self.path)['progress']['choco']
                self.assertEqual((p['state'],p['build_commit'],p['signer_workflow']),('ACTION_STARTED',commit,workflow))
                return SimpleNamespace(returncode=0)
            command.side_effect=dispatch
            m.execute(s,self.path,'choco',self.profile,[],approve='EXECUTE choco example 2.0.0 FROM '+commit+' '+workflow,owner_absent=True,get=self.absent,build_commit=commit,signer_workflow=workflow)
            self.assertEqual(gate.call_args.kwargs,{'build_commit':commit,'signer_workflow':workflow})
            self.assertEqual(s['plan']['source_commit'],COMMIT)

    def test_choco_package_mismatch(self):
        p=self.root/'fake.nupkg'
        with ZipFile(p,'w') as z:z.writestr('test.nuspec','<package><metadata><id>example</id><version>2.0.0</version></metadata></package>')
        m._nuspec(p,{'id':'example','version':'2.0.0'})
        with self.assertRaises(CenterError):m._nuspec(p,{'id':'example','version':'3.0.0'})

if __name__=='__main__':unittest.main()
