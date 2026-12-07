"""General draft inventory and explicitly approved empty-draft creation. Never publishes or deletes."""
import json,re,subprocess
from . import safety_v42 as gh,safety_v40 as profiles,safety_v47 as security
from .distribution_safety import SafetyError
from .core import GPBError
v=gh.v

def inspect(profile,folder):
    r,_=profiles.load_profile(profile)
    p=profiles.prepare_saved(profile,folder,['github-release'],'REVIEW SAVED DISTRIBUTION')['plan']
    repo=p['repository'];tag=p['git_tag']; rows=gh.api(repo,'releases?per_page=100')
    if not isinstance(rows,list) or len(rows)>=100:raise SafetyError('Release inventory incomplete; pagination review required')
    matches=[]
    for row in rows:
        if row.get('tag_name')!=tag:continue
        rid=row.get('id')
        if type(rid) is not int or rid<=0:raise SafetyError('Invalid release ID')
        detail=gh.api(repo,'releases/'+str(rid));assets=gh.api(repo,'releases/'+str(rid)+'/assets?per_page=100')
        if detail.get('id')!=rid or detail.get('tag_name')!=tag or not isinstance(assets,list) or len(assets)>=100:raise SafetyError('Release inventory changed or incomplete')
        expected={x['name']:x for x in p['artifacts']+([p['checksum_file']] if p['checksum_file'] else [])}
        found=[];seen=set()
        for a in assets:
            name=a.get('name');e=expected.get(name)
            if not isinstance(name,str) or name in seen:raise SafetyError('Ambiguous asset inventory')
            seen.add(name)
            status='unexpected' if e is None else ('exact-metadata-match' if a.get('size')==e['size'] and a.get('digest')=='sha256:'+e['sha256'] and a.get('state')=='uploaded' else 'different')
            found.append({'name':name,'id':a.get('id'),'status':status})
        matches.append({'id':rid,'draft':detail.get('draft'),'target_commitish':detail.get('target_commitish'),'assets':found,'missing':sorted(set(expected)-seen)})
    target=gh.tag_target(r['source_folder'],tag)
    return {'distribution':p,'matches':matches,'tag_target':target,'creation_allowed':not matches and target is None,'public_mutations':False,'execution_authorized':False}

def create(profile,folder,title,notes,approval):
    if approval!='CREATE EMPTY REVIEWED DRAFT':raise SafetyError('Explicit draft creation approval required')
    for value in (title,notes):gh.prior.m.paths.clean_text(value)
    if not title.strip() or not notes.strip() or len(title)>200:raise SafetyError('Title and notes required')
    before=inspect(profile,folder);p=before['distribution']
    if not before['creation_allowed']:raise SafetyError('Existing release or tag; no duplicate creation')
    sec=security.expanded_scan(profile,folder,'RUN EXPANDED SECURITY EXAMINATION')
    if not sec['scanner_execution_clean'] or sec['binding']!=security.sec.binding(p):raise SafetyError('Fresh security examination failed')
    if inspect(profile,folder)!=before:raise SafetyError('Remote or source state changed')
    checkpoint=v.save('du05ude13-draft-create-approved',{'distribution':p,'security_receipt':sec['record'],'title':title,'notes_sha256':__import__('hashlib').sha256(notes.encode()).hexdigest(),'publication_authorized':False})
    row=gh.api(p['repository'],'releases',('--method','POST','-f','tag_name='+p['git_tag'],'-f','target_commitish='+p['source_sha'],'-f','name='+title,'-f','body='+notes,'-F','draft=true','-F','prerelease=false'))
    rid=row.get('id');ident=gh.identity(p,row,rid)
    if ident['title']!=title or ident['notes_sha256']!=__import__('hashlib').sha256(notes.encode()).hexdigest():raise SafetyError('Draft response mismatch; inspect remote; do not retry')
    after=inspect(profile,folder)
    if after['tag_target'] is not None or len(after['matches'])!=1 or after['matches'][0]['id']!=rid or after['matches'][0]['draft'] is not True or after['matches'][0]['assets']:raise SafetyError('Draft readback mismatch; inspect remote; do not retry')
    out={'draft_id':rid,'checkpoint':checkpoint,'draft_created':True,'public_mutations':False,'remote_mutations':True,'publication_authorized':False}
    out['record']=v.save('du05ude13-draft-created',out);return out

def menu(active):
    while True:
        print('\nUDE13 | General GitHub draft management\n1. Inspect matching releases and asset inventory (read-only)\n2. Create empty reviewed draft (remote mutation; no publication)\n3. Verify draft asset bytes (read-only)\n4. Upload missing assets only (no replacement or publication)\n5. Back up exact draft assets (read-only remote)\n6. Reconcile interrupted upload (read-only)\n7. Review replacement plan against verified backup (read-only)\n8. Execute one reviewed replacement (retains original; no publication)\n9. Inspect replacement checkpoint (read-only)\n10. Roll back replacement (retains new asset; no publication)\n0. Return',flush=True)
        try:
            n=input('Number: ').strip()
            if n=='0':return
            if not active:raise SafetyError('Select active profile first')
            if n=='1':out=inspect(*active)
            elif n=='2':out=create(*active,input('Draft title: '),input('Draft notes (single line): '),input('Type CREATE EMPTY REVIEWED DRAFT: ').strip())
            elif n in ('3','4'):
                from . import safety_v49 as assets
                rid=int(input('Exact draft ID: '))
                out=assets.review(*active,rid) if n=='3' else assets.upload(*active,rid,input('Type UPLOAD MISSING DRAFT ASSETS '+str(rid)+': ').strip())
            elif n in ('5','6'):
                from . import safety_v50 as recovery
                rid=int(input('Exact draft ID: '))
                out=recovery.backup(*active,rid,input('Type BACK UP DRAFT '+str(rid)+': ').strip()) if n=='5' else recovery.reconcile(*active,rid,input('Upload approved checkpoint filename: ').strip())
            elif n=='7':
                from . import safety_v51 as replacement
                out=replacement.plan(*active,int(input('Exact draft ID: ')),input('Backup receipt filename: ').strip())
            elif n in ('8','9','10'):
                from . import safety_v52 as executor
                from .distribution_safety import digest
                rid=int(input('Exact draft ID: '))
                receipt=input('Replacement plan receipt filename: ' if n=='8' else 'Replacement checkpoint filename: ').strip()
                if n=='8':
                    plan,f=executor.old.profiles.private_record(receipt,'du05ude13b3-replacement-plan-')
                    print(json.dumps({'status':plan['status'],'changes':plan['changes'],'plan_sha256':digest(f)},indent=2))
                    name=input('Exact changed asset name (NONE if already complete): ').strip()
                    phrase='REPLACE DRAFT ASSET '+str(rid)+' '+name+' '+digest(f)
                    out=executor.execute(*active,rid,receipt,name,input('Type '+phrase+': ').strip())
                elif n=='9':out=executor.recover(*active,rid,receipt)
                else:
                    _,f=executor.old.profiles.private_record(receipt,'du05ude13b4-approved-')
                    phrase='ROLL BACK DRAFT '+str(rid)+' '+digest(f)
                    out=executor.recover(*active,rid,receipt,input('Type '+phrase+': ').strip())
            else:continue
            print(json.dumps(out,indent=2),flush=True)
        except (EOFError,KeyboardInterrupt):return
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked: '+str(e),flush=True)
