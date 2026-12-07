"""Read-only publication recovery and explicit checkpoint restart. Never publishes."""
import json,re,tempfile
from pathlib import Path
from . import safety_v44 as prior
from .distribution_safety import SafetyError,digest
from .core import GPBError
import subprocess
profiles=prior.profiles; github=prior.github; ghcr=prior.ghcr; v=prior.v

def restart(receipt,approval,draft_id=None):
    if approval!='RESTART REVIEWED PREPARATION':raise SafetyError('Explicit restart approval required')
    prefix='du05ude6-batch-progress-' if receipt.startswith('du05ude6-batch-progress-') else 'du05ude6-batch-'
    r,f=profiles.private_record(receipt,prefix)
    if r.get('public_mutations') is not False or r.get('execution_authorized') is not False:raise SafetyError('Not a preparation checkpoint')
    before=digest(f)
    # A restart deliberately regenerates every plan, including previously completed steps.
    out=prior.batch(r['profile'],r['folder'],r['selected'],'PREPARE SELECTED DESTINATIONS',draft_id)
    if digest(f)!=before:raise SafetyError('Original checkpoint changed during restart')
    return {'original_checkpoint':receipt,'original_sha256':before,'new_batch':out,'reused_authorization':False,'public_mutations':False}

def bound_plan(profile,folder,checkpoint,destination):
    prefix={'github-release':'du05ude4-github-approved-','ghcr':'du05ude3-ghcr-approved-'}[destination]
    c,f=profiles.private_record(checkpoint,prefix);p=c['plan']
    if c.get('status')!=('approved-before-publication' if destination=='github-release' else 'approved-before-upload') or c['authorization']['plan_sha256']!=ghcr.fp(p):raise SafetyError('Checkpoint plan identity mismatch')
    current=profiles.prepare_saved(profile,folder,[destination],'REVIEW SAVED DISTRIBUTION')['plan']
    if current!=p['distribution']:raise SafetyError('Checkpoint distribution differs from verified profile')
    target=current['repository']+'@'+current['git_tag'] if destination=='github-release' else ghcr.reference(current)
    if p['target']!=target:raise SafetyError('Checkpoint target mismatch')
    return c,p,digest(f)

def github_recovery(profile,folder,checkpoint,approval):
    if approval!='INSPECT GITHUB RECOVERY':raise SafetyError('Explicit read-only inspection approval required')
    c,p,h=bound_plan(profile,folder,checkpoint,'github-release');r,_=profiles.load_profile(profile)
    d=p['distribution'];repo=d['repository'];rid=p['draft_id'];path='releases/'+str(rid)
    if type(rid) is not int or rid<=0:raise SafetyError('Invalid draft ID')
    observed=github.api(repo,path)
    if observed.get('draft') is True:
        if github.identity(d,observed,rid)!={k:p[k] for k in ('title','notes_sha256')} or github.inventory(d,github.api(repo,path+'/assets?per_page=100'))!=p['assets']:raise SafetyError('Draft differs from checkpoint')
        github.readback(repo,p['assets'])
        if github.tag_target(r['source_folder'],d['git_tag']) not in (None,d['source_sha']):raise SafetyError('Tag conflict')
        status={'status':'still-draft','publication_verified':False,'next':'Obtain fresh independent review before any new publication attempt'}
    elif observed.get('draft') is False:
        status={'status':'published-readback-verified','publication_verified':True,**github.verify_public(r['source_folder'],p)}
    else:raise SafetyError('Ambiguous release state')
    out={'checkpoint':checkpoint,'checkpoint_sha256':h,**status,'execution_authorized':False,'public_mutations':False,'historical_authorization_revalidated':False}
    out['record']=v.save('du05ude7-github-recovery',out);return out

def ghcr_recovery(profile,folder,checkpoint,upload,approval):
    if approval!='INSPECT GHCR RECOVERY':raise SafetyError('Explicit read-only inspection approval required')
    c,p,h=bound_plan(profile,folder,checkpoint,'ghcr');u,f=profiles.private_record(upload,'du05ude3-ghcr-uploaded-')
    if u['checkpoint']!=checkpoint or u['reference']!=p['target'] or not re.fullmatch(r'sha256:[a-f0-9]{64}',u['digest']):raise SafetyError('Upload receipt mismatch')
    expected=ghcr.hashes(p)
    if c['hashes']!=expected:raise SafetyError('Checkpoint hashes differ')
    desc='Attested Windows file distribution; not a runnable container; '+('signed installers' if all(p['signatures'].values()) else 'includes unsigned installer(s)')
    if c['description']!=desc:raise SafetyError('Checkpoint description mismatch')
    cmd=ghcr.auth.ghcr_command;gh=v.resolve('gh');oras=v.resolve('oras')
    actor=cmd(gh,['api','user','--method','GET'])
    if actor.returncode:raise SafetyError('GitHub identity unavailable')
    name=json.loads(actor.stdout).get('login','')
    if name.lower()!=p['distribution']['repository'].split('/')[0].lower():raise SafetyError('Repository owner authentication required')
    with tempfile.TemporaryDirectory(prefix='dbp-recovery-') as td:
        base=Path(td);pulled=base/'pulled';pulled.mkdir();opts=['--registry-config',str(base/'auth.json')]
        token=cmd(gh,['auth','token','--hostname','github.com'])
        if token.returncode or not token.stdout.strip():raise SafetyError('GitHub authentication unavailable')
        login=cmd(oras,['login','ghcr.io',*opts,'-u',name,'--password-stdin'],input=token.stdout.strip()+'\n',timeout=45);del token
        if login.returncode:raise SafetyError('Registry login failed')
        ghcr.verify_registry(cmd,oras,opts,p,expected,u['digest'],desc,pulled)
    out={'checkpoint':checkpoint,'checkpoint_sha256':h,'upload':upload,'reference':p['target'],'digest':u['digest'],'authenticated_remote_readback_verified':True,'public_visibility_verified':False,'files_verified':len(expected),'execution_authorized':False,'public_mutations':False,'historical_authorization_revalidated':False}
    out['record']=v.save('du05ude7-ghcr-recovery',out);return out

def menu(active):
    while True:
        print('\nUDE7 | checkpoint recovery (read-only remote operations)\n1. Restart previous batch with fresh checks\n2. Inspect GitHub publication checkpoint\n3. Verify recorded GHCR upload\n0. Return',flush=True)
        try:
            n=input('Number: ').strip()
            if n=='0':return
            if n=='1':
                receipt=input('Batch receipt: ').strip();draft=input('Existing draft ID (blank if not selected): ').strip();out=restart(receipt,input('Type RESTART REVIEWED PREPARATION: ').strip(),int(draft) if draft else None)
            elif n in ('2','3'):
                if active is None:raise SafetyError('Select active profile in unified menu first')
                checkpoint=input('Approved checkpoint receipt: ').strip()
                if n=='2':out=github_recovery(*active,checkpoint,input('Type INSPECT GITHUB RECOVERY: ').strip())
                else:out=ghcr_recovery(*active,checkpoint,input('Uploaded receipt: ').strip(),input('Type INSPECT GHCR RECOVERY: ').strip())
            else:print('Invalid selection');continue
            print(json.dumps(out,indent=2),flush=True)
        except (EOFError,KeyboardInterrupt):return
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked: '+(str(e) if isinstance(e,SafetyError) else type(e).__name__),flush=True)
