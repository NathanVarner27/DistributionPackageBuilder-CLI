"""Read-only distribution integration and registry recovery; no new publication routes."""
import hashlib,json,re,tempfile,subprocess,urllib.request,urllib.error
from pathlib import Path
from . import safety_v37 as execution
from .distribution_safety import SafetyError
from .core import GPBError
old=execution.old
pub=execution.pub

def recovery_plan(r,u):
    plan=r['plan']; auth=r['authorization']; ref=execution.ghcr_ref(plan)
    if (r.get('status')!='approved-before-publication' or auth.get('destination')!='ghcr' or auth.get('target')!=ref or r.get('reference')!=ref or auth.get('plan_sha256')!=pub.fingerprint(plan) or plan['repository']!=pub.repo or plan['tag']!=pub.tag):raise SafetyError('Wrong GHCR approval checkpoint')
    hashes={n:x['sha256'] for n,x in plan['assets'].items()}
    if len(hashes)!=3 or hashes!=r.get('hashes') or any(not re.fullmatch('[a-f0-9]{64}',h) for h in hashes.values()):raise SafetyError('Recovery asset inventory mismatch')
    if u.get('reference')!=ref or not re.fullmatch('sha256:[a-f0-9]{64}',u.get('digest','')):raise SafetyError('Wrong upload checkpoint')
    return plan,ref,hashes,u['digest']

def recover_ghcr(approval,uploaded):
    r=old.discovery.p.receipts.receipt(approval,'du05execution-ghcr-approved')
    u=old.discovery.p.receipts.receipt(uploaded,'du05execution-ghcr-uploaded')
    if u.get('checkpoint')!=Path(approval).name:raise SafetyError('Upload checkpoint does not match approval')
    plan,ref,hashes,h=recovery_plan(r,u)
    gh=old.v.resolve('gh');oras=old.v.resolve('oras');cmd=execution.ghcr_command
    actor=json.loads(pub.stage.meta.gh(['api','user','--method','GET'])).get('login','')
    if actor.lower()!=plan['repository'].split('/')[0].lower():raise SafetyError('Expected repository owner')
    token=cmd(gh,['auth','token','--hostname','github.com'])
    if token.returncode or not token.stdout.strip():raise SafetyError('Authentication unavailable')
    with tempfile.TemporaryDirectory(prefix='dbp-ghcr-readback-') as td:
        base=Path(td);out=base/'pull';out.mkdir();credentials=base/'auth.json';opts=['--registry-config',str(credentials)]
        result=cmd(oras,['login','ghcr.io',*opts,'-u',actor,'--password-stdin'],input=token.stdout.strip()+'\n',timeout=45);del token
        if result.returncode:raise SafetyError('Registry login failed')
        immutable=ref.rsplit(':',1)[0]+'@'+h
        with execution.prior.activity('Read-only GHCR recovery'):
            lookup=cmd(oras,['resolve',ref,*opts],timeout=45)
            if lookup.returncode or lookup.stdout.strip()!=h:raise SafetyError('Registry tag no longer matches approved upload digest')
            result=cmd(oras,['pull',immutable,'-o',str(out),*opts],timeout=180)
            if result.returncode or old.v.inventory(out)!=hashes:raise SafetyError('Registry file readback mismatch')
            result=cmd(oras,['manifest','fetch',immutable,*opts],timeout=45)
            if result.returncode:raise SafetyError('Manifest readback failed')
            m=json.loads(result.stdout);a=m.get('annotations',{})
            description='Windows file distribution, not a runnable container; ZIP and EXE attested; MSIX excluded; installer '+('signed' if plan['signature_verified'] else 'unsigned')
            if m.get('artifactType')!='application/vnd.dbp.windows-distribution.v1' or a.get('org.opencontainers.image.source')!='https://github.com/'+plan['repository'] or a.get('org.opencontainers.image.revision')!=plan['source_sha'] or a.get('org.opencontainers.image.description')!=description:raise SafetyError('Manifest identity mismatch')
            lookup=cmd(oras,['resolve',ref,*opts],timeout=45)
            if lookup.returncode or lookup.stdout.strip()!=h:raise SafetyError('Registry tag changed during recovery')
    result={'reference':ref,'digest':h,'files_verified':len(hashes),'authenticated_remote_readback_verified':True,'public_visibility_verified':False,'public_mutations':False,'scope':'Read-only recovery from matching local checkpoints; receipt authenticity not certified'}
    result['record']=old.v.save('du05integration-ghcr-recovery',result);return result

def identifier_path(identifier):
    parts=identifier.split('.')
    if len(parts)<2 or len(identifier)>128 or any(not re.fullmatch('[A-Za-z0-9][A-Za-z0-9-]*',p) for p in parts):raise SafetyError('Invalid package identifier')
    return 'manifests/'+parts[0][0].lower()+'/'+ '/'.join(parts)

def winget_lookup(identifier,opener=urllib.request.urlopen):
    path=identifier_path(identifier);url='https://api.github.com/repos/microsoft/winget-pkgs/contents/'+path+'?ref=master'
    req=urllib.request.Request(url,headers={'User-Agent':'DBP-identifier-review','Accept':'application/vnd.github+json'})
    try:
        with opener(req,timeout=30) as r:
            if not r.geturl().startswith('https://api.github.com/'):raise SafetyError('Unexpected identifier lookup redirect')
            data=r.read(1024*1024+1)
        if len(data)>1024*1024:raise SafetyError('Identifier response too large')
        rows=json.loads(data)
        if not isinstance(rows,list) or not rows or any(not isinstance(x,dict) or not str(x.get('path','')).startswith(path+'/') for x in rows):raise SafetyError('Unexpected identifier response')
        status='exact-path-present'
    except urllib.error.HTTPError as e:
        if e.code!=404:raise SafetyError('Identifier lookup unavailable') from None
        status='exact-path-not-found'
    return {'identifier':identifier,'path':path,'status':status,'identifier_uniqueness_verified':False,'submission_authorized':False,'public_mutations':False,'scope':'Exact case-sensitive repository path only; pending PRs, alternate casing and ownership not certified'}

def menu():
    while True:
        print('\nDBP integration | read-only recovery and destination checks\n1. Check WinGet identifier exact repository path\n2. Recover GHCR remote readback from approved and upload checkpoints\n3. Previous execution lifecycle\n0. Return',flush=True)
        try:
            n=input('Number: ').strip()
            if n=='0':return
            if n=='3':execution.menu();continue
            if n=='1':out=winget_lookup(input('Package identifier [NathanVarner.ProjectShell]: ').strip() or 'NathanVarner.ProjectShell')
            elif n=='2':out=recover_ghcr(input('Approved GHCR checkpoint: ').strip().strip('"'),input('GHCR upload checkpoint: ').strip().strip('"'))
            else:continue
            print(json.dumps(out,indent=2),flush=True)
        except (KeyboardInterrupt,EOFError):return
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked: '+type(e).__name__,flush=True)
