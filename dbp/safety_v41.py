"""Generic independent GHCR execution candidate. Signed review and fresh evidence required."""
import hashlib,json,re,shutil,tempfile,subprocess
from pathlib import Path
from datetime import datetime,timezone
from . import safety_v40 as profiles,safety_v37 as auth
from .distribution_safety import SafetyError,digest
from .core import GPBError
from .windows_ghcr import _read_digest
m=profiles.m; v=m.v; fp=auth.pub.fingerprint
CONTROLS=auth.pub.CONTROLS
ARTIFACT_TYPE='application/vnd.dbp.windows-distribution.v1'

def reference(p):
    repo=p['repository'].lower(); tag=p['version']
    if any(not re.fullmatch('[a-z0-9][a-z0-9._-]{0,79}',x) or x.endswith('.') for x in repo.split('/')) or not re.fullmatch('[a-z0-9][a-z0-9._-]{0,79}',tag) or tag=='latest':raise SafetyError('Unsupported versioned registry target')
    return 'ghcr.io/'+repo+':'+tag

def prepare(profile,folder,approval):
    if approval!='REVIEW INDEPENDENT GHCR PLAN':raise SafetyError('Explicit preparation approval required')
    r,p=profiles.load_profile(profile)
    if not p['checksum_file'] or not all(x['name'].lower().endswith(('.zip','.exe')) for x in p['artifacts']) or not any(x['name'].lower().endswith('.exe') for x in p['artifacts']):raise SafetyError('GHCR candidate requires verified checksum and ZIP/EXE-only inventory including EXE')
    out=profiles.prepare_saved(profile,folder,['ghcr'],'REVIEW SAVED DISTRIBUTION');p=out['plan']
    signatures={}
    for row in p['artifacts']:
        if row['name'].lower().endswith('.exe'):
            sig=v.signature(Path(folder)/row['name'])
            if sig['sha256']!=row['sha256']:raise SafetyError('Installer changed during signature examination')
            signatures[row['name']]=sig['signature_verified'] is True
    if not profiles.exact_folder(folder,p):raise SafetyError('Artifact inventory changed')
    plan={'distribution':p,'target':reference(p),'signatures':signatures,'runtime_sha256':auth.runtime_identity(),'artifact_type':ARTIFACT_TYPE,'visibility_change_authorized':False,'registry_tag_atomic_create_guaranteed':False}
    return plan

def template(plan):
    r={'schema':'dbp-independent-ghcr-review-v2','plan_sha256':fp(plan),'target':plan['target'],'runtime_sha256':plan['runtime_sha256'],'issued_utc':'','expires_utc':'','reviewer':'','controls':{k:{'accepted':False,'evidence':''} for k in CONTROLS},'binary_review_completed':False,'scanner_freshness_and_coverage_reviewed':False,'destination_adapter_reviewed':False,'shared_execution_gate_reviewed':False,'unsigned_disclosure_reviewed':False,'non_atomic_tag_creation_reviewed':False,'unsigned_policy':'require-signed'}
    for k in auth.REPORTS:r[k]={'sha256':'','methodology':'','filename':k+'.pdf'}
    return r

def validate(plan,r,now=None):
    if r.get('schema')!='dbp-independent-ghcr-review-v2' or r.get('plan_sha256')!=fp(plan) or r.get('target')!=plan['target'] or r.get('runtime_sha256')!=auth.runtime_identity() or r.get('runtime_sha256')!=plan['runtime_sha256']:raise SafetyError('Review not bound to exact plan and runtime')
    if not isinstance(r.get('reviewer'),str) or not r['reviewer'].strip():raise SafetyError('Reviewer required')
    controls=r.get('controls',{})
    if set(controls)!=set(CONTROLS):raise SafetyError('Exact S01–S13 review required')
    for k in CONTROLS:
        row=controls[k]
        if row.get('accepted') is not True or not isinstance(row.get('evidence'),str) or len(row['evidence'].strip())<20:raise SafetyError('Outstanding control '+k)
        m.paths.clean_text(row['evidence'])
    for k in ('binary_review_completed','scanner_freshness_and_coverage_reviewed','destination_adapter_reviewed','shared_execution_gate_reviewed','non_atomic_tag_creation_reviewed'):
        if r.get(k) is not True:raise SafetyError('Outstanding review '+k)
    if not all(plan['signatures'].values()) and (r.get('unsigned_policy')!='allow-unsigned-ghcr' or r.get('unsigned_disclosure_reviewed') is not True):raise SafetyError('Unsigned GHCR package needs explicit reviewed disclosure')
    now=now or datetime.now(timezone.utc)
    a=datetime.fromisoformat(r['issued_utc']);b=datetime.fromisoformat(r['expires_utc'])
    if a.tzinfo is None or b.tzinfo is None or not a<=now<b or (b-a).total_seconds()>86400:raise SafetyError('Invalid review validity window')
    for k in auth.REPORTS:
        x=r.get(k,{})
        if not re.fullmatch('[a-f0-9]{64}',x.get('sha256','')) or not isinstance(x.get('methodology'),str) or len(x['methodology'].strip())<40:raise SafetyError('Missing evidence '+k)
        m.paths.clean_text(x['methodology'])
    return True

def authorize(plan,paths,pinned):
    r,h,key=auth.verified_report(*paths,pinned);validate(plan,r);attachments=auth.attachment_hashes(paths[0],r)
    return {'plan_sha256':fp(plan),'report_sha256':h,'reviewer_key_fingerprint':key,'evidence_hashes':attachments,'target':plan['target'],'authenticated_declarations':True}

def hashes(plan):
    p=plan['distribution'];return {x['name']:x['sha256'] for x in [*p['artifacts'],p['checksum_file']]}

def stage(plan,folder,dst):
    if not profiles.exact_folder(folder,plan['distribution']):raise SafetyError('Artifact inventory changed')
    expected=hashes(plan)
    for n,h in expected.items():
        with m.paths.regular(Path(folder)/n).open('rb') as a,(dst/n).open('xb') as b:shutil.copyfileobj(a,b)
        if digest(dst/n)!=h:raise SafetyError('Stage bytes changed')
    if v.inventory(dst)!=expected or not profiles.exact_folder(folder,plan['distribution']):raise SafetyError('Stage inventory mismatch')
    return expected

def absent(result):
    msg=(result.stderr or '').lower()
    if result.returncode==0:raise SafetyError('Registry tag exists; no overwrite')
    if any(x in msg for x in ('unauthorized','denied','forbidden')) or not any(x in msg for x in ('manifest unknown','name unknown')):raise SafetyError('Registry absence ambiguous; no upload')

def publish(profile,folder,paths,pinned,approval,expected_plan,expected_auth):
    ref=expected_plan['target']
    if approval!='PUBLISH '+ref:raise SafetyError('Exact destination approval required')
    plan=prepare(profile,folder,'REVIEW INDEPENDENT GHCR PLAN');review=authorize(plan,paths,pinned)
    if plan!=expected_plan or review!=expected_auth:raise SafetyError('Plan or signed review changed')
    gh=v.resolve('gh');oras=v.resolve('oras');cmd=auth.ghcr_command
    actor=cmd(gh,['api','user','--method','GET'])
    if actor.returncode:raise SafetyError('GitHub identity unavailable')
    actor=json.loads(actor.stdout).get('login','')
    if actor.lower()!=plan['distribution']['repository'].split('/')[0].lower():raise SafetyError('Authenticated repository owner required')
    with tempfile.TemporaryDirectory(prefix='dbp-independent-ghcr-') as td:
        base=Path(td);st=base/'stage';st.mkdir();pulled=base/'pulled';pulled.mkdir();opts=['--registry-config',str(base/'auth.json')]
        expected=stage(plan,folder,st)
        token=cmd(gh,['auth','token','--hostname','github.com'])
        if token.returncode or not token.stdout.strip():raise SafetyError('GitHub authentication unavailable')
        login=cmd(oras,['login','ghcr.io',*opts,'-u',actor,'--password-stdin'],input=token.stdout.strip()+'\n',timeout=45);del token
        if login.returncode:raise SafetyError('Registry login failed')
        absent(cmd(oras,['resolve',ref,*opts],timeout=45))
        if prepare(profile,folder,'REVIEW INDEPENDENT GHCR PLAN')!=plan or authorize(plan,paths,pinned)!=review or v.inventory(st)!=expected:raise SafetyError('Plan, review or stage changed')
        absent(cmd(oras,['resolve',ref,*opts],timeout=45))
        p=plan['distribution'];desc='Attested Windows file distribution; not a runnable container; '+('signed installers' if all(plan['signatures'].values()) else 'includes unsigned installer(s)')
        from .safety_v47 import publication_gate
        security=publication_gate(profile,folder,plan)
        if prepare(profile,folder,'REVIEW INDEPENDENT GHCR PLAN')!=plan or authorize(plan,paths,pinned)!=review:raise SafetyError('Plan or review changed after security scan')
        if v.inventory(st)!=expected:raise SafetyError('Stage changed after security scan')
        absent(cmd(oras,['resolve',ref,*opts],timeout=45))
        checkpoint=v.save('du05ude3-ghcr-approved',{'plan':plan,'authorization':review,'hashes':expected,'status':'approved-before-upload','description':desc,'security_receipt':Path(security['record']).name})
        media=[n+':'+('application/zip' if n.lower().endswith('.zip') else 'text/plain' if n.endswith('.txt') else 'application/octet-stream') for n in sorted(expected)]
        with auth.prior.activity('Upload independently reviewed OCI distribution'):
            h=_read_digest(cmd(oras,['push',ref,'--artifact-type',ARTIFACT_TYPE,'--annotation','org.opencontainers.image.source=https://github.com/'+p['repository'],'--annotation','org.opencontainers.image.revision='+p['source_sha'],'--annotation','org.opencontainers.image.description='+desc,*media,'--format','json',*opts,'--no-tty'],cwd=st,timeout=240))
        upload=v.save('du05ude3-ghcr-uploaded',{'reference':ref,'digest':h,'checkpoint':Path(checkpoint).name,'readback_verified':False})
        with auth.prior.activity('Verify exact registry digest and files'):
            verify_registry(cmd,oras,opts,plan,expected,h,desc,pulled)
        out={'reference':ref,'digest':h,'files_verified':len(expected),'authenticated_remote_readback_verified':True,'public_visibility_verified':False,'checkpoint':Path(checkpoint).name,'upload':Path(upload).name}
        out['record']=v.save('du05ude3-ghcr-verified',out);return out

def verify_registry(cmd,oras,opts,plan,expected,h,desc,pulled):
    ref=plan['target'];p=plan['distribution'];immutable=ref.rsplit(':',1)[0]+'@'+h
    def lookup():
        r=cmd(oras,['resolve',ref,*opts],timeout=45)
        if r.returncode or r.stdout.strip()!=h:raise SafetyError('Registry tag mismatch; do not republish')
    lookup();r=cmd(oras,['pull',immutable,'-o',str(pulled),*opts],timeout=180)
    if r.returncode or v.inventory(pulled)!=expected:raise SafetyError('Registry file readback mismatch; do not republish')
    r=cmd(oras,['manifest','fetch',immutable,*opts],timeout=45)
    if r.returncode:raise SafetyError('Registry manifest unavailable')
    manifest=json.loads(r.stdout);a=manifest.get('annotations',{})
    if manifest.get('artifactType')!=ARTIFACT_TYPE or a.get('org.opencontainers.image.source')!='https://github.com/'+p['repository'] or a.get('org.opencontainers.image.revision')!=p['source_sha'] or a.get('org.opencontainers.image.description')!=desc:raise SafetyError('Registry manifest identity mismatch')
    lookup()

def choose():
    name=input('Profile receipt: ').strip();r,p=profiles.load_profile(name);matches=profiles.discover(r['search_folder'],p)['matches']
    for i,f in enumerate(matches,1):print(f'{i}. {f}')
    n=input('Matching folder number: ').strip()
    if not n.isdigit() or not 1<=int(n)<=len(matches):raise SafetyError('Invalid matching folder')
    return name,matches[int(n)-1]

def menu():
    while True:
        print('\nDBP UDE3 | independent GHCR execution candidate\n1. Prepare independent GHCR plan and blank signed-review template\n2. Execute independently reviewed GHCR distribution\n3. Previous UDE2 lifecycle\n0. Return',flush=True)
        try:
            n=input('Number: ').strip()
            if n=='0':return
            if n=='3':profiles.menu();continue
            if n not in ('1','2'):continue
            name,folder=choose();plan=prepare(name,folder,input('Type REVIEW INDEPENDENT GHCR PLAN: ').strip())
            print(json.dumps(plan,indent=2),flush=True)
            if n=='1':
                record=v.save('du05ude3-ghcr-plan',plan);path=v.save('du05ude3-ghcr-review-template',template(plan));out={'plan_sha256':fp(plan),'plan_record':record,'template':path,'release_ready':False,'execution_authorized':False,'public_mutations':False}
            else:
                paths=tuple(input(s).strip().strip('"') for s in ('Signed review JSON: ','Detached signature: ','Reviewer public key: '));pinned=input('Independently obtained reviewer fingerprint: ').strip();review=authorize(plan,paths,pinned)
                print(json.dumps(review,indent=2),flush=True);out=publish(name,folder,paths,pinned,input('Type PUBLISH '+plan['target']+': ').strip(),plan,review)
            print(json.dumps(out,indent=2),flush=True)
        except (KeyboardInterrupt,EOFError):return
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked: '+(str(e) if isinstance(e,SafetyError) else type(e).__name__+'; inspect checkpoint before retry'),flush=True)
