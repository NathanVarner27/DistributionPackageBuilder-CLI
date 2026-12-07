"""Scoped GitHub Release and GHCR execution candidates. Legacy routes stay locked."""
import base64, hashlib, json, re, shutil, subprocess, tempfile, os
from datetime import datetime, timezone
from pathlib import Path
from . import safety_v36 as prior
from .distribution_safety import SafetyError, digest
from .core import GPBError
old=prior.old
pub=old.pub
PHRASE='PUBLISH REVIEWED PROJECTSHELL V1.2.0'
NAMESPACE='dbp-release-review-v1'
REPORTS=('binary_report','scanner_provenance_and_coverage','missing_dependency_test','receipt_access_and_history','execution_acceptance')
DESTINATIONS=('github-release','ghcr')

def signer_tool():
    exe=shutil.which('ssh-keygen')
    if exe:return str(Path(exe).resolve())
    if os.name=='nt':
        candidates=[Path(os.environ.get('SystemRoot','C:/Windows'))/'System32/OpenSSH/ssh-keygen.exe']
        try:candidates.append(Path(old.v.resolve('git')).parent.parent/'usr/bin/ssh-keygen.exe')
        except SafetyError:pass
        for x in candidates:
            if x.is_file():return str(x.resolve())
    return None

def ghcr_ref(plan):
    return 'ghcr.io/'+plan['repository'].lower()+':'+plan['tag'].removeprefix('v')

def target(plan,destination):
    if destination=='github-release':return plan['repository']+'@'+plan['tag']
    if destination=='ghcr':return ghcr_ref(plan)
    raise SafetyError('Unsupported execution destination')

def bounded(path,limit):
    f=old.paths.regular(path)
    if f.stat().st_size>limit:raise SafetyError('Review input exceeds limit')
    with f.open('rb') as stream:data=stream.read(limit+1)
    if len(data)>limit:raise SafetyError('Review input exceeds limit')
    return data

def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise SafetyError('Duplicate JSON key')
        out[k]=v
    return out

def verified_report(report,signature,key,pinned):
    data=bounded(report,2*1024*1024);sig=bounded(signature,65536);raw=bounded(key,16384)
    try:
        fields=raw.decode('ascii').strip().split()
        if len(fields)<2 or fields[0]!='ssh-ed25519':raise ValueError()
        blob=base64.b64decode(fields[1],validate=True)
        fp='SHA256:'+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    except (ValueError,UnicodeError):raise SafetyError('Expected Ed25519 public key') from None
    if fp!=pinned:raise SafetyError('Reviewer key does not match independently obtained fingerprint')
    exe=signer_tool()
    if not exe:raise SafetyError('OpenSSH ssh-keygen required; review dependency through Catalogue')
    with tempfile.TemporaryDirectory(prefix='dbp-review-') as d:
        allow=Path(d)/'allowed';signed=Path(d)/'signature'
        allow.write_text('independent-reviewer '+fields[0]+' '+fields[1]+'\n',encoding='ascii');signed.write_bytes(sig)
        r=subprocess.run([exe,'-Y','verify','-f',str(allow),'-I','independent-reviewer','-n',NAMESPACE,'-s',str(signed)],input=data,capture_output=True,timeout=30)
        if r.returncode:raise SafetyError('Independent report signature verification failed')
    row=json.loads(data.decode('utf-8'),object_pairs_hook=unique)
    return row,hashlib.sha256(data).hexdigest(),fp

def runtime_identity():
    return pub.fingerprint(old.v.inventory(Path(__file__).resolve().parent,skip={'__pycache__'}))

def validate(plan,row,now=None,destination='github-release'):
    if destination not in DESTINATIONS or row.get('schema')!='dbp-independent-release-review-v1' or row.get('destination')!=destination or row.get('target')!=target(plan,destination):raise SafetyError('Wrong report schema or destination')
    if not plan['signature_verified']:
        policy='allow-unsigned-github-release' if destination=='github-release' else 'allow-unsigned-ghcr'
        if row.get('unsigned_policy')!=policy or row.get('unsigned_disclosure_reviewed') is not True:raise SafetyError('Unsigned distribution policy and disclosure require separate review')
    # The legacy validator provides exact-plan and S01–S13 validation, with a GitHub-specific policy name.
    checked=dict(row,unsigned_policy='allow-unsigned-github-release') if destination=='ghcr' and not plan['signature_verified'] else row
    pub.validate_acceptance(plan,checked)
    if row.get('assets')!=plan['assets']:raise SafetyError('Signed report asset inventory mismatch')
    if row.get('dbp_runtime_sha256')!=runtime_identity():raise SafetyError('Reviewed DBP runtime differs from current runtime')
    now=now or datetime.now(timezone.utc)
    issued=datetime.fromisoformat(row['issued_utc']);expires=datetime.fromisoformat(row['expires_utc'])
    if issued.tzinfo is None or expires.tzinfo is None or not issued<=now<expires or (expires-issued).total_seconds()>86400:raise SafetyError('Report expired or outside maximum 24-hour review window')
    if row.get('destination_adapter_reviewed') is not True or row.get('shared_execution_gate_reviewed') is not True:raise SafetyError('Execution adapter review outstanding')
    # The authenticated reviewer must address the full scope; signatures authenticate declarations, not their truth.
    for name in REPORTS:
        item=row.get(name,{})
        if not isinstance(item,dict) or not re.fullmatch('[0-9a-f]{64}',item.get('sha256','')) or not isinstance(item.get('methodology'),str) or len(item['methodology'].strip())<40:raise SafetyError('Missing review reference: '+name)
        pub.p.paths.clean_text(item['methodology'])
    return True

def template(plan,destination='github-release'):
    r=pub.acceptance_template(plan)
    r.update(schema='dbp-independent-release-review-v1',destination=destination,target=target(plan,destination),assets=plan['assets'],dbp_runtime_sha256=runtime_identity(),issued_utc='',expires_utc='',destination_adapter_reviewed=False,shared_execution_gate_reviewed=False,unsigned_disclosure_reviewed=False)
    for k in REPORTS:r[k]={'sha256':'','methodology':'','filename':k+'.pdf'}
    return r

def attachment_hashes(report_path,row):
    parent=old.paths.regular(report_path).parent;result={}
    for name in REPORTS:
        item=row[name];filename=item.get('filename','')
        if filename not in (name+'.pdf',name+'.json',name+'.txt'):raise SafetyError('Expected named evidence attachment: '+name)
        data=bounded(parent/filename,16*1024*1024)
        if not data or hashlib.sha256(data).hexdigest()!=item['sha256']:raise SafetyError('Evidence attachment hash mismatch: '+name)
        result[name]=item['sha256']
    return result

def current(root,args):
    with prior.activity('Revalidate exact GitHub release plan'):return pub.preview(root,*args)

def authorize(plan,paths,pinned,destination='github-release'):
    report,h,fp=verified_report(*paths,pinned);validate(plan,report,destination=destination);attachments=attachment_hashes(paths[0],report)
    return {'plan_sha256':pub.fingerprint(plan),'report_sha256':h,'reviewer_key_fingerprint':fp,'destination':destination,'target':target(plan,destination),'evidence_hashes':attachments,'authenticated_declarations':True,'dbp_runtime_sha256':report['dbp_runtime_sha256']}

def publish(root,args,paths,pinned,approval,expected_plan,expected_auth):
    if approval!=PHRASE:raise SafetyError('Exact publication approval required')
    plan=current(root,args);auth=authorize(plan,paths,pinned)
    if plan!=expected_plan or auth!=expected_auth:raise SafetyError('Displayed plan or report changed')
    rec={'plan':plan,'authorization':auth,'status':'approved-before-publication','scope':'GitHub Release only; authenticated independent declarations, not automated proof'}
    checkpoint=old.v.save('du05execution-approved',rec)
    if authorize(plan,paths,pinned)!=auth:raise SafetyError('Review or runtime changed')
    # No automatic retry after mutation; recovery uses the approved checkpoint.
    pub.stage.meta.gh(['api','repos/'+plan['repository']+'/releases/'+str(plan['draft_id']),'--method','PATCH','-F','draft=false','-f','tag_name='+plan['tag'],'-f','target_commitish='+plan['source_sha']])
    out=verify_github(root,plan);out.update(published=True,source_sha=plan['source_sha'],draft_id=plan['draft_id'],approval_checkpoint=Path(checkpoint).name)
    out['record']=old.v.save('du05execution-published',out);return out

def verify_github(root,plan):
    if plan['repository']!=pub.repo or plan['tag']!=pub.tag or pub.tag_target(root)!=plan['source_sha']:raise SafetyError('Published identity mismatch')
    r=json.loads(pub.stage.meta.gh(['api','repos/'+plan['repository']+'/releases/'+str(plan['draft_id']),'--method','GET']))
    if r.get('name')!=plan['title'] or hashlib.sha256((r.get('body') or '').encode('utf8')).hexdigest()!=plan['notes_sha256'] or r.get('draft') is not False:raise SafetyError('Published title, notes or draft state mismatch')
    return pub.verify_public(plan)

def recover_github(root,receipt):
    r=old.discovery.p.receipts.receipt(receipt,'du05execution-approved')
    if r.get('status')!='approved-before-publication' or r.get('authorization',{}).get('destination')!='github-release':raise SafetyError('Wrong recovery receipt')
    plan=r['plan']
    if pub.fingerprint(plan)!=r['authorization']['plan_sha256']:raise SafetyError('Recovery plan mismatch')
    return dict(verify_github(root,plan),scope='Read-only remote readback; local receipt authenticity not certified')

def ghcr_command(exe,args,**kwargs):
    from .windows_ghcr import _run
    return _run([exe,*args],**kwargs)

def publish_ghcr(root,args,paths,pinned,approval,expected_plan,expected_auth):
    from .windows_ghcr import _read_digest
    ref=ghcr_ref(expected_plan)
    if approval!='PUBLISH '+ref:raise SafetyError('Exact GHCR destination approval required')
    plan=current(root,args);auth=authorize(plan,paths,pinned,'ghcr')
    if plan!=expected_plan or auth!=expected_auth:raise SafetyError('Displayed GHCR plan or review changed')
    a=old.discovery.p.receipts.receipt(args[0],'du05int6-assembly');folder=old.discovery.p.verify_folder(a['folder'],a['hashes'])
    gh=old.v.resolve('gh');oras=old.v.resolve('oras')
    actor=json.loads(pub.stage.meta.gh(['api','user','--method','GET'])).get('login','')
    if actor.lower()!=plan['repository'].split('/')[0].lower():raise SafetyError('Authenticated repository owner required for this pilot')
    token=ghcr_command(gh,['auth','token','--hostname','github.com'])
    if token.returncode or not token.stdout.strip():raise SafetyError('GitHub authentication unavailable')
    with tempfile.TemporaryDirectory(prefix='dbp-reviewed-ghcr-') as td:
        base=Path(td);stage=base/'stage';stage.mkdir();pulled=base/'pulled';pulled.mkdir();credentials=base/'oras-auth.json'
        hashes=old.copy_candidates(plan,folder,stage)
        result=ghcr_command(oras,['login','ghcr.io','--registry-config',str(credentials),'-u',actor,'--password-stdin'],input=token.stdout.strip()+'\n',timeout=45)
        del token
        if result.returncode:raise SafetyError('GHCR authentication failed; no upload attempted')
        opts=['--registry-config',str(credentials)]
        def absent():
            r=ghcr_command(oras,['resolve',ref,*opts],timeout=45)
            if r.returncode==0:raise SafetyError('GHCR tag already exists; no overwrite permitted')
            message=(r.stderr or '').lower()
            if any(x in message for x in ('unauthorized','denied','forbidden')) or not any(x in message for x in ('manifest unknown','name unknown')):raise SafetyError('GHCR tag absence unverified; ambiguous not-found responses are blocked')
        absent()
        if current(root,args)!=plan or authorize(plan,paths,pinned,'ghcr')!=auth or old.v.inventory(stage)!=hashes:raise SafetyError('Plan, review or staged bytes changed')
        absent()
        description='Windows file distribution, not a runnable container; ZIP and EXE attested; MSIX excluded; installer '+('signed' if plan['signature_verified'] else 'unsigned')
        rec={'plan':plan,'authorization':auth,'reference':ref,'status':'approved-before-publication','hashes':hashes,'scope':'GHCR only; no atomic if-absent creation guarantee; no visibility change authorized'}
        checkpoint=old.v.save('du05execution-ghcr-approved',rec)
        media=[n+':'+('application/zip' if n.endswith('.zip') else 'text/plain' if n.endswith('.txt') else 'application/octet-stream') for n in sorted(hashes)]
        with prior.activity('Upload reviewed OCI file package'):
            pushed=ghcr_command(oras,['push',ref,'--artifact-type','application/vnd.dbp.windows-distribution.v1','--annotation','org.opencontainers.image.source=https://github.com/'+plan['repository'],'--annotation','org.opencontainers.image.revision='+plan['source_sha'],'--annotation','org.opencontainers.image.description='+description,*media,'--format','json',*opts,'--no-tty'],cwd=stage,timeout=240)
            h=_read_digest(pushed)
        old.v.save('du05execution-ghcr-uploaded',{'reference':ref,'digest':h,'checkpoint':Path(checkpoint).name,'readback_verified':False})
        with prior.activity('Read back exact remote OCI digest'):
            lookup=ghcr_command(oras,['resolve',ref,*opts],timeout=45)
            if lookup.returncode or lookup.stdout.strip()!=h:raise SafetyError('GHCR tag readback mismatch; do not republish')
            r=ghcr_command(oras,['pull',ref.rsplit(':',1)[0]+'@'+h,'-o',str(pulled),*opts],timeout=180)
            if r.returncode or old.v.inventory(pulled)!=hashes or old.v.inventory(stage)!=hashes:raise SafetyError('Remote OCI file readback mismatch; do not republish')
            manifest=ghcr_command(oras,['manifest','fetch',ref.rsplit(':',1)[0]+'@'+h,*opts],timeout=45)
            if manifest.returncode:raise SafetyError('OCI manifest readback failed')
            m=json.loads(manifest.stdout);annotations=m.get('annotations',{})
            if annotations.get('org.opencontainers.image.source')!='https://github.com/'+plan['repository'] or annotations.get('org.opencontainers.image.revision')!=plan['source_sha'] or annotations.get('org.opencontainers.image.description')!=description:raise SafetyError('OCI disclosure or provenance annotation mismatch')
        out={'reference':ref,'digest':h,'files_verified':len(hashes),'authenticated_remote_readback_verified':True,'public_visibility_verified':False,'source_sha':plan['source_sha'],'msix_included':False,'publication_checkpoint':Path(checkpoint).name}
        out['record']=old.v.save('du05execution-ghcr-verified',out);return out

def menu():
    while True:
        print('\nDBP execution candidate | exact ProjectShell plan\n1. Export independent review templates (no publication)\n2. Validate signed independent review (no publication)\n3. Execute authorized GitHub Release\n4. Execute authorized GHCR publication\n5. Recover GitHub public readback (read-only)\n6. Previous finalization lifecycle\n7. Check signer dependency (local only)\n0. Return',flush=True)
        try:
            n=input('Number: ').strip()
            if n=='0':return
            if n=='6':prior.menu();continue
            if n=='7':
                print(json.dumps({'ssh_keygen_located':bool(signer_tool()),'scope':'Location only; signature and independent trust not certified'}));continue
            if n not in ('1','2','3','4','5'):continue
            root=old.discovery.p.native.profile.load_profile()
            if n=='5':
                out=recover_github(root,input('Approved GitHub execution checkpoint path: ').strip().strip('"'))
            else:
                args=old.discovery.foundation();plan=current(root,args)
                if n=='1':
                    out={'templates':{d:old.v.save('du05execution-review-template',template(plan,d)) for d in DESTINATIONS},'formal_accepted':0,'public_mutations':False,'instructions':'Independent reviewer must complete and sign each selected destination report, provide five hashed named evidence files, and provide key fingerprint through an independently trusted channel. No self-approval.'}
                else:
                    destination='ghcr' if n=='4' else 'github-release' if n=='3' else input('Destination [github-release/ghcr]: ').strip()
                    paths=[input(x+': ').strip().strip('"') for x in ('Signed review JSON path','Detached SSH signature path','Independent reviewer public key path')]
                    pinned=input('Independently obtained reviewer SHA256 fingerprint: ').strip()
                    auth=authorize(plan,paths,pinned,destination);print(json.dumps({'authorization':auth,'plan':plan},indent=2),flush=True)
                    if n=='2':out={'authorization':auth,'public_mutations':False,'scope':'Signature and report attachment hashes validated; declarations are not automated proof of their truth'}
                    elif n=='3':out=publish(root,args,paths,pinned,input('Type '+PHRASE+': ').strip(),plan,auth)
                    else:
                        print('No MSIX, no visibility change, no intentional tag overwrite. Registry tag creation is not atomic; stop other writers first.')
                        out=publish_ghcr(root,args,paths,pinned,input('Type PUBLISH '+ghcr_ref(plan)+': ').strip(),plan,auth)
            print(json.dumps(out,indent=2),flush=True)
        except (KeyboardInterrupt,EOFError):print('Cancelled; if publication was attempted, inspect remote before retrying');return
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked: '+type(e).__name__+'; inspect review or remote state before retrying',flush=True)


def cli(args):
    if args.action=='signer':return {'ssh_keygen_located':bool(signer_tool()),'runtime_sha256':runtime_identity(),'public_mutations':False}
    root=args.repo or old.discovery.p.native.profile.load_profile()
    if args.action=='recover':
        if not args.checkpoint:raise SafetyError('Exact approved checkpoint required')
        return recover_github(root,args.checkpoint)
    if args.action=='publish' and (not args.expected_plan_sha256 or not args.expected_report_sha256 or not args.confirm):raise SafetyError('Explicit prior preview hashes and destination confirmation required')
    if args.action!='templates' and not all((args.report,args.signature,args.reviewer_key,args.fingerprint)):raise SafetyError('Signed independent report, detached signature, reviewer key and independently trusted fingerprint required')
    foundation=old.discovery.foundation();plan=current(root,foundation)
    if args.action=='templates':return {'templates':{d:old.v.save('du05execution-review-template',template(plan,d)) for d in DESTINATIONS},'formal_accepted':0,'public_mutations':False}
    paths=[args.report,args.signature,args.reviewer_key];auth=authorize(plan,paths,args.fingerprint,args.destination)
    if args.action=='validate':return {'authorization':auth,'plan':plan,'public_mutations':False}
    if args.expected_plan_sha256!=auth['plan_sha256'] or args.expected_report_sha256!=auth['report_sha256']:raise SafetyError('Prior preview hashes do not match current plan or report')
    if args.destination=='github-release':return publish(root,foundation,paths,args.fingerprint,args.confirm,plan,auth)
    return publish_ghcr(root,foundation,paths,args.fingerprint,args.confirm,plan,auth)
