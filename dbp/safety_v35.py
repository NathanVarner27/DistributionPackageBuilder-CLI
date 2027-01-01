"""Consolidated technical evidence and destination preparation; never grants publication authority."""
import hashlib,json,os,re,shutil,subprocess,tempfile
from pathlib import Path
from datetime import datetime,timezone
from . import safety_v34 as review,safety_v33 as discovery,safety_v30 as binary,safety_v27 as policy,safety_v28 as lifecycle,safety_v32 as scans,safety_v5 as paths,safety_v3 as v
from .distribution_safety import SafetyError,digest,linked
from .core import GPBError
from . import safety_v14 as store, safety_v12 as winget
pub=discovery.pub

def reconcile(rows):
    unique={}
    for row in rows:
        d=row['decisions']
        if set(d)!=set(review.CONTROLS) or any(type(x) is not bool for x in d.values()):raise SafetyError('Malformed review decisions')
        key=tuple(d[k] for k in review.CONTROLS)
        unique.setdefault(key,[]).append(row['receipt'])
    if len(unique)!=1:return {'matching_records':len(rows),'conflict':len(unique)>1,'decisions':{},'scoped_accepted':0}
    key=next(iter(unique));return {'matching_records':len(rows),'conflict':False,'decisions':dict(zip(review.CONTROLS,key)),'scoped_accepted':sum(key)}

def acl(path):
    if os.name!='nt':return {'status':'Windows ACL examination required','restricted_allow_entries':False}
    env=dict(os.environ,DBP_ACL_TARGET=str(path))
    script="""$ErrorActionPreference='Stop'; $a=Get-Acl -LiteralPath $env:DBP_ACL_TARGET; $me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; $allowed=@($me,'S-1-5-18','S-1-5-32-544'); $owner=$a.GetOwner([Security.Principal.SecurityIdentifier]).Value; $other=0; $rules=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])); foreach($r in $rules){if($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin $allowed){$other++}}; [pscustomobject]@{owner_allowed=($owner -in $allowed);other_allow_entries=$other;rules=$rules.Count;inheritance_protected=$a.AreAccessRulesProtected}|ConvertTo-Json -Compress"""
    r=v.run('pwsh',['-NoProfile','-NonInteractive','-Command',script],env=env,timeout=30)
    if r.returncode:raise SafetyError('ACL query failed')
    d=json.loads(r.stdout);return d|{'restricted_allow_entries':d['owner_allowed'] is True and d['other_allow_entries']==0 and d['rules']>0,'scope':'Conservative allow-entry check; not effective-access or historical authenticity certification'}

def history(root):
    status=review.status(root); merged=reconcile(status['matching_reviews']); state=v.root_path(v.state()); rows=[]
    args,plan,reg,scan=discovery.discover(root)
    if pub.fingerprint(plan)!=status['plan_sha256']:raise SafetyError('Plan changed during receipt discovery')
    selected=[state/row['receipt'] for row in status['matching_reviews']]+[Path(x) for x in [*args,reg,scan]]
    if len(selected)>100 or len(set(selected))!=len(selected):raise SafetyError('Ambiguous or oversized receipt inventory')
    privacy=binary.receipt_privacy(selected)
    for path in selected:
        f=paths.regular(path); h=digest(f); a=acl(f)
        if digest(f)!=h:raise SafetyError('Receipt changed during inspection')
        rows.append({'receipt':f.name,'sha256':h,'acl':a})
    return {'repository':status['repository'],'plan_sha256':status['plan_sha256'],'reconciled':merged,'directory_acl':acl(state),'receipts':rows,'privacy':privacy,'authenticity_certified':False,'formal_accepted':0,'public_mutations':False}

def tools():
    rows={}
    for name in ('gitleaks','trivy','syft','MpCmdRun'):
        try:
            f=paths.regular(Path(v.resolve(name))); h=digest(f); sig=v.signature(f)
            if sig['sha256']!=h or digest(f)!=h:raise SafetyError('Tool changed')
            rows[name]={'sha256':h,'signature_verified':sig['signature_verified'],'expected_publisher_verified':False}
        except (SafetyError,OSError,subprocess.SubprocessError):rows[name]={'status':'unavailable or verification failed','expected_publisher_verified':False}
    return {'tools':rows,'publisher_review_required':True,'scope':'Authenticode validity and hashes only; expected vendor identity and unsigned tool provenance require separate review'}

def positive_controls():
    # Deliberately synthetic, nonworking value, isolated from project and receipts.
    with tempfile.TemporaryDirectory(prefix='dbp-positive-') as td:
        base=Path(td); fixture=base/'fixture';fixture.mkdir(); out=base/'trivy.json'; config=base/'config.yaml';config.write_text('{}');ignore=base/'ignore';ignore.write_text('')
        token='ghp_'+''.join(hashlib.sha256(b'DBP synthetic scanner fixture never a credential').hexdigest()[:36]);(fixture/'fixture.txt').write_text('github_token = "'+token+'"\n',encoding='utf8')
        env={k:x for k,x in os.environ.items() if not k.upper().startswith(('GITLEAKS_','TRIVY_'))}
        gc=base/'gitleaks.toml';gc.write_text('[extend]\nuseDefault = true\n',encoding='utf8')
        g=v.run('gitleaks',['dir',str(fixture),'--config',str(gc),'--gitleaks-ignore-path',str(ignore),'--no-banner','--redact=100','--exit-code','17'],cwd=base,env=env,timeout=90,discard=True)
        t=v.run('trivy',['fs','--config',str(config),'--ignorefile',str(ignore),'--offline-scan','--skip-db-update','--skip-java-db-update','--skip-check-update','--scanners','secret','--format','json','--output',str(out),'--exit-code','17',str(fixture)],cwd=base,env=env,timeout=90,discard=True)
        count=scans.trivy_counts(json.loads(out.read_text(encoding='utf8')))['secrets'] if out.is_file() and out.stat().st_size<2*1024**2 else 0
        return {'gitleaks_detected':g.returncode==17,'trivy_detected':t.returncode==17 and count>0,'trivy_secret_count':count,'fixture_only':True,'coverage_verified':False,'scope':'Synthetic secret positive controls; no malware or vulnerability coverage certification'}

def binary_dossier(root):
    args=discovery.foundation(); result=binary.binary_evidence(root,args,'INSPECT VERIFIED BINARIES')
    result['independent_review_requirements']=['Independent reviewer identity and methodology','Exact executable hashes','Source-to-binary and import/behavior examination','Findings and disposition','Signed or otherwise independently authenticated report']
    result['independent_review_completed']=False;return result

def destinations(root):
    args,plan,dossier=review.prepare(root); status=review.status(root); merged=reconcile(status['matching_reviews'])
    # Owner evidence decisions are not independent technical controls.
    rows=[policy.destination_gate(d,{},signed=plan['signature_verified'] if d!='microsoft-store' else False) for d in policy.DESTINATIONS]
    for row in rows:
        row['scoped_owner_evidence']=merged['scoped_accepted'];row['execution_authorized']=False
    return {'repository':plan['repository'],'source_sha':plan['source_sha'],'plan_sha256':pub.fingerprint(plan),'scoped_review':merged,'assets':plan['assets'],'destinations':rows,'preparation':{'local':'Verified development export available','github-release':{'draft_id':plan['draft_id'],'tag':plan['tag'],'notes_sha256':plan['notes_sha256']},'ghcr':{'reference':'ghcr.io/'+plan['repository'].lower()+':'+plan['tag'].lstrip('v'),'classification':'proposal only; ZIP/EXE attested, MSIX not attested'},'winget':{'installer_url':'https://github.com/'+plan['repository']+'/releases/download/'+plan['tag']+'/'+discovery.p.ci.EXE,'identifier':'NathanVarner.ProjectShell','url_verified':False},'microsoft-store':{'identity_verified':False,'signing_verified':False,'certification_verified':False}},'formal_accepted':0,'release_ready':False,'public_mutations':False}

def copy_candidates(plan,folder,out):
    hashes={}
    for name,row in plan['assets'].items():
        if Path(name).name!=name:raise SafetyError('Unsafe asset name')
        if name=='SHA256SUMS.txt':
            data=''.join(x['sha256']+'  '+n+'\n' for n,x in sorted(plan['assets'].items()) if n!=name).encode('ascii')
            (out/name).write_bytes(data)
        else:
            f=paths.regular(folder/name)
            if digest(f)!=row['sha256']:raise SafetyError('Source artifact changed')
            shutil.copyfile(f,out/name)
        if digest(out/name)!=row['sha256']:raise SafetyError('Export hash mismatch; incomplete candidate retained')
        hashes[name]=row['sha256']
    return hashes

def local_export(root,parent):
    args,plan,_=review.prepare(root); a=discovery.p.receipts.receipt(args[0],'du05int6-assembly'); folder=discovery.p.verify_folder(a['folder'],a['hashes']);parent=v.root_path(parent)
    if parent.is_relative_to(folder) or parent.is_relative_to(Path(root).resolve()):raise SafetyError('Choose independent export parent')
    out=Path(tempfile.mkdtemp(prefix='DBP-reviewed-export-',dir=parent)); hashes=copy_candidates(plan,folder,out)
    if pub.preview(root,*args)!=plan:raise SafetyError('Plan changed; export not accepted')
    return {'folder':str(out),'hashes':hashes,'plan_sha256':pub.fingerprint(plan),'classification':'development export; not authorized release','release_ready':False,'public_mutations':False}

def repository_evidence(root):
    args,plan,_=review.prepare(root); a=discovery.p.receipts.receipt(args[0],'du05int6-assembly')
    _,sha,ci,native=discovery.p.native.current(root,a['repair'])
    if sha!=plan['source_sha'] or not ci['passed'] or not native['passed']:raise SafetyError('Current merge or CI evidence mismatch')
    return {'repository':plan['repository'],'source_sha':sha,'plan_sha256':pub.fingerprint(plan),'reviewed_merge_tree_verified':True,'native_ci_passed':True,'main_ci_passed':True,'scope':'Existing ProjectShell merge and CI reverified; general repository change acceptance remains outstanding'}

def store_preflight(root):
    args,plan,_=review.prepare(root);a=discovery.p.receipts.receipt(args[0],'du05int6-assembly');folder=discovery.p.verify_folder(a['folder'],a['hashes']);f=folder/discovery.p.MSIX
    identity=store.msix_identity(f);sig=v.signature(f)
    if identity['sha256']!=a['hashes'][f.name] or sig['sha256']!=identity['sha256']:raise SafetyError('MSIX identity drift')
    return {'identity':identity,'signature':sig,'source_sha':plan['source_sha'],'production_identity_verified':False,'certification_verified':False,'submission_authorized':False,'scope':'Local MSIX candidate, not Store production submission'}

def winget_preflight(root):
    _,plan,_=review.prepare(root); rows=[]
    for f,r in discovery.candidates('du05int5-winget'):
        if r.get('source_sha')!=plan['source_sha'] or r.get('installer_sha256')!=plan['assets'][discovery.p.ci.EXE]['sha256']:continue
        path=paths.regular(r['manifest'])
        if digest(path)!=r['manifest_sha256']:raise SafetyError('Manifest drift')
        check=winget.validate(path,'VALIDATE LOCAL MANIFEST',privacy=r.get('privacy_review'))
        if r.get('manifest_hashes')!=check['manifest_hashes']:raise SafetyError('Complete WinGet manifest set drift; regenerate and review.')
        rows.append({'receipt':f.name,'manifest_sha256':r['manifest_sha256'],'schema_validation_passed':check['schema_validation_passed']})
    return {'source_sha':plan['source_sha'],'matching_manifest_validations':rows,'public_url_verified':False,'package_identifier_verified':False,'submission_authorized':False}

def oci_local(root):
    args,plan,_=review.prepare(root);a=discovery.p.receipts.receipt(args[0],'du05int6-assembly');folder=discovery.p.verify_folder(a['folder'],a['hashes'])
    with tempfile.TemporaryDirectory(prefix='dbp-oci-local-') as td:
        base=Path(td);stage=base/'stage';stage.mkdir();pulled=base/'pulled';pulled.mkdir();layout=base/'layout';ref=str(layout)+':acceptance'
        hashes=copy_candidates(plan,folder,stage)
        argspec=[n+':'+('application/zip' if n.endswith('.zip') else 'text/plain' if n.endswith('.txt') else 'application/octet-stream') for n in sorted(hashes)]
        p=v.run('oras',['push','--oci-layout',ref,'--artifact-type','application/vnd.dbp.windows-distribution.v1',*argspec],cwd=stage,timeout=180,discard=True)
        if p.returncode:raise SafetyError('Local ORAS push failed')
        r=v.run('oras',['resolve','--oci-layout',ref],timeout=60)
        h=r.stdout.decode('ascii').strip()
        if r.returncode or not re.fullmatch('sha256:[a-f0-9]{64}',h):raise SafetyError('Local OCI digest invalid')
        r=v.run('oras',['pull','--oci-layout',str(layout)+'@'+h,'-o',str(pulled)],timeout=180,discard=True)
        if r.returncode or v.inventory(pulled)!=hashes or v.inventory(stage)!=hashes:raise SafetyError('Local OCI byte readback mismatch')
    if pub.preview(root,*args)!=plan:raise SafetyError('Plan changed during local OCI test')
    return {'plan_sha256':pub.fingerprint(plan),'oci_digest':h,'files_verified':len(hashes),'local_oci_roundtrip_verified':True,'remote_registry_verified':False,'public_mutations':False,'scope':'Local OCI layout; no GHCR account, tag or publication test'}

def catalogue_evidence(folder):
    live=binary.live_dependencies(folder,'REVIEW LIVE DEPENDENCIES')
    if live['actual_missing_dependency_preview']:return {'live':live,'controlled_preview':None,'installation_authorized':False}
    # The real host's required tools are not removed. Exercise the bridge with a synthetic request.
    controlled=lifecycle.catalogue_probe(folder,'RUN CATALOGUE PREVIEW CONTRACT')
    return {'live':live,'controlled_preview':controlled,'actual_missing_dependency_test':False,'installation_authorized':False}

def parse_selection(value):
    if value.strip().lower()=='all':return list(range(1,11))
    chosen=[]
    for part in value.split(','):
        if not re.fullmatch(r'(?:[1-9]|10)(?:-(?:[1-9]|10))?',part.strip()):raise SafetyError('Choose all or ascending ranges 1-10')
        a,*end=map(int,part.strip().split('-'));b=end[0] if end else a
        if b<a:raise SafetyError('Reversed range')
        for n in range(a,b+1):
            if n not in chosen:chosen.append(n)
    return sorted(chosen)

def run_selected(root,selected,catalogue=None):
    if not selected or len(set(selected))!=len(selected) or any(n not in range(1,11) for n in selected):raise SafetyError('Invalid examination selection')
    start=destinations(root); results={}; record=None
    for n in selected:
        try:
            if n==1:data=history(root)
            elif n==2:data=tools()
            elif n==3:data=positive_controls()
            elif n==4:data=binary_dossier(root)
            elif n==5:data=catalogue_evidence(catalogue)
            elif n==6:data=destinations(root)
            elif n==7:data=repository_evidence(root)
            elif n==8:data=store_preflight(root)
            elif n==9:data=winget_preflight(root)
            else:data=oci_local(root)
            if data.get('plan_sha256',start['plan_sha256'])!=start['plan_sha256']:raise SafetyError('Evidence plan changed')
            results[str(n)]={'status':'evidence collected','data':data}
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):results[str(n)]={'status':'blocked','reason':'Examination unavailable or evidence invalid; use individual examination for diagnosis'}
        record=v.save('du05consolidated-checkpoint',{'repository':start['repository'],'plan_sha256':start['plan_sha256'],'selected':selected,'results':results,'formal_accepted':0,'public_mutations':False,'release_ready':False})
    return {'repository':start['repository'],'plan_sha256':start['plan_sha256'],'results':results,'record':record,'formal_accepted':0,'release_ready':False,'public_mutations':False}

def menu():
    while True:
        print('\nDBP consolidated technical preparation | publication locked\n1. Receipt permissions and duplicate review\n2. Scanner signatures and hashes\n3. Synthetic secret scanner controls\n4. Independent binary review dossier\n5. Catalogue preview contract\n6. All five destination plans and blockers\n7. Reverify repository merge and CI evidence\n8. Examine current MSIX Store prerequisites\n9. Revalidate exact WinGet draft\n10. Local OCI package roundtrip (no registry)\n11. Run selected technical examinations (1-10)\n12. Export verified development ZIP/EXE/checksums\n13. Previous lifecycle (including generic attested preview)\n0. Return')
        try:
            n=input('Number: ').strip()
            if n=='0':return
            if n=='13':review.menu();continue
            if n not in tuple(map(str,range(1,13))):print('Invalid selection');continue
            root=discovery.p.native.profile.load_profile()
            if n=='11':
                val=input('Examinations [all, number, or ranges 1-10]: ').strip();selected=parse_selection(val)
                folder=input('Catalogue folder: ').strip().strip('"') if 5 in selected else None
                if input('Type RUN TECHNICAL EXAMINATIONS: ').strip()!='RUN TECHNICAL EXAMINATIONS':continue
                out=run_selected(root,selected,folder)
            elif n=='12':
                parent=input('Existing independent export parent: ').strip().strip('"')
                if input('Type EXPORT DEVELOPMENT CANDIDATES: ').strip()!='EXPORT DEVELOPMENT CANDIDATES':continue
                out=local_export(root,parent)
            else:
                folder=input('Catalogue folder: ').strip().strip('"') if n=='5' else None
                if input('Type REVIEW TECHNICAL EVIDENCE: ').strip()!='REVIEW TECHNICAL EVIDENCE':continue
                out={1:lambda:history(root),2:tools,3:positive_controls,4:lambda:binary_dossier(root),5:lambda:catalogue_evidence(folder),6:lambda:destinations(root),7:lambda:repository_evidence(root),8:lambda:store_preflight(root),9:lambda:winget_preflight(root),10:lambda:oci_local(root)}[int(n)]()
            out['record']=v.save('du05consolidated-evidence',out);print(json.dumps(out,indent=2),flush=True)
        except (EOFError,KeyboardInterrupt):print('Cancelled; no publication performed');return
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked:',type(e).__name__,'; no publication performed')
