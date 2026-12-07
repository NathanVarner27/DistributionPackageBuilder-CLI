"""INT6R1: current-source release assembly and fail-closed distribution review."""
import json, shutil, subprocess, tempfile, re, os, hashlib
from contextlib import contextmanager
from pathlib import Path
from . import safety_v20 as native, safety_v3 as v, safety_v4_bc3b as build, safety_v10 as ci, safety_v11 as receipts, safety_v14 as drafts, safety_v12 as winget, safety_v5 as paths
from .distribution_safety import SafetyError, digest
MSIX=receipts.MSIX
NAMES={ci.ZIP,ci.EXE,MSIX,'SHA256SUMS.txt'}

def checksums(hashes):
    if set(hashes)!=NAMES-{'SHA256SUMS.txt'}: raise SafetyError('Exact three formats required')
    return ''.join(hashes[n]+'  '+n+'\n' for n in sorted(hashes)).encode('ascii')

def scan_ok(scan):
    return set(scan['tools'])=={'gitleaks','trivy','syft','MpCmdRun'} and all(x.get('exit')==0 and x.get('status')=='completed' for x in scan['tools'].values())

def verify_folder(folder,hashes):
    folder=v.root_path(folder)
    if set(hashes)!=NAMES or {x.name for x in folder.iterdir()}!=NAMES: raise SafetyError('Release inventory mismatch')
    for n,h in hashes.items():
        if digest(paths.regular(folder/n))!=h: raise SafetyError('Release hash mismatch: '+n)
    if (folder/'SHA256SUMS.txt').read_bytes()!=checksums({n:h for n,h in hashes.items() if n!='SHA256SUMS.txt'}): raise SafetyError('Checksum inventory mismatch')
    return folder

def assemble(root,repair,evidence,parent,approval):
    if approval!='ASSEMBLE CURRENT DISTRIBUTION': raise SafetyError('Explicit assembly approval required')
    r=native.verified_assets(root,repair,evidence); sha=r['source_sha']; source=Path(root).resolve()
    base=ci.destination(parent,'DBP-INT6');
    if base.resolve().is_relative_to(source) or source.is_relative_to(base.resolve()): raise SafetyError('Output must be outside source repository')
    base.mkdir(exist_ok=False)
    print('ASSEMBLY: exact-source staging at '+str(base/'source'),flush=True)
    s=build.stage(root,base/'source',native.meta.REPO)
    print('ASSEMBLY: verified local build',flush=True)
    b=build.project_build(s['record'],base/'local-build','RUN REVIEWED BUILD',revision=sha)
    if b['source_sha_claim']!=sha or not scan_ok(b['pre_scan']) or not scan_ok(b['post_scan']): raise SafetyError('Local build scanner or source mismatch')
    return finish(root,repair,evidence,b['record'],base/'distribution',r)

def finish(root,repair,evidence,build_record,out,r=None):
    if r is None: r=native.verified_assets(root,repair,evidence)
    sha=r['source_sha']; b=receipts.receipt(build_record,'projectshell-build')
    if b['repository']!=native.meta.REPO or b['source_sha_claim']!=sha or not scan_ok(b['pre_scan']) or not scan_ok(b['post_scan']): raise SafetyError('Build evidence mismatch')
    stage=receipts.receipt(b['stage_record'],'stage')
    source=v.root_path(root).resolve(); staged=v.root_path(stage['stage']).resolve(); target=Path(out).absolute()
    if stage['repository']!=native.meta.REPO or stage['source_sha']!=sha or v.root_path(stage['source_repo']).resolve()!=source or build.validate(staged,source,sha)!=stage['inventory'] or v.local_scan(staged)['findings']: raise SafetyError('Staging evidence mismatch')
    for protected in (source,staged,v.root_path(b['output_folder']).resolve(),v.root_path(r['folder']).resolve()):
        if target.resolve().is_relative_to(protected) or protected.is_relative_to(target.resolve()): raise SafetyError('Assembly output overlaps protected input')
    v.root_path(target.parent)
    if target.exists() or target.is_symlink(): raise SafetyError('Assembly destination already exists')
    print('ASSEMBLY: copy verified artifacts',flush=True)
    out=Path(out); out.mkdir(exist_ok=False)
    hashes=dict(r['hashes']); hashes[MSIX]=b['artifacts'][MSIX]
    for n in sorted(hashes):
        src=paths.regular(Path(b['output_folder'] if n==MSIX else r['folder'])/n)
        if digest(src)!=hashes[n]: raise SafetyError('Candidate changed: '+n)
        shutil.copyfile(src,out/n)
    (out/'SHA256SUMS.txt').write_bytes(checksums(hashes));hashes['SHA256SUMS.txt']=digest(out/'SHA256SUMS.txt')
    verify_folder(out,hashes)
    print("ASSEMBLY: distribution scans",flush=True)
    scans=v.scanners(out)
    if not scan_ok(scans): raise SafetyError('Distribution scanners blocked; local files retained')
    print("ASSEMBLY: archive and signature review",flush=True)
    review={n:v.inspect_archive(out/n) for n in (ci.ZIP,MSIX)}
    signatures={n:v.signature(out/n) for n in (ci.EXE,MSIX)}
    local=v.local_scan(out,artifact=True); identity=drafts.msix_identity(out/MSIX)
    verify_folder(out,hashes)
    if native.verified_assets(root,repair,evidence)['source_sha']!=sha: raise SafetyError('Source drift')
    result={'repository':native.meta.REPO,'source_sha':sha,'folder':str(out),'hashes':hashes,'ci_evidence':str(evidence),'repair':str(repair),'local_build':str(build_record),'scans':scans,'local_scan':local,'archives':review,'signatures':signatures,'msix_identity':identity,'release_ready':False,'remote_mutations':False}
    result['record']=v.save('du05int6-assembly',result);return result

def review(root,record):
    r=receipts.receipt(record,'du05int6-assembly'); live=native.verified_assets(root,r['repair'],r['ci_evidence'])
    if r['repository']!=native.meta.REPO or r['source_sha']!=live['source_sha'] or any(r['hashes'][n]!=h for n,h in live['hashes'].items()): raise SafetyError('Stale assembly')
    folder=verify_folder(r['folder'],r['hashes']); inv=draft_inventory(root,r['repair'],r['ci_evidence'])
    if inv['source_sha']!=r['source_sha']: raise SafetyError('Draft source drift')
    rows={n:{'sha256':h} for n,h in r['hashes'].items()}
    # Do not conflate evidence collected with formal owner acceptance.
    controls={
      'S01':'Artifact inventory and hashes verified', 'S02':'Current clean primary source and remote verified',
      'S03':'Reviewed PR and source history available; general workflow acceptance outstanding',
      'S04':'Local and external scan records collected; binary findings require review',
      'S05':'Exact current source verified', 'S06':'Exact Git blob staging receipt collected',
      'S07':'ZIP/EXE attested; MSIX local build only', 'S08':'Post-build scan and archive evidence collected',
      'S09':'Publication remains locked; formal approval outstanding', 'S10':'Native CI passed; complete unsafe fixture and controlled remote acceptance outstanding',
      'S11':'Dependency resolution used; live missing-dependency Catalogue acceptance outstanding',
      'S12':'Local receipts exist; full privacy/history acceptance outstanding', 'S13':'Shared destination gate integration incomplete'}
    result={'source_sha':r['source_sha'],'assembly':str(record),'controls':controls,'formal_accepted':0,'formal_total':13,'production_draft':inv['drafts']['v1.2.0']['id'],'asset_comparison':receipts.compare_assets(rows,inv['drafts']['v1.2.0']['assets']),'missing_production_assets':sorted(set(rows)-{x['name'] for x in inv['drafts']['v1.2.0']['assets']}),'acceptance_draft_preserved':True,'store':r['msix_identity'],'release_ready':False,'remote_mutations':False,'blockers':['Formal acceptance outstanding','Binary review and signature policy outstanding','MSIX preview is not production Store package','GitHub release and GHCR publication adapters not accepted','WinGet public URL and identifier availability unverified']}
    result['record']=v.save('du05int6-review',result);return result

def draft_inventory(root, repair, evidence, *, recovery=None):
    sha=native.verified_assets(root,repair,evidence)["source_sha"]
    rows=native.life.api('releases?per_page=100')
    if len(rows)>=100: raise SafetyError('Incomplete release inventory')
    result={}
    for tag in ('v1.2.0','dbp-v1.2.0-acceptance-01'):
        if recovery is not None and tag=='v1.2.0':
            # Recovery-only: the caller binds this immutable ID to a verified backup
            # and an approved transition. Never infer identity from a placeholder alone.
            rid,placeholder=recovery
            if type(rid) is not int or rid<=0 or not re.fullmatch(r'untagged-[0-9a-f]{20}',placeholder): raise SafetyError('Invalid recovery identity')
            found=[r for r in rows if r.get('id')==rid]
            if len(found)!=1 or found[0].get('draft') is not True or found[0].get('tag_name') not in (tag,placeholder): raise SafetyError('Recovery draft missing or changed')
            if any(r.get('tag_name')==tag and r.get('id')!=rid for r in rows): raise SafetyError('Intended version is claimed by another release')
            r=native.life.api('releases/'+str(rid))
            keys=('id','draft','tag_name','target_commitish','name','body','prerelease')
            if any(r.get(k)!=found[0].get(k) for k in keys): raise SafetyError('Draft changed between inventory and exact-ID read')
        else:
            found=[r for r in rows if r.get('tag_name')==tag and r.get('draft') is True]
            if len(found)!=1: raise SafetyError('Draft identity missing or ambiguous')
            r=found[0]; rid=r['id']
        if type(rid) is not int or rid<=0: raise SafetyError('Invalid draft ID')
        assets=native.life.api('releases/'+str(rid)+'/assets?per_page=100')
        if len(assets)>=100: raise SafetyError('Incomplete asset inventory')
        seen=set(); checked=[]
        for a in assets:
            name=a['name']; aid=a['id']; size=a['size']; h=a.get('digest')
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,150}',name) or name.lower() in seen or name.endswith('.') or name.split('.')[0].upper() in {'CON','PRN','AUX','NUL',*[f'COM{i}' for i in range(1,10)],*[f'LPT{i}' for i in range(1,10)]}: raise SafetyError('Unsafe or duplicate asset filename')
            if type(aid) is not int or aid<=0 or type(size) is not int or not 0<size<=ci.MAX or not isinstance(h,str) or not re.fullmatch('sha256:[0-9a-f]{64}',h): raise SafetyError('Asset requires verified digest and bounded size')
            seen.add(name.lower()); checked.append({'name':name,'id':aid,'size':size,'digest':h})
        result[tag]={'id':rid,'title':r.get('name'),'body':r.get('body'),'assets':checked}
    if native.verified_assets(root,repair,evidence)['source_sha']!=sha: raise SafetyError('Current source changed during draft inventory')
    if sum(a['size'] for r in result.values() for a in r['assets'])>ci.MAX: raise SafetyError('Backup exceeds size limit')
    return {'source_sha':sha,'drafts':result}

def backup_drafts(root,repair,evidence,parent,approval):
    if approval!='BACK UP BOTH REVIEWED DRAFTS': raise SafetyError('Explicit backup approval required')
    plan=draft_inventory(root,repair,evidence); out=ci.destination(parent,'DBP-DraftBackup'); source=v.root_path(root).resolve()
    if out.resolve().is_relative_to(source) or source.is_relative_to(out.resolve()): raise SafetyError('Backup must be outside repository')
    out.mkdir(exist_ok=False)
    env=dict(os.environ,GH_HOST='github.com',GH_PROMPT_DISABLED='1',GH_PAGER='cat');env.pop('GH_REPO',None)
    for tag,row in plan['drafts'].items():
        target=out/tag;target.mkdir()
        for a in row['assets']:
            r=v.run('gh',['api','repos/'+native.meta.REPO+'/releases/assets/'+str(a['id']),'--method','GET','-H','Accept: application/octet-stream'],timeout=180,env=env)
            if r.returncode or len(r.stdout)!=a['size'] or 'sha256:'+hashlib.sha256(r.stdout).hexdigest()!=a['digest']: raise SafetyError('Asset retrieval or digest mismatch; incomplete backup retained')
            with (target/a['name']).open('xb') as f:f.write(r.stdout)
    if draft_inventory(root,repair,evidence)!=plan: raise SafetyError('Draft changed during backup; not accepted')
    # Store local metadata for recovery, never send it elsewhere or overwrite remote assets.
    with (out/'draft-inventory.json').open('x',encoding='utf8') as f:json.dump(plan,f,indent=2,ensure_ascii=False)
    result={'source_sha':plan['source_sha'],'folder':str(out),'assets_verified':sum(len(x['assets']) for x in plan['drafts'].values()),'remote_mutations':False,'release_ready':False}
    result['record']=v.save('du05int6r1-draft-backup',result);return result


def resume(root,repair,evidence,build_record,parent,approval):
    if approval!='RESUME REVIEWED DISTRIBUTION': raise SafetyError('Explicit resume approval required')
    out=ci.destination(parent,'DBP-INT6R1-Distribution')
    return finish(root,repair,evidence,build_record,out)

def recover_stage(root,repair,evidence,stage,approval):
    if approval!='RECOVER EXACT SOURCE STAGE': raise SafetyError('Explicit recovery approval required')
    live=native.verified_assets(root,repair,evidence); sha=live['source_sha']; source=v.root_path(root).resolve(); stage=v.root_path(stage).resolve()
    if stage.is_relative_to(source) or source.is_relative_to(stage): raise SafetyError('Stage overlaps repository')
    inventory=build.validate(stage,source,sha); report=v.local_scan(stage)
    if report['findings']: raise SafetyError('Stage has findings')
    if native.verified_assets(root,repair,evidence)['source_sha']!=sha or build.validate(stage,source,sha)!=inventory: raise SafetyError('Source or staged inventory changed')
    r={'repository':native.meta.REPO,'source_sha':sha,'source_repo':str(source),'stage':str(stage),'inventory':inventory,'scan':report,'method':'raw-git-blob','release_ready':False}
    r['record']=v.save('stage',r);return r

def choose(prefix,label):
    return receipts.choose(sorted(str(x) for x in v.state().glob(prefix+'-*.json')),label)

def menu():
    while True:
        print('\nDBP INT6R1 | current distribution assembly | publication locked\n1. Assemble current ZIP / EXE / MSIX and checksums\n2. Review assembly, safety controls and production draft differences\n3. Back up both remote drafts (read-only)\n4. Previous verified lifecycle / WinGet\n5. Future destinations\n6. Resume assembly from verified build receipt\n7. Recover exact-source staging receipt\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0': return
            if n=='4': native.menu();continue
            if n=='5': print('\n'.join(paths.FUTURE));continue
            root=native.profile.load_profile()
            if n=='1':
                a=choose('du05int5r3-native-commit','Repair commit'); b=choose('du05int5-ci-evidence','Native CI evidence'); parent=input('Existing output parent [Downloads]: ').strip() or str(Path.home()/'Downloads'); r=assemble(root,a,b,parent,input('Type ASSEMBLE CURRENT DISTRIBUTION: ').strip())
            elif n=='2': r=review(root,choose('du05int6-assembly','Current assembly'))
            elif n=='3':
                a=choose('du05int6-assembly','Current assembly'); row=receipts.receipt(a,'du05int6-assembly'); verify_folder(row['folder'],row['hashes']); r=backup_drafts(root,row['repair'],row['ci_evidence'],input('Existing backup parent [Downloads]: ').strip() or str(Path.home()/'Downloads'),input('Type BACK UP BOTH REVIEWED DRAFTS: ').strip())
            elif n in ('6','7'):
                a=choose('du05int5r3-native-commit','Repair commit'); b=choose('du05int5-ci-evidence','Native CI evidence')
                if n=='6': r=resume(root,a,b,choose('projectshell-build','Verified local build'),input('Existing output parent [Downloads]: ').strip() or str(Path.home()/'Downloads'),input('Type RESUME REVIEWED DISTRIBUTION: ').strip())
                else: r=recover_stage(root,a,b,input('Existing exact-source stage folder: ').strip(),input('Type RECOVER EXACT SOURCE STAGE: ').strip())
            else: continue
            print(json.dumps(r,indent=2,ensure_ascii=False))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e: print('Blocked:',e)
