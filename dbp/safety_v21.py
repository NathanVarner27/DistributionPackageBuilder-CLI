"""INT6: current-source release assembly and fail-closed distribution review."""
import json, shutil, subprocess, tempfile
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
    s=build.stage(root,base/'source',native.meta.REPO)
    b=build.project_build(s['record'],base/'local-build','RUN REVIEWED BUILD',revision=sha)
    if b['source_sha_claim']!=sha or not scan_ok(b['pre_scan']) or not scan_ok(b['post_scan']): raise SafetyError('Local build scanner or source mismatch')
    out=base/'distribution';out.mkdir()
    hashes=dict(r['hashes']); hashes[MSIX]=b['artifacts'][MSIX]
    for n in sorted(hashes):
        src=paths.regular(Path(b['output_folder'] if n==MSIX else r['folder'])/n)
        if digest(src)!=hashes[n]: raise SafetyError('Candidate changed: '+n)
        shutil.copyfile(src,out/n)
    (out/'SHA256SUMS.txt').write_bytes(checksums(hashes));hashes['SHA256SUMS.txt']=digest(out/'SHA256SUMS.txt')
    verify_folder(out,hashes)
    scans=v.scanners(out)
    if not scan_ok(scans): raise SafetyError('Distribution scanners blocked; local files retained')
    review={n:v.inspect_archive(out/n) for n in (ci.ZIP,MSIX)}
    signatures={n:v.signature(out/n) for n in (ci.EXE,MSIX)}
    local=v.local_scan(out,artifact=True); identity=drafts.msix_identity(out/MSIX)
    verify_folder(out,hashes)
    if native.verified_assets(root,repair,evidence)['source_sha']!=sha: raise SafetyError('Source drift')
    result={'repository':native.meta.REPO,'source_sha':sha,'folder':str(out),'hashes':hashes,'ci_evidence':str(evidence),'repair':str(repair),'local_build':b['record'],'scans':scans,'local_scan':local,'archives':review,'signatures':signatures,'msix_identity':identity,'release_ready':False,'remote_mutations':False}
    result['record']=v.save('du05int6-assembly',result);return result

def review(root,record):
    r=receipts.receipt(record,'du05int6-assembly'); live=native.verified_assets(root,r['repair'],r['ci_evidence'])
    if r['repository']!=native.meta.REPO or r['source_sha']!=live['source_sha'] or any(r['hashes'][n]!=h for n,h in live['hashes'].items()): raise SafetyError('Stale assembly')
    folder=verify_folder(r['folder'],r['hashes']); inv=drafts.draft_inventory(root)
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

def choose(prefix,label):
    return receipts.choose(sorted(str(x) for x in v.state().glob(prefix+'-*.json')),label)

def menu():
    while True:
        print('\nDBP INT6 | current distribution assembly | publication locked\n1. Assemble current ZIP / EXE / MSIX and checksums\n2. Review assembly, safety controls and production draft differences\n3. Back up both remote drafts (read-only)\n4. Previous verified lifecycle / WinGet\n5. Future destinations\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0': return
            if n=='4': native.menu();continue
            if n=='5': print('\n'.join(paths.FUTURE));continue
            root=native.profile.load_profile()
            if n=='1':
                a=choose('du05int5r3-native-commit','Repair commit'); b=choose('du05int5-ci-evidence','Native CI evidence'); parent=input('Existing output parent [Downloads]: ').strip() or str(Path.home()/'Downloads'); r=assemble(root,a,b,parent,input('Type ASSEMBLE CURRENT DISTRIBUTION: ').strip())
            elif n=='2': r=review(root,choose('du05int6-assembly','Current assembly'))
            elif n=='3': r=drafts.backup_drafts(root,input('Existing backup parent [Downloads]: ').strip() or str(Path.home()/'Downloads'),input('Type BACK UP BOTH REVIEWED DRAFTS: ').strip())
            else: continue
            print(json.dumps(r,indent=2,ensure_ascii=False))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e: print('Blocked:',e)
