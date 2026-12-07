"""Generic saved-profile security evidence; no publication authority."""
import json, shutil, tempfile, subprocess
from datetime import datetime, timezone, timedelta
from pathlib import Path
from . import safety_v40 as profiles, safety_v32 as scans, safety_v4 as blobs, safety_v31 as metadata
from .distribution_safety import SafetyError, digest
from .core import GPBError
v=profiles.m.v
TOOLS=('gitleaks','trivy','syft','MpCmdRun')
PREFIX='du05ude11-security-'

def tool_hashes():
    return {n:digest(v.resolve(n)) for n in TOOLS}

def identity(profile,folder):
    r,p=profiles.load_profile(profile)
    if not profiles.exact_folder(folder,p):raise SafetyError('Artifact inventory changed')
    root=v.root_path(r['source_folder'])
    a=v.v2.audit(root,True)
    if a['repository'].casefold()!=p['repository'].casefold() or a['head']!=p['source_sha'] or a['dirty'] or not a.get('head_matches_remote'):raise SafetyError('Saved source no longer synchronized')
    return root,p

def binding(p):
    return {k:p[k] for k in ('repository','source_sha','version','git_tag','workflow','artifacts','checksum_file')}

def scan_pass(row):
    c=row['structured_counts']
    return row['scanner_exits_ok'] is True and row['structured_trivy_exit']==0 and c['high_or_critical']==0 and c['secrets']==0 and row['database']['freshness_within_local_policy'] is True

def collect(profile,folder,approval):
    if approval!='RUN PROFILE SECURITY EXAMINATION':raise SafetyError('Explicit scan approval required')
    root,p=identity(profile,folder)
    prep=profiles.prepare_saved(profile,folder,['local'],'REVIEW SAVED DISTRIBUTION')
    if binding(prep['plan'])!=binding(p):raise SafetyError('Fresh attestation plan mismatch')
    before=tool_hashes(); db=metadata.scanner_metadata('REVIEW SCANNER METADATA')['database']
    if db['freshness_within_local_policy'] is not True:raise SafetyError('Refresh Trivy database before examination')
    with tempfile.TemporaryDirectory(prefix='dbp-profile-security-') as td:
        base=Path(td);source=base/'source'; artifacts=base/'artifacts';artifacts.mkdir()
        exact=blobs.extract(root,p['source_sha'],source)
        local=v.local_scan(source)
        print('SCANNING 1/2: exact committed source',flush=True)
        with profiles.m.progress.activity('Source scanners'):
            src=scans.scanner_scope(source)
        if blobs.validate(source,root,p['source_sha'])!=exact:raise SafetyError('Source scope changed')
        for row in p['artifacts']:
            f=artifacts/row['name'];shutil.copyfile(Path(folder)/row['name'],f)
            if digest(f)!=row['sha256']:raise SafetyError('Artifact copy mismatch')
        print('SCANNING 2/2: exact distribution files',flush=True)
        with profiles.m.progress.activity('Distribution scanners'):
            art=scans.scanner_scope(artifacts)
        if {f.name:digest(f) for f in artifacts.iterdir()}!={r['name']:r['sha256'] for r in p['artifacts']}:raise SafetyError('Artifact scope changed')
    if identity(profile,folder)[1]!=p or tool_hashes()!=before or metadata.scanner_metadata('REVIEW SCANNER METADATA')['database']!=db or src['database']!=db or art['database']!=db:raise SafetyError('Source, tools or database changed')
    result={'schema':'dbp-profile-security-v1','profile':profile,'binding':binding(p),'checked_at':datetime.now(timezone.utc).isoformat(),'tool_hashes':before,'database':db,'source_files':len(exact),'source_local_findings':local['findings'],'source_scan':src,'artifact_scan':art,'scanner_execution_clean':scan_pass(src) and scan_pass(art) and not local['findings'],'archive_expansion_verified':False,'coverage_verified':False,'publisher_verified':False,'formal_accepted':0,'execution_authorized':False,'public_mutations':False,'release_ready':False}
    result['record']=v.save(PREFIX.rstrip('-'),result);return result

def freshness(checked,now):
    t=datetime.fromisoformat(checked)
    return t.tzinfo is not None and now.tzinfo is not None and timedelta(0)<=now-t<=timedelta(hours=24)

def recheck(profile,folder,receipt,approval):
    if approval!='RECHECK PROFILE SECURITY EVIDENCE':raise SafetyError('Explicit recheck approval required')
    r,f=profiles.private_record(receipt,PREFIX);h=digest(f);_,p=identity(profile,folder)
    if r['schema']!='dbp-profile-security-v1' or r['profile']!=profile or r['binding']!=binding(p) or r['execution_authorized'] is not False or r['public_mutations'] is not False:raise SafetyError('Evidence does not match selected profile')
    db=metadata.scanner_metadata('REVIEW SCANNER METADATA')['database']
    current=freshness(r['checked_at'],datetime.now(timezone.utc)) and r['tool_hashes']==tool_hashes() and r['database']==db and db['freshness_within_local_policy'] is True
    if digest(f)!=h:raise SafetyError('Receipt changed during review')
    return {'receipt_sha256':h,'binding_current':True,'metadata_current':bool(current),'recorded_scanner_execution_clean':r['scanner_execution_clean'] is True,'historical_authenticity_verified':False,'fresh_scan_performed':False,'coverage_verified':False,'execution_authorized':False,'release_ready':False,'public_mutations':False}

def menu(active):
    while True:
        print('\nUDE11 | saved-profile security evidence\n1. Run current source and distribution scans\n2. Recheck evidence identity and freshness\n3. Review missing dependencies through Catalogue (preview only)\n0. Return',flush=True)
        try:
            n=input('Number: ').strip()
            if n=='0':return
            if n=='3':out=v.catalogue_preview(input('Catalogue folder: ').strip().strip('"'))
            elif n in ('1','2'):
                if active is None:raise SafetyError('Select active profile in unified menu first')
                if n=='1':out=collect(*active,input('Type RUN PROFILE SECURITY EXAMINATION: ').strip())
                else:out=recheck(*active,input('Security receipt filename: ').strip(),input('Type RECHECK PROFILE SECURITY EVIDENCE: ').strip())
            else:continue
            print(json.dumps(out,indent=2),flush=True)
        except (EOFError,KeyboardInterrupt):return
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked: '+(str(e) if isinstance(e,SafetyError) else type(e).__name__),flush=True)
