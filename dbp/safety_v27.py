"""INT8 acceptance collector. Never promotes evidence into owner acceptance."""
import hashlib, json, os, re, shutil, subprocess, sys, tempfile, zipfile
from datetime import datetime, timezone
from pathlib import Path
from . import safety_v26 as pub, safety_v4_bc3b as build, safety_v3 as v
from .distribution_safety import SafetyError, digest
p=pub.p
DESTINATIONS=('local','github-release','ghcr','winget','microsoft-store')
POLICIES={'POL-01':'Verified unsigned GitHub installer allowed only after security review and explicit approval','POL-02':'Verified unsigned GHCR distribution allowed with explicit disclosure','POL-03':'Store identity, applicable signing and certification mandatory','POL-04':'Shared controls mandatory; destination-specific blockers independent','POL-05':'Consolidated acceptance workflow','POL-06':'Generalization required'}

def destination_gate(destination, controls, *, signed=False, unsigned_approved=False, disclosed=False, store_identity=False, store_certified=False, public_url=False, identifier_verified=False, adapter_accepted=False):
    """Pure shared decision function; not itself authorization or a remote executor."""
    if destination not in DESTINATIONS: raise SafetyError('Unknown destination')
    missing=[x for x in pub.CONTROLS if controls.get(x) is not True]
    blockers=['Unaccepted shared control '+x for x in missing]
    if not adapter_accepted: blockers.append('Destination adapter acceptance outstanding')
    if destination in ('github-release','ghcr','winget') and not signed and not (unsigned_approved and disclosed): blockers.append('Unsigned artifact requires reviewed approval and disclosure')
    if destination=='microsoft-store':
        if not store_identity: blockers.append('Store production identity missing')
        if not signed: blockers.append('Applicable Store signing not verified')
        if not store_certified: blockers.append('Store certification not verified')
    if destination=='winget':
        if not public_url: blockers.append('Public installer URL not verified')
        if not identifier_verified: blockers.append('Package identifier not verified')
    return {'destination':destination,'eligible':not blockers,'blockers':blockers}

def exact_stage(root, assembly):
    b=p.receipts.receipt(assembly['local_build'],'projectshell-build')
    s=p.receipts.receipt(b['stage_record'],'stage')
    if s['repository']!=assembly['repository'] or s['source_sha']!=assembly['source_sha'] or b['source_sha_claim']!=s['source_sha'] or Path(s['source_repo']).resolve()!=Path(root).resolve(): raise SafetyError('Stage provenance mismatch')
    source=v.root_path(s['stage']); actual=build.validate(source,root,s['source_sha'])
    if actual!=s['inventory']: raise SafetyError('Stage inventory drift')
    return source,actual

def unpack_review(zpath, target):
    report=v.inspect_archive(zpath)
    unexpected=[f for f in report['findings'] if f['rule']!='binary-not-fully-inspected']
    if unexpected: raise SafetyError('Archive has unresolved nonbinary findings')
    with zipfile.ZipFile(zpath) as z:
        entries=z.infolist(); names=[i.filename for i in entries]
        if set(names)!=set(build.ZIP_FILES) or len(names)!=len(build.ZIP_FILES) or sum(i.file_size for i in entries)>64*1024**2: raise SafetyError('Unexpected ZIP inventory')
        for i in entries:
            if i.is_dir() or i.file_size>16*1024**2: raise SafetyError('Unexpected archive entry')
            (target/i.filename).write_bytes(z.read(i))
    return report

def test_suite(runtime):
    """Run all installed tests; preserve complete local diagnostics and precise counts."""
    env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',PYTHONUTF8='1',GIT_TERMINAL_PROMPT='0')
    env['PATH']=str(Path(v.resolve('git')).parent)+os.pathsep+env.get('PATH','')
    local=v.state(); local.mkdir(parents=True,exist_ok=True)
    fd,log=tempfile.mkstemp(prefix='du05int8r1-full-regression-',suffix='.txt',dir=local)
    with os.fdopen(fd,'wb') as f:
        try:
            r=subprocess.run([sys.executable,'-B','-m','unittest','discover','-s','tests','-p','test*.py','-v'],cwd=runtime,env=env,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,timeout=900)
            code=r.returncode
        except subprocess.TimeoutExpired:
            f.write(b'\nDBP: regression suite timed out\n'); code=124
    data=Path(log).read_text(encoding='utf8',errors='replace')
    counts=re.findall(r'^Ran (\d+) tests? in .*$',data,re.M)
    count=int(counts[-1]) if counts else 0
    summary=re.findall(r'^(?:OK|FAILED)(?: \(.*\))?$',data,re.M)
    summary=summary[-1] if summary else ''
    def tally(name):
        m=re.search(r'\b'+name+r'=(\d+)',summary);return int(m.group(1)) if m else 0
    failures,errors,skipped,expected,unexpected=(tally(k) for k in ('failures','errors','skipped','expected failures','unexpected successes'))
    ok=code==0 and count>=413 and summary.startswith('OK') and not failures and not errors and not unexpected
    result={'exit':code,'tests':count,'passed':ok,'successful_tests':max(0,count-failures-errors-skipped-expected-unexpected) if summary else None,'failures':failures,'errors':errors,'skipped':skipped,'expected_failures':expected,'unexpected_successes':unexpected,'minimum_expected_tests':413,'summary':summary,'failure_ids':re.findall(r'^(?:FAIL|ERROR): (.*)$',data,re.M),'log':log,'log_sha256':digest(log),'scope':'Full installed DBP regression suite; legacy success paths use test-only mocks; not independent publication acceptance'}
    result['record']=v.save('du05int8r1-regression',result)
    return result

def collect(root,args,approval):
    if approval!='RUN CONSOLIDATED SAFETY EVIDENCE': raise SafetyError('Explicit evidence collection approval required')
    plan=pub.preview(root,*args); assembly=p.receipts.receipt(args[0],'du05int6-assembly'); folder=p.verify_folder(assembly['folder'],assembly['hashes'])
    result={'repository':plan['repository'],'source_sha':plan['source_sha'],'plan_sha256':pub.fingerprint(plan),'collected_utc':datetime.now(timezone.utc).isoformat(),'policies':POLICIES,'checks':{},'formal_accepted':0,'public_mutations':False,'release_ready':False}
    def step(name,fn):
        print('EVIDENCE:',name,flush=True)
        try: result['checks'][name]={'completed':True,'evidence':fn()}
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e: result['checks'][name]={'completed':False,'error_type':type(e).__name__,'reason':'Check failed; inspect selected evidence locally'}
        result['checkpoint']=v.save('du05int8-evidence',result)
    def source_check():
        source,inventory=exact_stage(root,assembly); report=v.local_scan(source); scans=v.scanners(source)
        if build.validate(source,root,plan['source_sha'])!=inventory: raise SafetyError('Source changed during review')
        return {'files':len(inventory),'local_findings':report['findings'],'scanners':scans,'scanner_exits_ok':p.scan_ok(scans)}
    def binary_check():
        source,inventory=exact_stage(root,assembly)
        with tempfile.TemporaryDirectory(prefix='dbp-acceptance-') as t:
            target=Path(t); unpack=target/'zip'; unpack.mkdir(); archive=unpack_review(folder/p.ci.ZIP,unpack)
            for n in build.ZIP_FILES:
                if n!='Install-ProjectShell.exe' and digest(unpack/n)!=digest(source/n): raise SafetyError('ZIP source mismatch')
            standalone=target/p.ci.EXE; shutil.copyfile(folder/p.ci.EXE,standalone)
            if digest(standalone)!=plan['assets'][p.ci.EXE]['sha256']: raise SafetyError('Installer hash mismatch')
            hashes={f.name:digest(f) for f in (standalone,unpack/'Install-ProjectShell.exe')}
            pe={}
            for f in (standalone,unpack/'Install-ProjectShell.exe'):
                r=subprocess.run([sys.executable,str(source/'scripts/check-installer-pe.py'),str(f)],cwd=source,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60); pe[f.name]=r.returncode
            scans=v.scanners(target); local=v.local_scan(target,artifact=True)
            if any(digest(f)!=hashes[f.name] for f in (standalone,unpack/'Install-ProjectShell.exe')): raise SafetyError('Binary changed during review')
            if build.validate(source,root,plan['source_sha'])!=inventory: raise SafetyError('Source changed during binary review')
            return {'pe_exit':pe,'zip_source_equivalence':True,'binary_hashes':hashes,'archive':archive,'scanners':scans,'scanner_exits_ok':p.scan_ok(scans),'local_findings':local['findings'],'independent_binary_review_completed':False}
    def deps_check():
        d=v.deps(); return {k:{x:y for x,y in val.items() if x!='path'} for k,val in d.items()}
    step('exact_source_and_fresh_scan',source_check)
    step('expanded_zip_and_native_binary_scan',binary_check)
    step('installed_regression_suite',lambda:test_suite(Path(__file__).resolve().parent.parent))
    step('dependency_probes',deps_check)
    def final_check():
        if pub.preview(root,*args)!=plan: raise SafetyError('Publication plan drift')
        return {'plan_unchanged':True,'canonical_readback':3}
    step('final_remote_and_local_reverification',final_check)
    result['destination_status']=[destination_gate(d,{}) for d in DESTINATIONS]
    result['remaining']=['Independent binary review and scanner freshness/coverage review','Release notes review','Live missing-dependency Catalogue acceptance','Privacy/history acceptance','Shared gate integration with all destination executors','Formal control acceptance and explicit publication authorization']
    result['record']=v.save('du05int8-consolidated',result);return result

def choose_args():
    return [p.choose(prefix,label) for prefix,label in [('du05int6-assembly','Assembly'),('du05int6r1-draft-backup','Backup'),('du05int7-draft-stage','Staged upload'),('du05int7r1-promotion','Promotion'),('du05int7final-cleanup','Cleanup')]]

def menu():
    while True:
        print('\nDBP INT8R1 | consolidated acceptance | publication gated\n1. Run consolidated technical evidence collection\n2. Review approved destination policies and blockers\n3. Review current release notes (read-only)\n4. Existing GitHub release workflow\n5. Previous distribution lifecycle\n6. Run full regression suite only (retain diagnostic log)\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0':return
            if n=='6':
                if input('Type RUN FULL REGRESSION SUITE: ').strip()!='RUN FULL REGRESSION SUITE': raise SafetyError('Explicit local testing approval required')
                print(json.dumps(test_suite(Path(__file__).resolve().parent.parent),indent=2));continue
            if n=='4':pub.menu();continue
            if n=='5':pub.old.menu();continue
            if n=='2':print(json.dumps({'policies':POLICIES,'destinations':[destination_gate(d,{}) for d in DESTINATIONS]},indent=2));continue
            if n not in ('1','3'):continue
            root=p.native.profile.load_profile(); args=choose_args()
            if n=='1':print(json.dumps(collect(root,args,input('Type RUN CONSOLIDATED SAFETY EVIDENCE: ').strip()),indent=2))
            else:
                plan=pub.preview(root,*args); _,_,_,now=pub.stage.context(root,args[0],args[1]); body=now['body'] or ''
                if hashlib.sha256(body.encode('utf8')).hexdigest()!=plan['notes_sha256']: raise SafetyError('Notes changed')
                print('Release notes (review locally; no acceptance recorded):\n'+body)
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked:',e)
