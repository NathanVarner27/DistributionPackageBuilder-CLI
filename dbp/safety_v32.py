"""Current scoped scan evidence. No public execution authority."""
import json, os, shutil, subprocess, tempfile
from pathlib import Path
from datetime import datetime, timezone
from . import safety_v31 as old, safety_v28 as lifecycle, safety_v27 as prior
from .distribution_safety import SafetyError, digest
v=old.v; p=lifecycle.p; pub=lifecycle.pub

def trivy_counts(report):
    if not isinstance(report,dict) or report.get('SchemaVersion')!=2:raise SafetyError('Unsupported Trivy schema')
    rows=report.get('Results'); rows=[] if rows is None else rows
    if not isinstance(rows,list) or len(rows)>5000:raise SafetyError('Invalid result inventory')
    counts={'targets':len(rows),'high_or_critical':0,'vulnerabilities':0,'secrets':0,'classes':{}}
    for row in rows:
        if not isinstance(row,dict) or not isinstance(row.get('Target'),str) or not row['Target']:raise SafetyError('Missing target')
        cls=row.get('Class'); cls=cls if cls in ('os-pkgs','lang-pkgs','secret','config','license') else 'other'
        counts['classes'][cls]=counts['classes'].get(cls,0)+1
        for field,key in [('Vulnerabilities','vulnerabilities'),('Secrets','secrets')]:
            vals=row.get(field); vals=[] if vals is None else vals
            if not isinstance(vals,list) or any(not isinstance(x,dict) for x in vals):raise SafetyError('Malformed findings')
            counts[key]+=len(vals)
            if field=='Vulnerabilities':
                if any(x.get('Severity') not in ('UNKNOWN','LOW','MEDIUM','HIGH','CRITICAL') for x in vals):raise SafetyError('Unknown severity')
                counts['high_or_critical']+=sum(x['Severity'] in ('HIGH','CRITICAL') for x in vals)
    return counts|{'empty_results_require_review':not rows,'coverage_verified':False}

def scanner_scope(root):
    root=v.root_path(root); before=v.inventory(root)
    if not before:raise SafetyError('Empty scope')
    db=old.scanner_metadata('REVIEW SCANNER METADATA')['database']
    if db['freshness_within_local_policy'] is not True:raise SafetyError('Refresh expired database before scanning')
    scans=v.scanners(root)
    with tempfile.TemporaryDirectory(prefix='dbp-coverage-') as t:
        t=Path(t); config=t/'trivy.yaml';config.write_text('{}',encoding='utf8');ignore=t/'ignore';ignore.write_text('',encoding='utf8');out=t/'report.json'
        env={k:x for k,x in os.environ.items() if not k.upper().startswith('TRIVY_')}
        r=v.run('trivy',['fs','--config',str(config),'--ignorefile',str(ignore),'--skip-db-update','--skip-java-db-update','--offline-scan','--skip-check-update','--scanners','vuln,secret','--format','json','--output',str(out),'--exit-code','1',str(root)],cwd=t,env=env,timeout=900,discard=True)
        if not out.is_file() or out.stat().st_size>32*1024**2:raise SafetyError('Structured report unavailable or oversized')
        counts=trivy_counts(json.loads(out.read_text(encoding='utf8'))); h=digest(out)
    if old.scanner_metadata('REVIEW SCANNER METADATA')['database']!=db or v.inventory(root)!=before:raise SafetyError('Database or scan scope changed')
    return {'files':len(before),'inventory_sha256':pub.fingerprint(before),'database':db,'scanner_exits_ok':p.scan_ok(scans),'tools':scans['tools'],'structured_trivy_exit':r.returncode,'structured_report_sha256':h,'structured_counts':counts,'coverage_verified':False,'publisher_verified':False}

def current_scans(root,args,approval):
    if approval!='RUN CURRENT SCOPED SCANS':raise SafetyError('Explicit scan approval required')
    plan=pub.preview(root,*args);a=p.receipts.receipt(args[0],'du05int6-assembly');folder=p.verify_folder(a['folder'],a['hashes']);source,inventory=prior.exact_stage(root,a)
    print('SCANNING: exact committed source',flush=True);src=scanner_scope(source)
    with tempfile.TemporaryDirectory(prefix='dbp-current-review-') as t:
        target=Path(t);unpack=target/'zip';unpack.mkdir();z=folder/p.ci.ZIP;exe=folder/p.ci.EXE
        prior.unpack_review(z,unpack)
        for n in prior.build.ZIP_FILES:
            if n!='Install-ProjectShell.exe' and digest(unpack/n)!=digest(source/n):raise SafetyError('ZIP source mismatch')
        shutil.copyfile(exe,target/p.ci.EXE)
        if digest(target/p.ci.EXE)!=plan['assets'][p.ci.EXE]['sha256'] or digest(z)!=plan['assets'][p.ci.ZIP]['sha256']:raise SafetyError('Artifact changed')
        binaries=(target/p.ci.EXE,unpack/'Install-ProjectShell.exe'); hashes={f.name:digest(f) for f in binaries}
        print('SCANNING: expanded ZIP and standalone EXE',flush=True);artifacts=scanner_scope(target)
        if any(digest(f)!=hashes[f.name] for f in binaries):raise SafetyError('Binary changed')
    if prior.exact_stage(root,a)[1]!=inventory or pub.preview(root,*args)!=plan:raise SafetyError('Source or plan changed')
    result={'repository':plan['repository'],'source_sha':plan['source_sha'],'plan_sha256':pub.fingerprint(plan),'checked_at':datetime.now(timezone.utc).isoformat(),'source':src,'artifacts':artifacts,'binary_hashes':hashes,'coverage_verified':False,'formal_accepted':0,'release_ready':False,'public_mutations':False,'scope':'Fresh scoped scans and structured counts; independent coverage and publisher review outstanding'}
    result['record']=v.save('du05int10c-scoped-scans',result);return result

def review_index(root,args,regression,scans,approval):
    if approval!='REVIEW CURRENT ACCEPTANCE BLOCKERS':raise SafetyError('Explicit review approval required')
    plan=pub.preview(root,*args);h=pub.fingerprint(plan);test=lifecycle.regression_evidence(regression)
    if test['tests']<456:raise SafetyError('Current regression required')
    scan=p.receipts.receipt(scans,'du05int10c-scoped-scans')
    if any(scan.get(k)!=x for k,x in [('repository',plan['repository']),('source_sha',plan['source_sha']),('plan_sha256',h)]):raise SafetyError('Scanner receipt plan mismatch')
    db=old.scanner_metadata('REVIEW SCANNER METADATA')['database']; checked=datetime.fromisoformat(scan['checked_at']);now=datetime.now(timezone.utc)
    current=checked.tzinfo is not None and 0<=(now-checked).total_seconds()<=86400 and db['freshness_within_local_policy'] is True
    for scope in ('source','artifacts'):
        row=scan[scope];counts=row['structured_counts'];current=current and row['database']==db and row['scanner_exits_ok'] is True and row['structured_trivy_exit']==0 and counts['high_or_critical']==0 and counts['secrets']==0
    blockers={k:'Formal review outstanding' for k in pub.CONTROLS};blockers.update(S04='Current scoped scanner execution recorded; coverage and publisher review outstanding' if current else 'Scanner evidence stale, failed or findings require review',S08='Independent binary review outstanding',S09='Public execution remains locked',S11='Actual missing dependency test outstanding',S12='Private receipt ACL/history review outstanding',S13='Destination executor acceptance outstanding')
    result={'repository':plan['repository'],'source_sha':plan['source_sha'],'plan_sha256':h,'regression':test,'current_scanner_execution_evidence':bool(current),'scanner_receipt_sha256':digest(scans),'controls':blockers,'formal_accepted':0,'destinations':[prior.destination_gate(d,{}) for d in prior.DESTINATIONS],'release_ready':False,'public_mutations':False}
    result['record']=v.save('du05int10c-acceptance-index',result);return result

def menu():
    while True:
        print('\nDBP INT10C | scoped safety evidence | publication locked\n1. Run fresh scoped source and artifact scanner examination\n2. Review current acceptance blockers against scanner and regression receipts\n3. Previous INT10B lifecycle\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0':return
            if n=='3':old.menu();continue
            if n not in ('1','2'):continue
            root=p.native.profile.load_profile();args=prior.choose_args()
            if n=='1':out=current_scans(root,args,input('Type RUN CURRENT SCOPED SCANS: ').strip())
            else:out=review_index(root,args,p.choose('du05int8r1-regression','Latest successful regression'),p.choose('du05int10c-scoped-scans','Current scoped scans'),input('Type REVIEW CURRENT ACCEPTANCE BLOCKERS: ').strip())
            print(json.dumps(out,indent=2))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked: scoped evidence unavailable or invalid; no publication performed ('+type(e).__name__+')')
