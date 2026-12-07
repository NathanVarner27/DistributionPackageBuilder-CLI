"""INT10D1: automatic evidence selection and scoped owner review. No publication authority."""
import json, os, re, subprocess
from pathlib import Path
from datetime import datetime, timezone
from . import safety_v32 as old
from .distribution_safety import SafetyError, digest
v=old.v; p=old.p; pub=old.pub
PREFIXES=('du05int6-assembly','du05int6r1-draft-backup','du05int7-draft-stage','du05int7r1-promotion','du05int7final-cleanup')
MIN_TESTS=475

def candidates(prefix):
    state=v.root_path(v.state()); paths=sorted(state.glob(prefix+'-*.json'))
    if len(paths)>500:raise SafetyError('Receipt inventory exceeds review limit: '+prefix)
    for f in paths:
        try:yield f,p.receipts.receipt(f,prefix)
        except (SafetyError,OSError,ValueError,TypeError,KeyError):continue

def foundation():
    args=[]; sha=None
    for prefix in PREFIXES:
        rows=[(f,r) for f,r in candidates(prefix) if (sha is None or r.get('source_sha')==sha)]
        if len(rows)!=1:raise SafetyError('Missing or ambiguous foundational receipt: '+prefix+'; use previous lifecycle for explicit selection')
        f,r=rows[0]
        if sha is None:
            sha=r.get('source_sha')
            if not isinstance(sha,str) or not re.fullmatch('[0-9a-f]{40}',sha):raise SafetyError('Invalid assembly source SHA')
        args.append(str(f))
    return args

def regression():
    rows=[]
    for f,_ in candidates('du05int8r1-regression'):
        try:
            r=old.lifecycle.regression_evidence(f)
            if r['tests']>=MIN_TESTS and r['skipped']<=5:rows.append((r['tests'],f.stat().st_mtime_ns,f.name,str(f)))
        except (SafetyError,OSError,ValueError,TypeError,KeyError):continue
    if not rows:raise SafetyError('No valid current full regression receipt; expected at least '+str(MIN_TESTS)+' tests with verified log')
    return max(rows)[-1]

def scan_receipt(plan):
    rows=[];now=datetime.now(timezone.utc);h=pub.fingerprint(plan)
    for f,r in candidates('du05int10c-scoped-scans'):
        try:
            if any(r.get(k)!=x for k,x in [('repository',plan['repository']),('source_sha',plan['source_sha']),('plan_sha256',h)]):continue
            t=datetime.fromisoformat(r['checked_at'])
            if t.tzinfo is None or t>now:continue
            for scope in ('source','artifacts'):
                row=r[scope];counts=row['structured_counts'];row['database']['freshness_within_local_policy'];row['scanner_exits_ok'];row['structured_trivy_exit'];counts['high_or_critical'];counts['secrets']
            rows.append((t,f.name,str(f)))
        except (ValueError,TypeError,KeyError):continue
    if not rows:raise SafetyError('No scoped scanner receipt matches the current source and publication plan')
    return max(rows)[-1]

def discover(root):
    args=foundation();plan=pub.preview(root,*args);reg=regression();scan=scan_receipt(plan)
    return args,plan,reg,scan

def automatic_index(root,approval):
    if approval!='REVIEW DISCOVERED EVIDENCE':raise SafetyError('Explicit evidence review approval required')
    args,plan,reg,scan=discover(root)
    print('Selected regression: '+Path(reg).name,flush=True);print('Selected scanner: '+Path(scan).name,flush=True)
    result=old.review_index(root,args,reg,scan,'REVIEW CURRENT ACCEPTANCE BLOCKERS')
    if result['plan_sha256']!=pub.fingerprint(plan):raise SafetyError('Publication plan changed during discovery')
    return result

def reviewable(root,args,plan):
    """Scoped machine evidence, not a completed security decision."""
    if plan.get('canonical_readback_verified')!=3 or len(plan.get('assets',{}))!=3:raise SafetyError('Canonical inventory incomplete')
    a=p.receipts.receipt(args[0],PREFIXES[0]);source,inventory=old.prior.exact_stage(root,a)
    if not inventory:raise SafetyError('Exact stage is empty')
    h=pub.fingerprint(plan)
    return {'repository':plan['repository'],'source_sha':plan['source_sha'],'plan_sha256':h,'evidence':{
        'S01':{'canonical_asset_count':3,'asset_inventory_sha256':pub.fingerprint(plan['assets'])},
        'S02':{'verified_repository':plan['repository'],'source_sha':plan['source_sha']},
        'S05':{'source_sha':plan['source_sha'],'asset_inventory_sha256':pub.fingerprint(plan['assets'])},
        'S06':{'stage_files':len(inventory),'stage_inventory_sha256':pub.fingerprint(inventory)},
        'S07':{'attested_formats':['zip','exe'],'scope':'ProjectShell GitHub release ZIP and EXE only; MSIX excluded'}},'outstanding':['S03','S04','S08','S09','S10','S11','S12','S13'],'scope':'Current ProjectShell release only; not global control or destination acceptance','formal_accepted':0,'release_ready':False,'public_mutations':False}

def scoped_review(root,approval,ask=input):
    if approval!='PREPARE SCOPED CONTROL REVIEW':raise SafetyError('Explicit review approval required')
    args=foundation();plan=pub.preview(root,*args);dossier=reviewable(root,args,plan)
    print(json.dumps(dossier,indent=2),flush=True)
    decisions={}
    for k in dossier['evidence']:
        answer=ask('Review '+k+' for this release only [A=accept evidence, D=defer]: ').strip().upper()
        if answer not in ('A','D'):raise SafetyError('Use A or D for '+k+'; no review saved')
        decisions[k]=answer=='A'
    if ask('Type SAVE SCOPED CONTROL REVIEW: ').strip()!='SAVE SCOPED CONTROL REVIEW':raise SafetyError('Review not saved')
    if pub.preview(root,*args)!=plan or reviewable(root,args,plan)!=dossier:raise SafetyError('Evidence changed before saving')
    dossier['scoped_owner_evidence_decisions']=decisions;dossier['scoped_evidence_accepted']=sum(decisions.values());dossier['record']=v.save('du05int10d-scoped-review',dossier);return dossier

def menu():
    while True:
        print('\nDBP INT10D1 | automatic evidence and scoped review | publication locked\n1. Automatically discover and review current evidence\n2. Review five supported controls for current release only\n3. Previous INT10C lifecycle\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0':return
            if n=='3':old.menu();continue
            if n not in ('1','2'):continue
            root=p.native.profile.load_profile()
            out=automatic_index(root,input('Type REVIEW DISCOVERED EVIDENCE: ').strip()) if n=='1' else scoped_review(root,input('Type PREPARE SCOPED CONTROL REVIEW: ').strip())
            print(json.dumps(out,indent=2))
        except SafetyError as e:
            # Only display fixed own messages; old errors may contain private paths.
            msg=str(e); safe_prefixes=('Missing or ambiguous foundational receipt:','Invalid assembly source SHA','No valid current full regression receipt','No scoped scanner receipt','Explicit evidence review approval required','Explicit review approval required','Publication plan changed during discovery','Canonical inventory incomplete','Exact stage is empty','Use A or D for','Review not saved','Evidence changed before saving','Receipt inventory exceeds review limit:')
            print('Blocked: '+(msg if msg.startswith(safe_prefixes) else 'Existing source, draft or evidence validation failed')+'; no publication performed')
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):print('Blocked: unreadable evidence or tool failure; no publication performed')
