"""Finalization workflow: historical evidence is never a release authorization."""
import json,re,sys,time,threading,subprocess
from pathlib import Path
from contextlib import contextmanager
from . import safety_v35 as old
from .distribution_safety import SafetyError,digest
from .core import GPBError
NAMES=('Receipt permissions','Scanner identities','Scanner positive controls','Binary dossier','Catalogue handoff','Destination plans','Repository and CI','Store prerequisites','WinGet validation','Local OCI roundtrip')

def progress(message):
    print(message,file=sys.stderr,flush=True)

@contextmanager
def activity(label,interval=15):
    started=time.monotonic();stop=threading.Event();progress(label+' — starting')
    def beat():
        while not stop.wait(interval):progress(f'{label} — still running ({int(time.monotonic()-started)}s elapsed)')
    thread=threading.Thread(target=beat,daemon=True);thread.start()
    try:yield
    finally:stop.set();thread.join();progress(f'{label} — returned after {int(time.monotonic()-started)}s')

def checked_receipt(path):
    f=old.paths.regular(path)
    if f.parent.resolve()!=old.v.state().resolve() or not re.fullmatch(r'du05(?:consolidated-(?:evidence|checkpoint)|finalization-(?:evidence|checkpoint))-[a-z0-9_]+\.json',f.name):raise SafetyError('Select a local consolidated or finalization receipt')
    h=digest(f);r=old.paths.readjson(f)
    if digest(f)!=h:raise SafetyError('Receipt changed while reading')
    if r.get('formal_accepted')!=0 or r.get('release_ready') is not False or r.get('public_mutations') is not False:raise SafetyError('Unexpected receipt authority')
    if not isinstance(r.get('repository'),str) or not re.fullmatch('[a-f0-9]{64}',r.get('plan_sha256','')):raise SafetyError('Receipt identity invalid')
    rows=r.get('results');
    if not isinstance(rows,dict) or not rows or not set(rows)<=set(map(str,range(1,11))):raise SafetyError('Receipt examination inventory invalid')
    for k,row in rows.items():
        if not isinstance(row,dict) or row.get('status') not in ('evidence collected','blocked','historical evidence'):raise SafetyError('Receipt examination status invalid')
        if row['status']!='blocked':
            d=row.get('data');
            if not isinstance(d,dict) or d.get('plan_sha256',r['plan_sha256'])!=r['plan_sha256'] or d.get('repository',r['repository'])!=r['repository']:raise SafetyError('Receipt examination identity mismatch')
    return f,h,r

def historical(path):
    f,h,r=checked_receipt(path);rows=r['results'];return {'repository':r['repository'],'plan_sha256':r['plan_sha256'],'receipt':f.name,'receipt_sha256':h,'examinations':[{'number':i,'name':name,'status':rows.get(str(i),{}).get('status','not recorded')} for i,name in enumerate(NAMES,1)],'recorded_evidence_count':sum(x['status'] in ('evidence collected','historical evidence') for x in rows.values()),'scope':'Historical local record only; no freshness, authenticity or current eligibility certification','formal_accepted':0,'release_ready':False,'public_mutations':False}

def latest():
    # Explicitly refuse ambiguous plans rather than silently choosing across releases.
    state=old.v.root_path(old.v.state());rows=[]
    for f in state.glob('du05consolidated-evidence-*.json'):
        try:
            _,_,r=checked_receipt(f);rows.append((f.stat().st_mtime_ns,f.name,f,r))
        except (SafetyError,OSError,ValueError,TypeError,KeyError):continue
    if not rows:raise SafetyError('No consolidated examination receipt found')
    if len({(x[3]['repository'],x[3]['plan_sha256']) for x in rows})!=1:raise SafetyError('Multiple release plans; select exact receipt')
    return max(rows)[2]

def run_selected(root,selected,catalogue=None,resume=None):
    if not selected or len(set(selected))!=len(selected) or any(type(n) is not int or n not in range(1,11) for n in selected):raise SafetyError('Invalid examination selection')
    with activity('Preflight: revalidate current release plan'):
        args=old.discovery.foundation();plan=old.pub.preview(root,*args)
    ident={'repository':plan['repository'],'plan_sha256':old.pub.fingerprint(plan)};results={};origin=None
    if resume:
        f,h,r=checked_receipt(resume)
        if any(r[k]!=ident[k] for k in ident):raise SafetyError('Checkpoint does not match current plan')
        origin={'receipt':f.name,'sha256':h}
        for k,row in r['results'].items():
            if row['status']!='blocked':results[k]={'status':'historical evidence','data':row['data']}
    dispatch={1:lambda:old.history(root),2:old.tools,3:old.positive_controls,4:lambda:old.binary_dossier(root),5:lambda:old.catalogue_evidence(catalogue),6:lambda:old.destinations(root),7:lambda:old.repository_evidence(root),8:lambda:old.store_preflight(root),9:lambda:old.winget_preflight(root),10:lambda:old.oci_local(root)}
    def snapshot():return dict(ident,selected=selected,results=results,previous_receipt=origin,formal_accepted=0,public_mutations=False,release_ready=False)
    for i,n in enumerate(selected,1):
        k=str(n)
        try:
            with activity(f'[{i}/{len(selected)}] {NAMES[n-1]}'):
                data=dispatch[n]()
                if data.get('plan_sha256',ident['plan_sha256'])!=ident['plan_sha256'] or data.get('repository',ident['repository'])!=ident['repository']:raise SafetyError('Evidence identity changed')
            results[k]={'status':'evidence collected','data':data}
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
            results[k]={'status':'blocked','reason':type(e).__name__+'; individual examination required'}
        record=old.v.save('du05finalization-checkpoint',snapshot());progress(f'[{i}/{len(selected)}] {results[k]["status"]}; checkpoint {Path(record).name}')
    out=snapshot();out['record']=old.v.save('du05finalization-evidence',out);return out

def review_packet(root,receipt):
    f,h,r=checked_receipt(receipt)
    with activity('Revalidate current plan for review packet'):
        args=old.discovery.foundation();plan=old.pub.preview(root,*args)
    if r['repository']!=plan['repository'] or r['plan_sha256']!=old.pub.fingerprint(plan):raise SafetyError('Evidence does not match current plan')
    if digest(f)!=h:raise SafetyError('Evidence receipt changed')
    # Never accept declarations, or make a historical receipt current by copying it.
    template=old.pub.acceptance_template(plan)
    packet={'repository':plan['repository'],'source_sha':plan['source_sha'],'plan_sha256':r['plan_sha256'],'evidence_receipt':f.name,'evidence_sha256':h,'historical_examinations':historical(f)['examinations'],'assets':plan['assets'],'acceptance_template':template,'external_requirements':['Authenticated independent binary report for exact executable hashes','Authenticated scanner publisher provenance and scope-specific coverage','Actual isolated missing-dependency test','Receipt effective-access and history review','Shared executor and destination acceptance','Explicit unsigned artifact policy and release notes review','Store production identity, applicable signing and certification'],'formal_accepted':0,'release_ready':False,'public_mutations':False}
    packet['record']=old.v.save('du05finalization-review-packet',packet);return packet

def menu():
    while True:
        print('\nDBP finalization | evidence reuse and progress | publication locked\n1. Summarize existing consolidated evidence (local only)\n2. Run selected examinations with live progress\n3. Resume or refresh selected examinations using an existing checkpoint\n4. Prepare current-plan formal review packet\n5. Previous consolidated lifecycle\n0. Return',flush=True)
        try:
            n=input('Number: ').strip()
            if n=='0':return
            if n=='5':old.menu();continue
            if n not in ('1','2','3','4'):print('Invalid selection');continue
            if n=='1':out=historical(latest())
            else:
                root=old.discovery.p.native.profile.load_profile()
                if n=='4':
                    f=input('Evidence receipt path [blank = latest consolidated]: ').strip().strip('"')
                    if input('Type PREPARE FORMAL REVIEW PACKET: ').strip()!='PREPARE FORMAL REVIEW PACKET':continue
                    out=review_packet(root,f or latest())
                else:
                    resume=input('Existing checkpoint or evidence receipt path: ').strip().strip('"') if n=='3' else None
                    if n=='3' and not resume:raise SafetyError('Explicit checkpoint required')
                    selected=old.parse_selection(input('Examinations to execute or refresh [all, 1-10]: '));folder=input('Catalogue folder: ').strip().strip('"') if 5 in selected else None
                    if input('Type RUN TECHNICAL EXAMINATIONS: ').strip()!='RUN TECHNICAL EXAMINATIONS':continue
                    out=run_selected(root,selected,folder,resume)
            print(json.dumps(out,indent=2),flush=True)
        except (EOFError,KeyboardInterrupt):print('Cancelled; completed checkpoints retained; no publication performed');return
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked: '+type(e).__name__+'; check evidence or current plan; no publication performed')
