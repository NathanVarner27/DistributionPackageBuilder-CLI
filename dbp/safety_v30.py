"""INT10A: bounded local evidence probes. No publication or installation authority."""
import json, re, struct, subprocess, tempfile, zipfile
from pathlib import Path
from . import safety_v3 as v, safety_v28 as old, safety_v27 as prior
from .distribution_safety import SafetyError, PATTERNS, digest, linked
p=old.p

def receipt_privacy(paths):
    if not 1<=len(paths)<=100: raise SafetyError('Select 1-100 local JSON receipts')
    state=v.root_path(v.state()); rows=[]; seen=set()
    for path in paths:
        f=p.paths.regular(path)
        if f.parent.resolve()!=state.resolve() or f.suffix!='.json' or f in seen: raise SafetyError('Only unique local DBP JSON receipts allowed')
        seen.add(f); h=digest(f); data=p.paths.readjson(f); findings={}
        def visit(x):
            if isinstance(x,dict):
                for k,val in x.items():
                    if re.fullmatch(r'(?i)(password|token|access_token|api_key|client_secret|authorization|credential)',k) and val not in (None,'',False): findings['sensitive-field']=findings.get('sensitive-field',0)+1
                    visit(k);visit(val)
            elif isinstance(x,list):
                for val in x:visit(val)
            elif isinstance(x,str):
                for name,pattern in PATTERNS.items():
                    if re.search(pattern,x.encode()):findings[name]=findings.get(name,0)+1
                if re.search(r'(?i)https?://[^/\s]+:[^/\s]+@',x):findings['credential-url']=findings.get('credential-url',0)+1
        visit(data)
        if digest(f)!=h:raise SafetyError('Receipt changed during review')
        rows.append({'receipt_sha256':h,'findings':findings})
    return {'receipts':rows,'count':len(rows),'privacy_findings_present':any(r['findings'] for r in rows),'scope':'Selected JSON only; paths are local privacy findings, no values exported; ACL/history not verified','formal_accepted':0,'release_ready':False}

def pe_structure(data):
    if len(data)<64 or data[:2]!=b'MZ':raise SafetyError('Invalid DOS header')
    off=struct.unpack_from('<I',data,60)[0]
    if off<64 or off+24>len(data) or data[off:off+4]!=b'PE\0\0':raise SafetyError('Invalid PE header')
    machine,count,_,_,_,opt,flags=struct.unpack_from('<HHIIIHH',data,off+4)
    start=off+24; table=start+opt
    if machine!=0x8664 or not 1<=count<=96 or opt<112 or table+40*count>len(data) or struct.unpack_from('<H',data,start)[0]!=0x20b:raise SafetyError('Invalid x64 PE optional/section headers')
    sections=[]; ranges=[]
    for i in range(count):
        s=table+40*i; rawsize,ptr=struct.unpack_from('<II',data,s+16); fl=struct.unpack_from('<I',data,s+36)[0]
        if rawsize and (ptr<table+40*count or ptr+rawsize>len(data) or any(ptr<b and a<ptr+rawsize for a,b in ranges)):raise SafetyError('Invalid or overlapping raw section')
        if rawsize:ranges.append((ptr,ptr+rawsize))
        sections.append({'raw_size':rawsize,'executable':bool(fl&0x20000000),'writable':bool(fl&0x80000000)})
    if not any(s['executable'] for s in sections):raise SafetyError('No executable section')
    return {'machine':'x64','sections':sections,'writable_executable_sections':sum(s['executable'] and s['writable'] for s in sections),'overlay_bytes':len(data)-max([table+40*count]+[b for a,b in ranges]),'independent_binary_review_completed':False}

def binary_evidence(root,args,approval):
    if approval!='INSPECT VERIFIED BINARIES':raise SafetyError('Explicit local inspection approval required')
    plan=old.pub.preview(root,*args); a=p.receipts.receipt(args[0],'du05int6-assembly'); folder=p.verify_folder(a['folder'],a['hashes']); rows=[]
    exe=p.paths.regular(folder/p.ci.EXE); z=p.paths.regular(folder/p.ci.ZIP)
    for f in (exe,z):
        if digest(f)!=plan['assets'][f.name]['sha256'] or f.stat().st_size>64*1024**2:raise SafetyError('Artifact identity or size mismatch')
    with tempfile.TemporaryDirectory(prefix='dbp-int10-') as t:
        target=Path(t); prior.unpack_review(z,target)
        for f in (exe,target/'Install-ProjectShell.exe'):
            if f.stat().st_size>16*1024**2:raise SafetyError('Binary size limit')
            h=digest(f); r=pe_structure(f.read_bytes()); r.update(name=f.name,sha256=h)
            if digest(f)!=h:raise SafetyError('Binary changed')
            rows.append(r)
    if old.pub.preview(root,*args)!=plan:raise SafetyError('Plan changed during inspection')
    return {'repository':plan['repository'],'source_sha':plan['source_sha'],'plan_sha256':old.pub.fingerprint(plan),'binaries':rows,'formal_accepted':0,'release_ready':False,'public_mutations':False,'scope':'Static PE bounds and permissions only; not behavioral or independent security review'}

def live_dependencies(folder,approval):
    if approval!='REVIEW LIVE DEPENDENCIES':raise SafetyError('Explicit preview approval required')
    before=v.deps(); missing=sorted(k for k,r in before.items() if r['status']=='missing')
    preview=v.catalogue_preview(folder); after=v.deps()
    if sorted(k for k,r in after.items() if r['status']=='missing')!=missing:raise SafetyError('Dependency availability changed; review again')
    expected=sorted({v.PACKAGE_IDS[k] for k in missing if k in v.PACKAGE_IDS})
    if expected and (preview.get('status')!='PREVIEW_VERIFIED' or preview.get('targets')!=expected or preview.get('action_performed') is not False):raise SafetyError('Catalogue preview does not cover detected missing dependencies')
    return {'missing':missing,'mapped_targets':expected,'manual_review':[k for k in missing if k not in v.PACKAGE_IDS],'actual_missing_dependency_preview':bool(expected),'preview_status':preview['status'],'installation_authorized':False,'formal_accepted':0,'release_ready':False}

def menu():
    while True:
        print('\nDBP INT10A | local acceptance evidence | publication locked\n1. Inspect verified ProjectShell PE structures\n2. Audit selected local receipt privacy\n3. Detect live missing dependencies and preview Catalogue\n4. Previous INT9R1 lifecycle\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0':return
            if n=='4':old.menu();continue
            if n=='1':out=binary_evidence(p.native.profile.load_profile(),prior.choose_args(),input('Type INSPECT VERIFIED BINARIES: ').strip())
            elif n=='2':
                paths=[]
                while len(paths)<100:
                    path=input('Absolute local JSON receipt (blank finishes): ').strip().strip('"')
                    if not path:break
                    paths.append(path)
                out=receipt_privacy(paths)
            elif n=='3':out=live_dependencies(input('Catalogue folder: ').strip().strip('"'),input('Type REVIEW LIVE DEPENDENCIES: ').strip())
            else:continue
            out['record']=v.save('du05int10a-evidence',out);print(json.dumps(out,indent=2))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,old.GPBError) as e:print('Blocked:',e)
