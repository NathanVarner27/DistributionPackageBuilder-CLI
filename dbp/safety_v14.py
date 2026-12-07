"""INT2 evidence collection. Never executes installers on the host or publishes."""
import json, re, os, hashlib, shutil, subprocess, zipfile, xml.etree.ElementTree as ET
from pathlib import Path
from . import safety_v13 as prev, safety_v11 as review, safety_v10 as ci, safety_v9 as life, safety_v3 as v, safety_v5 as p, safety_v12 as ef
from .distribution_safety import SafetyError, digest

def staged(root, record):
    _,sha,_=life.source(root)
    r=review.receipt(record,'du05integrated-stage')
    if r.get('repository')!=ef.REPO or r.get('source_sha')!=sha or r.get('msix_excluded') is not True: raise SafetyError('Stage identity mismatch')
    folder=v.root_path(r['folder']); names={ci.ZIP,ci.EXE,'SHA256SUMS.txt'}
    if set(r['hashes'])!=names or {f.name for f in folder.iterdir()}!=names: raise SafetyError('Stage inventory mismatch')
    for n in names:
        f=p.regular(folder/n)
        if digest(f)!=r['hashes'][n]: raise SafetyError('Stage hash mismatch: '+n)
    expected=''.join(r['hashes'][n]+'  '+n+'\n' for n in sorted(names-{'SHA256SUMS.txt'})).encode('ascii')
    if (folder/'SHA256SUMS.txt').read_bytes()!=expected: raise SafetyError('Checksum inventory mismatch')
    for n in (ci.ZIP,ci.EXE):
        a=life.attest(root,folder/n)
        if a.get('attestation_verified') is not True or a.get('sha256')!=r['hashes'][n] or a.get('source_sha')!=sha: raise SafetyError('Stage attestation mismatch')
    return r

def stage_records(root):
    _,sha,_=life.source(root); out=[]
    for f in sorted(v.state().glob('du05integrated-stage-*.json')):
        try:
            r=review.receipt(f,'du05integrated-stage')
            if r.get('source_sha')==sha and r.get('repository')==ef.REPO: out.append(str(f))
        except (SafetyError,OSError,ValueError): pass
    return out

def switches(root):
    root,sha,_=life.source(root)
    # Search committed source only, without launching installer or accepting guessed switches.
    r=v.run('git',['-C',root,'grep','-n','-i','-E','silent|quiet|unattended|with.progress|commandline|command.line',sha,'--','*.c','*.cpp','*.ps1','*.md'],timeout=60)
    if r.returncode not in (0,1): raise SafetyError('Committed source search failed')
    lines=r.stdout.decode('utf8',errors='replace').splitlines()
    for line in lines[:120]: p.clean_text(line)
    return {'source_sha':sha,'matching_lines':lines[:120],'truncated':len(lines)>120,'switches_verified':False,'note':'Source hints only; confirm both switches in isolated install tests. No executable launched.'}

def msix_identity(path):
    f=p.regular(path)
    with zipfile.ZipFile(f) as z:
        entries=[i for i in z.infolist() if i.filename=='AppxManifest.xml']
        if len(entries)!=1 or entries[0].file_size>262144: raise SafetyError('Invalid MSIX manifest inventory')
        raw=z.read(entries[0]).decode('utf-8-sig');
        if '<!DOCTYPE' in raw.upper() or '<!ENTITY' in raw.upper() or '\x00' in raw: raise SafetyError('Unsafe XML')
        root=ET.fromstring(raw); ids=root.findall('{*}Identity')
        if len(ids)!=1: raise SafetyError('MSIX identity missing or ambiguous')
        identity={k:ids[0].get(k) for k in ('Name','Publisher','Version','ProcessorArchitecture')}
        if not all(identity.values()): raise SafetyError('Incomplete MSIX identity')
        return {'identity':identity,'sha256':digest(f),'signature_present':'AppxSignature.p7x' in z.namelist(),'store_ready':False}

def store_evidence(root,a,b):
    sha,rows=review.candidates(root,a,b); row=rows[review.MSIX]; result=msix_identity(row['path'])
    if result['sha256']!=row['sha256']: raise SafetyError('MSIX changed')
    result.update(source_sha=sha,signature=v.signature(row['path']),blockers=['Partner Center reserved identity not verified','Certification and runtime acceptance outstanding'],release_ready=False)
    return result

def final_review(root,record,approval):
    if approval!='EXAMINE FINAL DISTRIBUTION EVIDENCE': raise SafetyError('Explicit review approval required')
    r=staged(root,record); folder=Path(r['folder']); sha=r['source_sha']
    # Scan only the exact staged distribution and verify hashes again afterwards.
    scans=v.scanners(folder); binary=v.inspect_archive(folder/ci.ZIP); sig=v.signature(folder/ci.EXE)
    plan=ci.release_plan(root)
    if plan['source_sha']!=sha or any(digest(p.regular(folder/n))!=h for n,h in r['hashes'].items()): raise SafetyError('Evidence drift')
    result={'source_sha':sha,'stage':str(record),'scans':scans,'archive':binary,'signature':sig,'release_plan':plan,'release_ready':False,'remote_mutations':False,'blockers':['Formal 13-control acceptance not completed','Isolated runtime and uninstall evidence missing','Scanner coverage and freshness not certified','Binary and signature policy not accepted','Explicit publication approval missing']}
    result['record']=v.save('du05int2-final-evidence',result);return result

def draft_inventory(root):
    _,sha,_=life.source(root)
    rows=life.api('releases?per_page=100')
    if len(rows)>=100: raise SafetyError('Incomplete release inventory')
    result={}
    for tag in ('v1.2.0','dbp-v1.2.0-acceptance-01'):
        found=[r for r in rows if r.get('tag_name')==tag and r.get('draft') is True]
        if len(found)!=1: raise SafetyError('Draft identity missing or ambiguous')
        r=found[0]; rid=r['id']
        if type(rid) is not int or rid<=0: raise SafetyError('Invalid draft ID')
        assets=life.api('releases/'+str(rid)+'/assets?per_page=100')
        if len(assets)>=100: raise SafetyError('Incomplete asset inventory')
        seen=set(); checked=[]
        for a in assets:
            name=a['name']; aid=a['id']; size=a['size']; h=a.get('digest')
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,150}',name) or name.lower() in seen or name.endswith('.') or name.split('.')[0].upper() in {'CON','PRN','AUX','NUL',*[f'COM{i}' for i in range(1,10)],*[f'LPT{i}' for i in range(1,10)]}: raise SafetyError('Unsafe or duplicate asset filename')
            if type(aid) is not int or aid<=0 or type(size) is not int or not 0<size<=ci.MAX or not isinstance(h,str) or not re.fullmatch('sha256:[0-9a-f]{64}',h): raise SafetyError('Asset requires verified digest and bounded size')
            seen.add(name.lower()); checked.append({'name':name,'id':aid,'size':size,'digest':h})
        result[tag]={'id':rid,'title':r.get('name'),'body':r.get('body'),'assets':checked}
    if sum(a['size'] for r in result.values() for a in r['assets'])>ci.MAX: raise SafetyError('Backup exceeds size limit')
    return {'source_sha':sha,'drafts':result}

def backup_drafts(root,parent,approval):
    if approval!='BACK UP BOTH REVIEWED DRAFTS': raise SafetyError('Explicit backup approval required')
    plan=draft_inventory(root); out=ci.destination(parent,'DBP-DraftBackup'); source=v.root_path(root).resolve()
    if out.resolve().is_relative_to(source) or source.is_relative_to(out.resolve()): raise SafetyError('Backup must be outside repository')
    out.mkdir(exist_ok=False)
    env=dict(os.environ,GH_HOST='github.com',GH_PROMPT_DISABLED='1',GH_PAGER='cat');env.pop('GH_REPO',None)
    for tag,row in plan['drafts'].items():
        target=out/tag;target.mkdir()
        for a in row['assets']:
            r=v.run('gh',['api','repos/'+ef.REPO+'/releases/assets/'+str(a['id']),'--method','GET','-H','Accept: application/octet-stream'],timeout=180,env=env)
            if r.returncode or len(r.stdout)!=a['size'] or 'sha256:'+hashlib.sha256(r.stdout).hexdigest()!=a['digest']: raise SafetyError('Asset retrieval or digest mismatch; incomplete backup retained')
            with (target/a['name']).open('xb') as f:f.write(r.stdout)
    if draft_inventory(root)!=plan: raise SafetyError('Draft changed during backup; not accepted')
    # Store local metadata for recovery, never send it elsewhere or overwrite remote assets.
    with (out/'draft-inventory.json').open('x',encoding='utf8') as f:json.dump(plan,f,indent=2,ensure_ascii=False)
    result={'source_sha':plan['source_sha'],'folder':str(out),'assets_verified':sum(len(x['assets']) for x in plan['drafts'].values()),'remote_mutations':False,'release_ready':False}
    result['record']=v.save('du05int2-draft-backup',result);return result

def menu():
    root=prev.load_profile()
    while True:
        print('\nDBP DU05INT2 | evidence review | publication locked\n1. Integrated preparation and profiles\n2. Reverify staged release and final evidence\n3. Inspect committed installer switch hints\n4. Inspect MSIX identity and signature\n5. GitHub release and GHCR plan\n6. WinGet readiness\n7. Automation and checkpoint history (integrated menu)\n8. Back up both remote drafts locally (read-only)\n0. Return')
        try:
            n=input('Number: ').strip()
            if n=='0': return
            if n in ('1','7'): prev.menu();root=prev.load_profile();continue
            if n=='2': r=final_review(root,review.choose(stage_records(root),'Stage'),input('Type EXAMINE FINAL DISTRIBUTION EVIDENCE: ').strip())
            elif n=='3': r=switches(root)
            elif n=='4': a,b=prev.pair(root);r=store_evidence(root,a,b)
            elif n=='5': r=ci.release_plan(root)
            elif n=='6': r=ef.readiness(root)
            elif n=='8': r=backup_drafts(root,input('Existing backup parent [Downloads]: ').strip() or str(Path.home()/'Downloads'),input('Type BACK UP BOTH REVIEWED DRAFTS: ').strip())
            else: continue
            print(json.dumps(r,indent=2,ensure_ascii=False))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,zipfile.BadZipFile,ET.ParseError) as e: print('Blocked:',e)
