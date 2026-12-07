"""UDE12: local selection preference and bounded archive expansion; no approval persistence."""
import json, os, re, stat, tempfile, zipfile
from pathlib import Path
from . import safety_v46 as sec, safety_v40 as profiles
from .distribution_safety import SafetyError, digest, linked
v=sec.v

def preference_path():
    return v.root_path(v.state())/'ude12-active-profile.json'

def validate_selection(profile,folder):
    _,p=profiles.load_profile(profile)
    root=v.root_path(folder)
    if not profiles.exact_folder(str(root),p):raise SafetyError('Saved artifact inventory changed')
    return profile,str(root)

def remember(active):
    active=validate_selection(*active)
    f=preference_path()
    if f.exists() and (linked(f) or not f.is_file()):raise SafetyError('Invalid preference path')
    with tempfile.NamedTemporaryFile(mode='w',encoding='utf8',dir=f.parent,delete=False) as t:
        json.dump({'schema':1,'profile':active[0],'folder':active[1]},t);tmp=Path(t.name)
    try:os.replace(tmp,f)
    finally:tmp.unlink(missing_ok=True)
    return active

def restore():
    f=preference_path()
    if not f.exists():return None
    if linked(f) or not f.is_file() or f.stat().st_size>16384:raise SafetyError('Invalid saved selection')
    r=json.loads(f.read_text(encoding='utf8'))
    if set(r)!= {'schema','profile','folder'} or r['schema']!=1:raise SafetyError('Invalid preference schema')
    return validate_selection(r['profile'],r['folder'])

def clear():
    f=preference_path()
    if f.exists() and (linked(f) or not f.is_file()):raise SafetyError('Invalid preference path')
    f.unlink(missing_ok=True)

def expand(path,dst):
    """Fresh temporary directory only; reject unsafe names, links, collisions and oversized data."""
    dst=Path(dst); dst.mkdir(); seen=set(); total=0; inventory={}
    try:
        with zipfile.ZipFile(path) as z:
            infos=z.infolist()
            if not infos or len(infos)>5000 or sum(i.file_size for i in infos)>512*1024**2:raise SafetyError('Archive limits exceeded')
            for i in infos:
                # Validate the original central-directory name before zipfile's OS-specific normalization.
                if i.orig_filename != i.filename or '\\' in i.orig_filename or '\x00' in i.orig_filename:
                    raise SafetyError('Unsafe original archive member')
                name=i.filename.rstrip('/')
                parts=name.split('/')
                if not name or len(name)>240 or any(not p or p in ('.','..') or p.rstrip(' .')!=p or re.search(r'[\\:\x00-\x1f<>"|?*]',p) or re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?',p) for p in parts):raise SafetyError('Unsafe archive member')
                key=name.casefold()
                if key in seen:raise SafetyError('Duplicate archive member')
                seen.add(key)
                mode=stat.S_IFMT(i.external_attr>>16)
                if mode not in (0,stat.S_IFREG,stat.S_IFDIR) or i.flag_bits&1 or i.external_attr&0x400:raise SafetyError('Linked, irregular or encrypted archive member')
                target=dst.joinpath(*parts)
                if i.is_dir():target.mkdir(parents=True,exist_ok=True);continue
                if i.file_size>64*1024**2:raise SafetyError('Archive member exceeds limit')
                target.parent.mkdir(parents=True,exist_ok=True)
                written=0
                with z.open(i) as src,target.open('xb') as out:
                    while True:
                        chunk=src.read(1024*1024)
                        if not chunk:break
                        written+=len(chunk);total+=len(chunk)
                        if written>i.file_size or total>512*1024**2:raise SafetyError('Archive expansion limit exceeded')
                        out.write(chunk)
                if written!=i.file_size:raise SafetyError('Archive member length mismatch')
                inventory[name]=digest(target)
    except (zipfile.BadZipFile,RuntimeError,NotImplementedError,OSError) as e:raise SafetyError('Archive expansion failed: '+type(e).__name__) from e
    if not inventory or v.inventory(dst)!=inventory:raise SafetyError('Archive readback mismatch')
    return inventory

def expanded_scan(profile,folder,approval):
    if approval!='RUN EXPANDED SECURITY EXAMINATION':raise SafetyError('Explicit expanded scan approval required')
    base=sec.collect(profile,folder,'RUN PROFILE SECURITY EXAMINATION')
    _,p=sec.identity(profile,folder); binding=sec.binding(p)
    if base['binding']!=binding:raise SafetyError('Scope changed')
    with tempfile.TemporaryDirectory(prefix='dbp-expanded-') as t:
        root=Path(t); rows=[]
        for idx,row in enumerate(p['artifacts']):
            path=Path(folder)/row['name']
            if digest(path)!=row['sha256']:raise SafetyError('Artifact changed')
            if path.suffix.lower() not in ('.zip','.msix'):continue
            dest=root/str(idx); inv=expand(path,dest)
            rows.append({'artifact':row['name'],'sha256':row['sha256'],'entries':len(inv),'inventory':inv})
        if not rows:raise SafetyError('No supported archive to expand')
        local=v.local_scan(root,artifact=True); scan=sec.scans.scanner_scope(root)
        for row,idx in zip(rows,[i for i,r in enumerate(p['artifacts']) if Path(r['name']).suffix.lower() in ('.zip','.msix')]):
            if v.inventory(root/str(idx))!=row['inventory']:raise SafetyError('Expanded scope changed')
    if sec.identity(profile,folder)[1]!=p or sec.tool_hashes()!=base['tool_hashes'] or scan['database']!=base['database'] or sec.metadata.scanner_metadata('REVIEW SCANNER METADATA')['database']!=base['database']:raise SafetyError('Evidence context changed')
    findings=local['findings']; blockers=[x for x in findings if x['rule']!='binary-review-required']
    result={'schema':'dbp-expanded-security-v1','profile':profile,'binding':binding,'base_receipt':Path(base['record']).name,'base_sha256':digest(Path(base['record'])),'archives':rows,'expanded_scan':scan,'findings':findings,'scanner_execution_clean':base['scanner_execution_clean'] and sec.scan_pass(scan) and not blockers,'archive_expansion_verified':True,'coverage_verified':False,'publisher_verified':False,'release_ready':False,'execution_authorized':False,'public_mutations':False}
    result['record']=v.save('du05ude12-expanded-security',result);return result

def publication_gate(profile,folder,plan):
    """Fresh scans, never saved approval. Independent signed review remains separately mandatory."""
    result=expanded_scan(profile,folder,'RUN EXPANDED SECURITY EXAMINATION')
    if result['binding']!=sec.binding(plan['distribution']) or result['scanner_execution_clean'] is not True:raise SafetyError('Fresh expanded security gate failed')
    return result
