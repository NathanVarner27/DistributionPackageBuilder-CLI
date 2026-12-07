"""Read-only replacement backup and interrupted upload reconciliation."""
import hashlib,json,tempfile,re
from pathlib import Path
from . import safety_v49 as old
from .distribution_safety import SafetyError,digest
from . import safety_v3 as storage

def backup(profile,folder,rid,approval):
    if approval!='BACK UP DRAFT '+str(rid):raise SafetyError('Exact backup approval required')
    s=old.prior.inspect(profile,folder);p=s['distribution'];repo=p['repository'];path='releases/'+str(rid)
    if type(rid) is not int or rid<=0 or len(s['matches'])!=1 or s['matches'][0]['id']!=rid or s['tag_target'] not in (None,p['source_sha']):raise SafetyError('Exact unique draft required')
    identity=old.gh.identity(p,old.gh.api(repo,path),rid)
    rows=old.gh.api(repo,path+'/assets?per_page=100')
    if not isinstance(rows,list) or len(rows)>=100:raise SafetyError('Incomplete asset list')
    expected={a['name']:a for a in p['artifacts']+([p['checksum_file']] if p['checksum_file'] else [])}
    assets={};ids=set();total=0
    for a in rows:
        n=a.get('name');i=a.get('id');size=a.get('size');sha=a.get('digest','')
        if not isinstance(n,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,199}',n) or n.endswith('.') or n.casefold() in {x.casefold() for x in assets} or type(i) is not int or i<=0 or i in ids or type(size) is not int or size<0 or size>128*1024**2 or not isinstance(sha,str) or not re.fullmatch('sha256:[a-f0-9]{64}',sha) or a.get('state')!='uploaded':raise SafetyError('Unsafe or unverifiable asset')
        total+=size
        if total>256*1024**2:raise SafetyError('Backup size limit exceeded')
        ids.add(i);assets[n]={'id':i,'size':size,'sha256':sha[7:]}
    if {(a['name'],a['id']) for a in s['matches'][0]['assets']}!={(n,a['id']) for n,a in assets.items()}:raise SafetyError('Asset inventory changed')
    root=Path(tempfile.mkdtemp(prefix='ude13b2-backup-',dir=old.v.root_path(storage.state())))
    for n,a in assets.items():
        data=old.gh.api(repo,'releases/assets/'+str(a['id']),('--method','GET','-H','Accept: application/octet-stream'),True)
        if len(data)!=a['size'] or hashlib.sha256(data).hexdigest()!=a['sha256']:raise SafetyError('Backup bytes mismatch; incomplete backup retained')
        f=root/(str(a['id'])+'.asset');f.write_bytes(data)
        if digest(f)!=a['sha256']:raise SafetyError('Local backup mismatch')
    if old.prior.inspect(profile,folder)!=s or old.gh.identity(p,old.gh.api(repo,path),rid)!=identity or old.gh.api(repo,path+'/assets?per_page=100')!=rows:raise SafetyError('Draft changed during backup')
    out={'distribution':p,'draft_id':rid,'identity':identity,'assets':assets,'backup_folder':root.name,'missing':sorted(set(expected)-set(assets)),'different':sorted(n for n,a in assets.items() if n in expected and (a['sha256']!=expected[n]['sha256'] or a['size']!=expected[n]['size'])),'unexpected':sorted(set(assets)-set(expected)),'bytes_verified':len(assets),'replacement_authorized':False,'remote_mutations':False,'public_mutations':False}
    out['record']=old.v.save('du05ude13b2-backup',out);return out

def reconcile(profile,folder,rid,receipt):
    c,f=old.profiles.private_record(receipt,'du05ude13b-upload-approved-')
    if c.get('publication_authorized') is not False:raise SafetyError('Invalid checkpoint scope')
    h=digest(f);b=c['snapshot'];a=old.snapshot(profile,folder,rid)
    if digest(f)!=h:raise SafetyError('Checkpoint changed')
    if any(a[k]!=b[k] for k in ('distribution','draft_id','identity','tag_target')) or any(a['assets'].get(n)!=v for n,v in b['assets'].items()) or not set(a['assets'])-set(b['assets'])<=set(b['missing']):raise SafetyError('Remote state diverged; manual review required')
    out={'checkpoint':receipt,'checkpoint_sha256':h,'status':'complete' if not a['missing'] else 'incomplete-new-approval-required','verified_assets':len(a['assets']),'remaining':a['missing'],'historical_authenticity_verified':False,'execution_authorized':False,'remote_mutations':False,'public_mutations':False};out['record']=old.v.save('du05ude13b2-reconcile',out);return out
