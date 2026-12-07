"""Review replacement candidates against a verified backup; no remote writes."""
import hashlib,re,json
from pathlib import Path
from . import safety_v50 as prior
from .distribution_safety import SafetyError,digest
old=prior.old

def plan(profile,folder,rid,receipt):
    b,f=old.profiles.private_record(receipt,'du05ude13b2-backup-')
    h=digest(f)
    if b.get('draft_id')!=rid or b.get('replacement_authorized') is not False or b.get('remote_mutations') is not False:raise SafetyError('Wrong backup scope')
    base=b.get('backup_folder','')
    if not re.fullmatch(r'ude13b2-backup-[A-Za-z0-9_-]+',base):raise SafetyError('Invalid backup folder')
    root=old.v.root_path(f.parent/base)
    assets=b['assets']; ids=set()
    for n,a in assets.items():
        i=a['id']; size=a['size']; sha=a['sha256']
        if type(i) is not int or i<=0 or i in ids or type(size) is not int or not 0<=size<=128*1024**2 or not re.fullmatch('[a-f0-9]{64}',sha):raise SafetyError('Invalid backup entry')
        ids.add(i); p=root/(str(i)+'.asset')
        data=old.profiles.auth.bounded(p,128*1024**2)
        if len(data)!=size or hashlib.sha256(data).hexdigest()!=sha:raise SafetyError('Backup bytes changed')
    if {p.name for p in root.iterdir()}!={str(i)+'.asset' for i in ids}:raise SafetyError('Unexpected backup files')
    # Fresh backup captures remote bytes, identity and complete inventory using the established read-only procedure.
    current=prior.backup(profile,folder,rid,'BACK UP DRAFT '+str(rid))
    if digest(f)!=h or any(b[k]!=current[k] for k in ('distribution','draft_id','identity','assets','missing','different','unexpected')):raise SafetyError('Backup or remote state changed; obtain fresh reviewed backup')
    p=current['distribution']
    if not old.profiles.exact_folder(folder,p):raise SafetyError('Local distribution changed')
    expected={a['name']:a for a in p['artifacts']+([p['checksum_file']] if p['checksum_file'] else [])}
    changes=[{'name':n,'old':assets[n],'new':expected[n]} for n in current['different']]
    status='already-complete' if not (changes or current['missing'] or current['unexpected']) else 'manual-review-required' if current['unexpected'] else 'replacement-plan-only' if changes else 'additive-upload-only'
    out={'schema':'dbp-replacement-plan-v1','distribution':p,'draft_id':rid,'identity':current['identity'],'backup_receipt':receipt,'backup_sha256':h,'fresh_backup_receipt':Path(current['record']).name,'changes':changes,'missing':current['missing'],'unexpected':current['unexpected'],'backup_bytes_verified':len(ids),'status':status,'execution_authorized':False,'replacement_authorized':False,'remote_mutations':False,'public_mutations':False}
    out['record']=old.v.save('du05ude13b3-replacement-plan',out);return out
