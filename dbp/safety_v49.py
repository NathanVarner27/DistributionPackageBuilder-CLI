"""Draft byte verification and additive uploads; no replacement or publication."""
from pathlib import Path
import tempfile, shutil, os
from urllib.parse import quote
from . import safety_v48 as prior
from .distribution_safety import SafetyError,digest

gh=prior.gh; profiles=prior.profiles; v=prior.v

def snapshot(profile,folder,rid):
    s=prior.inspect(profile,folder); p=s['distribution']; matches=s['matches']
    if type(rid) is not int or rid<=0 or len(matches)!=1 or matches[0]['id']!=rid or s['tag_target'] not in (None,p['source_sha']):raise SafetyError('Exact unique draft required')
    row=matches[0]; path='releases/'+str(rid)
    ident=gh.identity(p,gh.api(p['repository'],path),rid)
    expected={a['name']:a for a in p['artifacts']+([p['checksum_file']] if p['checksum_file'] else [])}
    actual={}
    for a in row['assets']:
        n=a['name']; aid=a['id']
        if a['status']!='exact-metadata-match' or n not in expected or type(aid) is not int or aid<=0 or n in actual:raise SafetyError('Different or unexpected asset; replacement not authorized')
        actual[n]={'id':aid,'size':expected[n]['size'],'sha256':expected[n]['sha256']}
    if len({a['id'] for a in actual.values()})!=len(actual) or set(row['missing'])!=set(expected)-set(actual):raise SafetyError('Ambiguous asset inventory')
    gh.readback(p['repository'],actual)
    if prior.inspect(profile,folder)!=s or gh.identity(p,gh.api(p['repository'],path),rid)!=ident:raise SafetyError('Draft changed during byte verification')
    return {'distribution':p,'draft_id':rid,'identity':ident,'tag_target':s['tag_target'],'assets':actual,'missing':sorted(set(expected)-set(actual))}

def review(profile,folder,rid):
    s=snapshot(profile,folder,rid)
    out={'snapshot':s,'bytes_verified':len(s['assets']),'complete':not s['missing'],'execution_authorized':False,'public_mutations':False}
    out['record']=v.save('du05ude13b-byte-review',out);return out

def upload(profile,folder,rid,approval):
    if approval!='UPLOAD MISSING DRAFT ASSETS '+str(rid):raise SafetyError('Exact upload approval required')
    before=snapshot(profile,folder,rid);p=before['distribution'];repo=p['repository']
    if not before['missing']:return {'status':'already-complete','bytes_verified':len(before['assets']),'remote_mutations':False,'public_mutations':False}
    sec=prior.security.publication_gate(profile,folder,{'distribution':p})
    if snapshot(profile,folder,rid)!=before:raise SafetyError('Draft changed after scan')
    expected={a['name']:a for a in p['artifacts']+([p['checksum_file']] if p['checksum_file'] else [])}
    checkpoint=v.save('du05ude13b-upload-approved',{'snapshot':before,'security_receipt':Path(sec['record']).name,'publication_authorized':False})
    current=before
    with tempfile.TemporaryDirectory(prefix='dbp-draft-upload-') as td:
        for n in before['missing']:
            if Path(n).name!=n or '#' in n or n.startswith('-'):raise SafetyError('Unsafe upload filename')
            if not profiles.exact_folder(folder,p):raise SafetyError('Local artifact inventory changed')
            stage=Path(td)/n;shutil.copyfile(Path(folder)/n,stage)
            if stage.stat().st_size!=expected[n]['size'] or digest(stage)!=expected[n]['sha256']:raise SafetyError('Staged asset mismatch')
            if snapshot(profile,folder,rid)!=current:raise SafetyError('Draft changed before upload')
            # Exact release-ID endpoint; duplicate names are rejected by GitHub.
            url="https://uploads.github.com/repos/"+repo+"/releases/"+str(rid)+"/assets?name="+quote(n,safe="")
            env=dict(os.environ,GH_HOST="github.com",GH_PROMPT_DISABLED="1",GH_PAGER="cat");env.pop("GH_REPO",None)
            result=v.run("gh",["api",url,"--method","POST","-H","Content-Type: application/octet-stream","--input",str(stage)],timeout=180,env=env)
            if result.returncode:raise SafetyError('Upload outcome uncertain; inspect draft before retrying')
            after=snapshot(profile,folder,rid)
            if any(after[k]!=current[k] for k in ('distribution','draft_id','identity','tag_target')) or set(after['assets'])!=set(current['assets'])|{n} or any(after['assets'].get(k)!=a for k,a in current['assets'].items()):raise SafetyError('Unexpected remote change; stop and inspect')
            current=after
            v.save('du05ude13b-upload-progress',{'checkpoint':Path(checkpoint).name,'snapshot':current,'publication_authorized':False})
    out={'status':'uploaded-and-readback-verified','checkpoint':Path(checkpoint).name,'bytes_verified':len(current['assets']),'remote_mutations':True,'public_mutations':False,'publication_authorized':False}
    out['record']=v.save('du05ude13b-upload-complete',out);return out
