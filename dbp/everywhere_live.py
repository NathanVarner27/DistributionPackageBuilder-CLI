"""Actual release coordination. Existing offline rehearsal stays separate.

Each attempt is bound to exact attached bytes and destination, has a durable
pre-action checkpoint and requires independent confirmation. Only the narrow
attested, Defender-scanned Windows path can execute provider writes. The legacy
global remote-publication gate is unchanged. Manual provider handoffs remain
reported submissions, never simulated approval or publication.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tarfile
from email.parser import BytesParser
from urllib.parse import urlencode, urlsplit
from xml.etree import ElementTree as ET
from zipfile import ZipFile

from .distribution_center import (CHANNELS, CHANNEL_HELP, CenterError, ask,
    choose, enc, fetch, now, obj, pair, prompt_path, release, require, result,
    verify, word)
from .distribution_safety import linked
from .release_everywhere import channel_version, destination, dependencies, pending, plan
from .release_everywhere_rehearsal import checksum, write
from .static_tools import regular, sha

SCHEMA = 'dpb-everywhere-live-1'
FILE = 'DPB-Everywhere-Live.json'
MAX = 1024**3
DIGEST = re.compile('[a-f0-9]{64}\\Z')
SOURCE = re.compile('[a-f0-9]{40}\\Z')
PUBLIC = {'Public listing confirmed','Public manifest confirmed',
          'Listed in catalog source','Public artifact confirmed','Public asset link confirmed'}
DIRECT = {'github','ghcr','choco','pypi','npm','nuget'}
LINK_HOST = {'github':{'github.com'},'ghcr':{'github.com','ghcr.io'},'scoop':{'github.com'},
 'winget':{'github.com'},'choco':{'community.chocolatey.org'},'store':{'partner.microsoft.com','apps.microsoft.com'},
 'sf':{'sourceforge.net'},'pypi':{'pypi.org'},'npm':{'npmjs.com','www.npmjs.com'},
 'nuget':{'nuget.org','www.nuget.org'},'extras':{'github.com'},'file':set()}

def pinned_file(path, expected):
    p=Path(path)
    require(p.is_absolute() and not str(p).startswith((chr(92)*2,'//')) and
            not any(linked(q) for q in (p,*p.parents) if q.exists() or q.is_symlink()),
            'Use an ordinary local reviewed artifact, not a link or network path.')
    size=regular(p).st_size
    require(0<size<=MAX and DIGEST.fullmatch(expected or '') and sha(p)==expected,
            'The reviewed local artifact changed or has an invalid checksum.')
    return {'name':p.name,'path':str(p.resolve()),'sha256':expected,'size':size}

def binding(profile, keys, source_repo, source_commit):
    pair(source_repo)
    require(SOURCE.fullmatch(source_commit or ''),'Full reviewed source commit SHA required.')
    require(keys and len(set(keys))==len(keys) and set(keys)==set(profile['channels']),
            'The linked channel list changed. Create a new reviewed live queue.')
    edges=dependencies(profile,keys)
    rows=[]
    for k in keys:
        c=profile['channels'][k]
        ver=channel_version(profile,k,c)
        ident=destination(k,c)
        require(k=='file' or (ident and ver),'Every live destination needs an exact identifier and version.')
        require(all(keys.index(p)<keys.index(k) for p in edges.get(k,())),
                'Hosted release files must be available before dependent channels.')
        files=[]
        for item in profile['artifacts']:
            if item['channel']!=k:continue
            require(item.get('checked') is True,'Attach the independently verified SHA-256 for each release file.')
            f=pinned_file(item['path'],item['sha256'])
            require(f['name']==item['name'],'The attached artifact name changed.')
            files.append(f)
        require(len(files)<=8 and len({f['name'].casefold() for f in files})==len(files),
                'Choose up to eight uniquely named reviewed files per destination.')
        rows.append({'key':k,'id':c.get('id',''),'version':ver,'listing':list(ident),
                     'options':{n:c[n] for n in ('package','ref','asset','review') if n in c},
                     'depends_on':list(edges.get(k,())),'files':files})
    return {'application':profile['meta']['name'],'version':release(profile['meta']['version']),
            'source_repo':source_repo,'source_commit':source_commit,'rows':rows}

def ordinary_parent(path):
    p=Path(path).absolute()
    require(p.is_dir() and not str(p).startswith((chr(92)*2,'//')) and
            not any(linked(q) for q in (p,*p.parents) if q.exists() or q.is_symlink()),
            'Choose an ordinary existing local checkpoint folder.')
    return p.resolve()

@contextmanager
def session(parent):
    parent=ordinary_parent(parent)
    lock=parent/(FILE+'.lock')
    try:
        with lock.open('x'): pass
    except FileExistsError:
        raise CenterError('A live queue is already open or was interrupted. Inspect it before any retry.') from None
    try:yield parent/FILE
    finally:lock.unlink(missing_ok=True)

def read(path):
    require(regular(path).st_size<=2*1024**2,'Live checkpoint is too large.')
    state=json.loads(path.read_text(encoding='utf-8'))
    require(state.get('schema')==SCHEMA and state.get('plan_hash')==checksum(state.get('plan')),
            'Live queue plan is not intact. No provider action allowed.')
    require(isinstance(state.get('progress'),dict) and set(state['progress'])==
            {r['key'] for r in state['plan']['rows']},'Invalid live queue progress.')
    return state

def start(path, profile, profiles, mode, rows, repo, commit):
    require(not path.exists(),'Live checkpoint already exists; choose resume.')
    b=binding(profile,[r['key'] for r in rows],repo,commit)
    b['eligibility']={r['key']:r['step'] for r in rows}
    state={'schema':SCHEMA,'mode':mode,'plan':b,'plan_hash':checksum(b),
           'progress':{r['key']:{'state':'NOT_STARTED','initial_step':r['step']} for r in rows}}
    write(path,state)
    return state

def validate(state, profile):
    b=state['plan']
    require(binding(profile,[r['key'] for r in b['rows']],b['source_repo'],b['source_commit'])=={k:v for k,v in b.items() if k!='eligibility'},
            'Release version, destination, attached files or source changed. Start a fresh reviewed queue.')

def row_for(state,key):
    return next(r for r in state['plan']['rows'] if r['key']==key)

def channel_for(row, progress):
    return {'id':row['id'],'version':row['version'],**row['options'],
            **({'review':progress['review']} if 'review' in progress else {})}

def _public_json(url,get):
    code,raw=get(url)
    require(code==200,'Public provider response could not be verified.')
    return obj(raw)

def _assets_match(public, files):
    if not files or not isinstance(public,list):return False
    if len(public)!=len(files) or len({x.get('name') for x in public})!=len(files):return False
    expected={f['name']:(f['sha256'],f['size']) for f in files}
    return all(expected.get(x.get('name'))==(str(x.get('digest','')).removeprefix('sha256:'),x.get('size'))
               and str(x.get('digest','')).startswith('sha256:') for x in public)

def _signed_tag(data, name, commit):
    v=data.get('verification') or {}; target=data.get('object') or {}
    return (data.get('tag')==name and target.get('type')=='commit' and target.get('sha')==commit
            and v.get('verified') is True)

def github_exact(row, source_commit, get):
    pair(row['id'])
    repo='https://api.github.com/repos/'+row['id']
    d=_public_json(repo+'/releases/tags/'+enc(row['version']),get)
    require(d.get('tag_name')==row['version'] and d.get('draft') is False and d.get('prerelease') is False,
            'Expected an exact stable public release.')
    ref=_public_json(repo+'/git/ref/tags/'+enc(row['version']),get)
    tag=ref.get('object') or {}
    require(tag.get('type')=='tag' and SOURCE.fullmatch(tag.get('sha','')),'Expected signed annotated tag.')
    tagdata=_public_json(repo+'/git/tags/'+tag['sha'],get)
    return _signed_tag(tagdata,row['version'],source_commit) and _assets_match(d.get('assets'),row['files'])

def store_check(row,get):
    require(re.fullmatch('[A-Za-z0-9]{8,20}',row['id']) and re.fullmatch(r'\d+\.\d+\.\d+\.\d+',row['version']),
            'Store requires an exact four-part package version and product ID.')
    url='https://displaycatalog.mp.microsoft.com/v7.0/products?'+urlencode(
        {'bigIds':row['id'],'market':'US','languages':'en-us'})
    data=_public_json(url,get)
    products=[p for p in data.get('Products',[]) if p.get('ProductId','').casefold()==row['id'].casefold()]
    require(len(products)==1,'Exact Store product could not be verified.')
    packages=[]
    for sku in products[0].get('DisplaySkuAvailabilities',[]):
        packages.extend(sku.get('Sku',{}).get('Properties',{}).get('Packages',[]))
    exact=[p for p in packages if re.search(r'_'+re.escape(row['version'])+r'_',p.get('PackageFullName',''))
           and p.get('Architectures')]
    if exact:return result('Public listing confirmed','Exact US Store package version is exposed; not a fresh install or unsigned-MSIX byte comparison.',
                            'https://apps.microsoft.com/detail/'+row['id'])
    return result('Exact version not found','The product exists but its exact requested package version was not found.',
                  'https://apps.microsoft.com/detail/'+row['id'])

def _sha512(path):
    h=hashlib.sha512()
    with Path(path).open('rb') as stream:
        while chunk:=stream.read(1024**2):h.update(chunk)
    return base64.b64encode(h.digest()).decode('ascii')

def public_payload_match(row,get):
    """Exact provider-declared payload metadata, not a fresh install/download."""
    files=row['files']; key=row['key']; ident=row['id']; ver=row['version']
    if not files:return False
    if key=='ghcr':
        pair(ident); ident=ident.lower()
        token=_public_json('https://ghcr.io/token?'+urlencode({'scope':f'repository:{ident}:pull'}),get).get('token','')
        require(re.fullmatch(r'[A-Za-z0-9_.~=+/\-]{1,8192}',token),'Invalid anonymous registry token.')
        code,data=get(f'https://ghcr.io/v2/{ident}/manifests/{enc(ver)}',
                      {'Authorization':'Bearer '+token,'Accept':'application/vnd.oci.image.manifest.v1+json'})
        require(code==200,'Anonymous exact registry manifest unavailable.')
        d=obj(data); layers=d.get('layers',[])
        expected={f['name']:('sha256:'+f['sha256'],f['size']) for f in files}
        names={x.get('annotations',{}).get('org.opencontainers.image.title') for x in layers}
        return d.get('schemaVersion')==2 and len(layers)==len(expected)==len(names) and all(
            expected.get(x.get('annotations',{}).get('org.opencontainers.image.title'))==(x.get('digest'),x.get('size')) for x in layers)
    if key in ('scoop','extras'):
        bucket=ident if key=='scoop' else 'ScoopInstaller/Extras'
        pair(bucket)
        name=word(row['options'].get('package') or (ident if key=='extras' else ident.rsplit('/',1)[-1]))
        ref=row['options'].get('ref') or ('master' if key=='extras' else 'main')
        from .distribution_center import relative
        relative(ref)
        attached=next((f for f in files if f['name']==name+'.json'),None)
        if not attached:return False
        code,raw=get(f'https://raw.githubusercontent.com/{bucket}/{ref}/bucket/{name}.json')
        return code==200 and hashlib.sha256(raw).hexdigest()==attached['sha256'] and obj(raw).get('version')==ver
    if key=='winget':
        parts=ident.split('.')
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)+',ident),'Invalid WinGet identifier.')
        expected={ident+s for s in ('.installer.yaml','.locale.en-US.yaml','.yaml')}
        manifests=[f for f in files if f['name'] in expected]
        if {f['name'] for f in manifests}!=expected:return False
        base='https://raw.githubusercontent.com/microsoft/winget-pkgs/master/manifests/'+'/'.join([parts[0][0].lower(),*parts,ver])
        for f in manifests:
            code,raw=get(base+'/'+f['name'])
            if code!=200 or hashlib.sha256(raw).hexdigest()!=f['sha256']:return False
        return True
    if key=='choco':
        if len(files)!=1 or not files[0]['name'].endswith('.nupkg'):return False
        word(ident); code,data=get(f"https://community.chocolatey.org/api/v2/Packages(Id='{ident}',Version='{enc(ver)}')")
        require(code==200 and not re.search(rb'<!\s*(?:doctype|entity)',data,re.I),'Unexpected Chocolatey feed response.')
        root=ET.fromstring(data); ns='{http://schemas.microsoft.com/ado/2007/08/dataservices}'
        def field(k):return root.findtext('.//'+ns+k,default='')
        f=files[0]
        require(pinned_file(f['path'],f['sha256'])==f,'Chocolatey package changed.')
        return (field('PackageStatus').lower() in ('approved','trusted') and
                field('PackageHashAlgorithm').lower()=='sha512' and field('PackageHash')==_sha512(f['path']) and field('Version')==ver)
    if key=='pypi':
        word(ident);d=_public_json(f'https://pypi.org/pypi/{ident}/{enc(ver)}/json',get)
        expected={f['name']:f['sha256'] for f in files}
        urls=d.get('urls',[])
        return len(urls)==len(expected) and all(not x.get('yanked') and expected.get(x.get('filename'))==x.get('digests',{}).get('sha256') for x in urls)
    if key=='npm':
        if len(files)!=1 or not files[0]['name'].endswith('.tgz'):return False
        d=_public_json(f'https://registry.npmjs.org/{enc(ident)}/{enc(ver)}',get)
        f=files[0];require(pinned_file(f['path'],f['sha256'])==f,'npm package changed.')
        return d.get('dist',{}).get('integrity')=='sha512-'+_sha512(f['path'])
    return False

def check(state,key,get=fetch):
    row=row_for(state,key);progress=state['progress'][key]
    try:
        obs=store_check(row,get) if key=='store' else verify(key,channel_for(row,progress),row['version'],get)
        status=obs.status; match=False
        if key=='github' and status in PUBLIC:
            match=github_exact(row,state['plan']['source_commit'],get)
        elif status in PUBLIC:
            match=public_payload_match(row,get)
        if status in PUBLIC:
            # Exact provider-declared hashes are distinct from listing confirmation.
            # The GitHub parent must match its signed tag and all pinned asset hashes.
            progress['state']='PUBLIC_HASH_MATCH' if match else 'PUBLIC_LISTED'
        elif status=='Pending approval':progress['state']='PENDING_APPROVAL'
        elif progress['state'] not in ('SUBMISSION_REPORTED','COMMAND_ACCEPTED','ACTION_STARTED','CHECK_REQUIRED','DRAFT_CREATED'):
            progress['state']='NOT_FOUND' if status=='Exact version not found' else 'HOLD'
        progress['public']=asdict(obs)
    except (OSError,ValueError,KeyError,TypeError,AttributeError,ET.ParseError):
        progress['public']=asdict(result('Unable to verify','Exact live readback failed; no approval or publication inferred.'))
    return progress['public']

def _trusted_exe(name):
    exe=shutil.which(name)
    require(exe,'The required provider CLI is not installed or available. Review dependencies.')
    p=Path(exe).absolute()
    require(p.is_file() and not any(linked(q) for q in (p,*p.parents) if q.exists() or q.is_symlink()),
            'Refuse linked or unreviewed provider executable.')
    if os.name=='nt':require(p.suffix.casefold()=='.exe','Use native executable, not shell batch wrapper.')
    return str(p.resolve())

def _command(args, *, capture=False, timeout=120, cwd=None):
    try:
        return subprocess.run([str(a) for a in args],cwd=cwd,timeout=timeout,
                              capture_output=capture,text=True,check=False,shell=False)
    except (OSError,subprocess.TimeoutExpired) as e:
        raise CenterError('Provider command did not finish. Check provider before trying again.') from e

def _api(gh,path, *, missing=False):
    r=_command([gh,'api','--hostname','github.com',path],capture=True)
    if r.returncode:
        if missing and re.search(r'(?m)^gh: .*\(HTTP 404\)\s*$',r.stderr or ''):
            return None
        raise CenterError('Authenticated GitHub lookup failed; no write is authorized.')
    try:return json.loads(r.stdout)
    except ValueError:raise CenterError('GitHub response not readable; no write is authorized.') from None

def _find_release(gh,row):
    # Authenticated listing includes drafts. A release-by-tag 404 alone does not
    # establish that an unpublished draft with that tag is absent.
    r=_command([gh,'api','--hostname','github.com','--paginate','--slurp',
                'repos/'+row['id']+'/releases?per_page=100'],capture=True)
    require(r.returncode==0,'Could not inspect all draft and public release versions.')
    pages=json.loads(r.stdout)
    require(isinstance(pages,list) and len(pages)<=100 and all(isinstance(p,list) for p in pages),
            'Unexpected authenticated release listing.')
    matches=[x for page in pages for x in page if x.get('tag_name')==row['version']]
    require(len(matches)<=1,'Duplicate matching draft or release; resolve manually.')
    return matches[0] if matches else None

def _source_attestation(state, files, scan, gh, *, build_commit=None, signer_workflow=None):
    """Narrow new gate: signed exact source, GitHub attestations for every file,
    and actual Defender scan of unchanged staging bytes. Never a saved checkbox."""
    require(os.name=='nt','Direct provider writes require the verified Windows Defender route.')
    b=state['plan']; src=b['source_repo']; commit=build_commit or b['source_commit']
    require(SOURCE.fullmatch(commit) and (signer_workflow is None or
            re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\.ya?ml',signer_workflow)),
            'Exact build commit and reviewed signer workflow required.')
    info=_api(gh,'repos/'+src)
    require(info.get('full_name','').casefold()==src.casefold() and info.get('visibility')=='public',
            'The attesting repository must be the reviewed public source.')
    verified=_api(gh,'repos/'+src+'/commits/'+commit)
    require(verified.get('sha')==commit and verified.get('commit',{}).get('verification',{}).get('verified') is True,
            'Source commit signature is not verified.')
    for f in files:
        args=[gh,'attestation','verify',f['path'],'--repo',src,
                    '--source-digest',commit,'--source-ref','refs/heads/main']
        if signer_workflow:args+=['--signer-workflow',src+'/.github/workflows/'+signer_workflow]
        r=_command(args,capture=True)
        require(r.returncode==0,'Exact main-source build attestation missing or invalid. No upload.')
    powershell=Path(os.environ.get('SystemRoot','C:/Windows'))/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    require(powershell.is_file(),'System Windows PowerShell unavailable.')
    check_script=("$s=Get-MpComputerStatus -ErrorAction Stop; "
                  "if (!$s.AntivirusEnabled -or !$s.AntivirusSignatureLastUpdated -or "
                  "((Get-Date)-$s.AntivirusSignatureLastUpdated).TotalDays -lt 0 -or "
                  "((Get-Date)-$s.AntivirusSignatureLastUpdated).TotalDays -gt 7) { exit 1 }; exit 0")
    r=_command([powershell,'-NoLogo','-NoProfile','-NonInteractive','-Command',check_script],capture=True)
    require(r.returncode==0,'Defender unavailable or signatures stale; direct submission blocked.')
    scan(Path(files[0]['path']).parent)
    for f in files:require(pinned_file(f['path'],f['sha256'])==f,'Staged bytes changed during scan.')

def _tag_auth(state,row,gh):
    require(row['id'].casefold()==state['plan']['source_repo'].casefold(),
            'GitHub release destination must match attesting source repository.')
    repo=_api(gh,'repos/'+row['id'])
    require(repo.get('full_name','').casefold()==row['id'].casefold() and
            repo.get('visibility')=='public' and repo.get('permissions',{}).get('push') is True,
            'Authenticated account cannot write to the reviewed repository.')
    ref=_api(gh,'repos/'+row['id']+'/git/ref/tags/'+enc(row['version']))
    tag=ref.get('object') or {}
    require(tag.get('type')=='tag' and SOURCE.fullmatch(tag.get('sha','')),'An existing signed annotated tag is required.')
    data=_api(gh,'repos/'+row['id']+'/git/tags/'+tag['sha'])
    require(_signed_tag(data,row['version'],state['plan']['source_commit']),
            'Tag signature or exact source mismatch.')
    return data

def _verified_tag_notes(data, row, commit):
    # GitHub CLI disallows --notes-from-tag with --repo and requires a local
    # checkout for tag notes. The authenticated API already returned the
    # verified unsigned tag payload; use its annotation, not the raw signature.
    require(isinstance(data,dict) and _signed_tag(data,row['version'],commit),
            'Verified tag annotation unavailable.')
    payload=data['verification'].get('payload')
    require(isinstance(payload,str) and len(payload)<=32768,
            'Verified tag payload missing or too large.')
    header,separator,notes=payload.partition('\n\n')
    lines=header.split('\n')
    require(separator and len(lines)==4 and
            lines[:3]==['object '+commit,'type commit','tag '+row['version']] and
            lines[3].startswith('tagger ') and notes.strip() and
            len(notes.encode('utf-8'))<=16384 and
            all(c in '\n\t' or (ord(c)>=32 and not 127<=ord(c)<=159) for c in notes),
            'Verified tag annotation cannot be safely used as release notes.')
    return notes

def _nuspec(path,row):
    with ZipFile(path) as z:
        names=[n for n in z.infolist() if '/' not in n.filename and n.filename.endswith('.nuspec')]
        require(len(names)==1 and names[0].file_size<=256_000,'Expected one ordinary package metadata file.')
        data=z.read(names[0])
        require(not re.search(rb'<!\s*(?:DOCTYPE|ENTITY)',data,re.I),'Unsafe package metadata.')
        root=ET.fromstring(data)
        fields={x.tag.rsplit('}',1)[-1]:x.text for x in root.iter()}
        require((fields.get('id') or '').casefold()==row['id'].casefold() and fields.get('version')==row['version'],
                'Package ID/version differ from reviewed destination.')

def _wheel_metadata(path,row):
    require(path.suffix=='.whl','Direct PyPI route accepts verified wheels; use a provider handoff for sdist.')
    with ZipFile(path) as z:
        matches=[x for x in z.infolist() if re.fullmatch(r'[^/]+\.dist-info/METADATA',x.filename)]
        require(len(matches)==1 and matches[0].file_size<=256_000,'Expected one bounded wheel metadata file.')
        m=BytesParser().parsebytes(z.read(matches[0]))
        normalize=lambda x:re.sub(r'[-_.]+','-',x).lower()
        require(normalize(m['Name'] or '')==normalize(row['id']) and m['Version']==row['version'],
                'Wheel identity/version mismatch.')

def _npm_metadata(path,row):
    require(path.name.endswith('.tgz'),'Direct npm route requires an exact .tgz package.')
    with tarfile.open(path,'r:gz') as archive:
        matches=[m for m in archive if m.name=='package/package.json']
        require(len(matches)==1 and matches[0].isfile() and matches[0].size<=256_000,'Expected one bounded npm package.json.')
        with archive.extractfile(matches[0]) as stream:meta=json.load(stream)
    from .package_audit import reject_packaging_lifecycle_hooks
    reject_packaging_lifecycle_hooks(meta)
    require(meta.get('name')==row['id'] and meta.get('version')==row['version'] and meta.get('private') is not True,
            'npm package identity/version mismatch or private package.')

def _staging(folder,files):
    out=[]
    for f in files:
        require(pinned_file(f['path'],f['sha256'])==f,'Reviewed source artifact changed.')
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,199}',f['name']),'Direct upload requires safe simple filename.')
        dest=folder/f['name']
        shutil.copyfile(f['path'],dest)
        out.append(pinned_file(dest,f['sha256']))
    return out

def can_attempt(state,key,profile,profiles):
    row=row_for(state,key);p=state['progress'][key]
    require(row['files'],'Attach the exact reviewed release files first.')
    current=next(r for r in plan(profile,profiles,state['mode'],[r['key'] for r in state['plan']['rows']]) if r['key']==key)
    require(state['plan']['eligibility'][key].startswith(('UPDATE candidate','FIRST RELEASE candidate')) and
            current['step'].startswith(('UPDATE candidate','FIRST RELEASE candidate')),
            'This initial plan row was not eligible for a new operation. Review the listing or previous submission first.')
    require(not pending(profile['channels'][key]),'Saved pending provider submission; do not submit again.')
    require(p['state'] in ('NOT_STARTED','NOT_FOUND','DRAFT_CREATED'),
            'Existing or uncertain attempt: verify provider before another action.')
    for dep in row['depends_on']:
        require(state['progress'][dep]['state']=='PUBLIC_HASH_MATCH',
                'Hosted source release must be verified against all exact asset hashes first.')

def execute(state,path,key,profile,profiles, *, approve, owner_absent=False, scan=None, get=fetch,
            build_commit=None, signer_workflow=None):
    """Actual direct provider operation, never execution from a rehearsal file."""
    validate(state,profile);row=row_for(state,key)
    require(key in DIRECT,'This provider uses an authenticated handoff; not an automatic submission.')
    expected='EXECUTE '+key+' '+row['id']+' '+row['version']
    if build_commit is not None or signer_workflow is not None:
        require(key in ('choco','nuget') and SOURCE.fullmatch(build_commit or '') and
                re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\.ya?ml',signer_workflow or ''),
                'Separate package recipe provenance is only available for reviewed .nupkg routes.')
        expected+=' FROM '+build_commit+' '+signer_workflow
    require(approve==expected,'Exact channel, listing and version approval required.')
    # Recheck parent and target in this attempt, not just a saved public flag.
    for dep in row['depends_on']:check(state,dep,get)
    check(state,key,get);write(path,state);can_attempt(state,key,profile,profiles)
    require(state['progress'][key]['public']['status']=='Exact version not found' or
            (key=='github' and state['progress'][key]['state']=='DRAFT_CREATED'),
            'Cannot confirm exact public version absent. No repeat or overwrite.')
    require(owner_absent is True,'Review the private provider owner inventory; explicit confirmation required.')
    gh=_trusted_exe('gh')
    from .guided_checks import scan_defender
    with tempfile.TemporaryDirectory(prefix='DPB-LiveRelease-') as temp:
        files=_staging(Path(temp),row['files'])
        if build_commit:
            _source_attestation(state,files,scan or scan_defender,gh,build_commit=build_commit,signer_workflow=signer_workflow)
        else:_source_attestation(state,files,scan or scan_defender,gh)
        # The previous read-only check cannot prove a private submission absent.
        # Persist uncertain state before any provider write.
        if key=='github':
            tag_data=_tag_auth(state,row,gh)
            draft=_find_release(gh,row)
            if draft is None:
                notes=_verified_tag_notes(tag_data,row,state['plan']['source_commit'])
                # Separate from the pinned asset names, not included in uploads.
                notes_dir=Path(tempfile.mkdtemp(prefix='reviewed-tag-notes-',dir=temp))
                notes_path=notes_dir/'annotation.md'
                notes_path.write_bytes(notes.encode('utf-8'))
                args=[gh,'release','create',row['version'],*[f['path'] for f in files],
                      '--repo',row['id'],'--draft','--verify-tag','--notes-file',str(notes_path)]
                next_state='DRAFT_CREATED'
            else:
                require(draft.get('draft') is True and draft.get('tag_name')==row['version']
                        and _assets_match(draft.get('assets'),files),
                        'Existing release/draft does not match exact reviewed files. No overwrite.')
                require(state['progress'][key]['state']=='DRAFT_CREATED',
                        'Existing draft found. Review it separately before publishing.')
                args=[gh,'release','edit',row['version'],'--repo',row['id'],'--draft=false']
                next_state='COMMAND_ACCEPTED'
        elif key in ('choco','nuget'):
            word(row['id']);require(len(files)==1 and files[0]['name'].lower().endswith('.nupkg'),
                                    'One reviewed .nupkg required.')
            _nuspec(Path(files[0]['path']),row)
            if key=='choco':
                args=[_trusted_exe('choco'),'push',files[0]['path'],'--source','https://push.chocolatey.org/']
            else:
                args=[_trusted_exe('dotnet'),'nuget','push',files[0]['path'],'--source','https://api.nuget.org/v3/index.json']
            next_state='COMMAND_ACCEPTED'
        elif key=='pypi':
            word(row['id'])
            for f in files:_wheel_metadata(Path(f['path']),row)
            args=[_trusted_exe('twine'),'upload','--repository-url','https://upload.pypi.org/legacy/',
                  *[f['path'] for f in files]]
            next_state='COMMAND_ACCEPTED'
        elif key=='npm':
            require(len(files)==1,'Choose exactly one npm .tgz file.')
            _npm_metadata(Path(files[0]['path']),row)
            from .core import npm_command
            args=npm_command()+['publish',files[0]['path'],'--ignore-scripts','--registry','https://registry.npmjs.org/','--access','public']
            next_state='COMMAND_ACCEPTED'
        else:
            pair(row['id']);ref='ghcr.io/'+row['id'].lower()+':'+row['version']
            require(row['id'].split('/')[0].casefold()==state['plan']['source_repo'].split('/')[0].casefold(),
                    'Registry owner must match the reviewed source owner.')
            require(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}',row['version']),'Invalid OCI version tag.')
            oras=_trusted_exe('oras')
            r=_command([oras,'resolve',ref],capture=True)
            require(r.returncode!=0 and ('Error response from registry: failed to resolve digest: '+ref+': not found') in (r.stderr or '').splitlines(),
                    'Cannot prove authenticated registry tag absent. No overwrite.')
            args=[oras,'push','--artifact-type','application/vnd.dpb.release.v1',ref,
                  *[f['name']+':application/octet-stream' for f in files]]
            next_state='COMMAND_ACCEPTED'
        require(all(pinned_file(f['path'],f['sha256'])==f for f in files),'Staged files changed before provider call.')
        state['progress'][key]['state']='ACTION_STARTED';state['progress'][key]['started_at']=now()
        if build_commit:state['progress'][key].update(build_commit=build_commit,signer_workflow=signer_workflow)
        write(path,state)
        r=_command(args,cwd=temp,timeout=600)
        if r.returncode:
            state['progress'][key]['state']='CHECK_REQUIRED';write(path,state)
            raise CenterError('Provider command not confirmed successful. Do not retry without inspecting provider.')
        state['progress'][key]['state']=next_state
        state['progress'][key]['accepted_at']=now();write(path,state)
        check(state,key,get);write(path,state)

def dispatch_ghcr_workflow(state,path,profile,profiles, *, workflow, commit, workflow_sha256,
                           approve, owner_absent=False, scan=None, get=fetch):
    """Queue an owner-reviewed GHCR Actions workflow using the existing gh login.

    This route avoids requiring a local registry token or changing the existing
    package's OCI layout. A successful dispatch is not a successful upload.
    The reviewed workflow owns the final inventory and exact-byte checks.
    """
    validate(state,profile)
    row=row_for(state,'ghcr');src=state['plan']['source_repo']
    pair(row['id']);ref='ghcr.io/'+row['id'].lower()+':'+row['version']
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\.ya?ml',workflow or '') and
            SOURCE.fullmatch(commit or '') and DIGEST.fullmatch(workflow_sha256 or ''),
            'Provide the exact reviewed workflow filename, full main commit and SHA-256.')
    require(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}',row['version']) and
            row['id'].split('/')[0].casefold()==src.split('/')[0].casefold(),
            'The GHCR owner and exact version must match reviewed source.')
    require(approve=='DISPATCH '+ref+' '+workflow_sha256,
            'Exact GHCR reference and reviewed workflow digest approval required.')
    require(owner_absent is True,'Confirm the existing provider owner inventory first.')
    for dep in row['depends_on']:check(state,dep,get)
    check(state,'ghcr',get);write(path,state);can_attempt(state,'ghcr',profile,profiles)
    require(state['progress']['ghcr']['public']['status']=='Exact version not found',
            'Cannot prove exact public version absent; no dispatch.')
    gh=_trusted_exe('gh');owner,package=row['id'].split('/')
    repo=_api(gh,'repos/'+src);actor=_api(gh,'user')
    require(repo.get('full_name','').casefold()==src.casefold() and repo.get('visibility')=='public'
            and repo.get('default_branch')=='main' and repo.get('permissions',{}).get('push') is True
            and actor.get('login','').casefold()==owner.casefold(),
            'Exact public source repository and owner session required.')
    def current_workflow():
        head=_api(gh,'repos/'+src+'/git/ref/heads/main').get('object',{})
        require(head.get('type')=='commit' and head.get('sha')==commit,
                'Reviewed workflow main commit changed; review again.')
        verified=_api(gh,'repos/'+src+'/commits/'+commit)
        require(verified.get('sha')==commit and verified.get('commit',{}).get('verification',{}).get('verified') is True,
                'Reviewed workflow source signature not verified.')
        blob=_api(gh,'repos/'+src+'/contents/.github/workflows/'+workflow+'?ref='+commit)
        require(blob.get('type')=='file' and blob.get('encoding')=='base64' and
                isinstance(blob.get('content'),str) and len(blob['content'])<=256_000,
                'Exact reviewed workflow file not available.')
        try:raw=base64.b64decode(''.join(blob['content'].split()),validate=True)
        except ValueError:raise CenterError('Invalid workflow bytes.') from None
        require(hashlib.sha256(raw).hexdigest()==workflow_sha256,
                'Remote workflow differs from the manually reviewed bytes.')
        meta=_api(gh,'repos/'+src+'/actions/workflows/'+workflow)
        require(meta.get('path')=='.github/workflows/'+workflow and meta.get('state')=='active',
                'Reviewed workflow is not available for dispatch.')
    current_workflow()
    # The account's existing package inventory, including non-public versions,
    # must be accessible. An API error is not evidence of an absent tag.
    inventory=_command([gh,'api','--hostname','github.com','--paginate','--slurp',
                        'user/packages/container/'+enc(package)+'/versions?per_page=100'],capture=True)
    require(inventory.returncode==0,'Authenticated package inventory unavailable.')
    pages=json.loads(inventory.stdout)
    require(isinstance(pages,list) and 0<len(pages)<=100 and all(isinstance(p,list) for p in pages),
            'Unexpected package owner inventory.')
    tags=[]
    for page in pages:
        for item in page:
            values=item.get('metadata',{}).get('container',{}).get('tags')
            require(isinstance(values,list) and all(isinstance(t,str) for t in values),
                    'Unexpected registry tag inventory.')
            tags.extend(values)
    require(tags and row['version'] not in tags,'Existing package/tag inventory did not prove a fresh version.')
    from .guided_checks import scan_defender
    with tempfile.TemporaryDirectory(prefix='DPB-LiveWorkflow-') as temp:
        files=_staging(Path(temp),row['files'])
        _source_attestation(state,files,scan or scan_defender,gh)
        current_workflow()
        # Persist an uncertain attempt before invoking the real dispatch command.
        progress=state['progress']['ghcr']
        progress.update(state='ACTION_STARTED',started_at=now(),workflow=workflow,
                        workflow_commit=commit,workflow_sha256=workflow_sha256)
        write(path,state)
        cmd=[gh,'workflow','run',workflow,'--repo',src,'--ref','main',
             '-f','approval=UPLOAD '+ref,'-f','owner_inventory=existing-package']
        try:r=_command(cmd,cwd=temp,timeout=120,capture=True)
        except CenterError:
            progress['state']='CHECK_REQUIRED';write(path,state);raise
        if r.returncode:
            progress['state']='CHECK_REQUIRED';write(path,state)
            raise CenterError('Workflow dispatch not confirmed. Inspect Actions and package inventory before any retry.')
        progress.update(state='COMMAND_ACCEPTED',accepted_at=now())
        # Retain only one exact run URL for this repository, not raw output.
        runs=set(re.findall(r'https://github\.com/'+re.escape(src)+r'/actions/runs/([1-9][0-9]{0,19})(?![0-9/])',
                           getattr(r,'stdout','') or '',re.I))
        if len(runs)==1:progress['workflow_run_id']=next(iter(runs))
        write(path,state)
        try:current_workflow()
        except CenterError:
            progress['state']='CHECK_REQUIRED';write(path,state)
            raise CenterError('Workflow source changed during dispatch; check the actual run before continuing.') from None
        # Queued Actions is only a command acceptance. Public readback alone
        # can promote this checkpoint to verified, not the dispatch exit code.
        check(state,'ghcr',get);write(path,state)

def verify_workflow_run(state,path,profile,run_id=None):
    """Authenticated read-only confirmation of a queued GHCR Actions run."""
    validate(state,profile)
    progress=state['progress']['ghcr'];src=state['plan']['source_repo']
    require(progress.get('workflow') and progress.get('workflow_commit'),
            'No reviewed GHCR workflow attempt to inspect.')
    prior=progress.get('workflow_run_id');run_id=run_id or prior
    require(re.fullmatch('[1-9][0-9]{0,19}',run_id or '') and (prior is None or prior==run_id),
            'Supply the exact run ID from the owner dispatch; do not replace a saved run.')
    gh=_trusted_exe('gh');r=_api(gh,'repos/'+src+'/actions/runs/'+run_id)
    require(str(r.get('id'))==run_id and r.get('head_sha')==progress['workflow_commit'] and
            r.get('head_branch')=='main' and r.get('event')=='workflow_dispatch' and
            r.get('repository',{}).get('full_name','').casefold()==src.casefold() and
            str(r.get('path','')).split('@',1)[0]=='.github/workflows/'+progress['workflow'],
            'Run does not match the exact reviewed workflow/ref/source.')
    status=r.get('status');conclusion=r.get('conclusion')
    require(status in ('queued','in_progress','completed','requested','waiting','pending'),
            'Unexpected Actions status; inspect provider separately.')
    progress.update(workflow_run_id=run_id,workflow_status=status,workflow_conclusion=conclusion,
                    workflow_checked_at=now())
    if status=='completed' and conclusion!='success' and progress['state']!='PUBLIC_HASH_MATCH':
        progress['state']='CHECK_REQUIRED'
    write(path,state)
    return status,conclusion

def adopt_draft(state,path,profile,approval):
    """Read-only authenticated recovery: bind an already staged matching draft."""
    validate(state,profile)
    row=row_for(state,'github')
    require(approval=='ADOPT MATCHING DRAFT '+row['version'],'Explicit matching draft review required.')
    require(row['files'] and state['plan']['eligibility']['github'].startswith(('UPDATE candidate','FIRST RELEASE candidate')),
            'No eligible exact release draft to adopt.')
    require(not pending(profile['channels']['github']),'Existing pending submission must be resolved first.')
    gh=_trusted_exe('gh');_tag_auth(state,row,gh)
    draft=_find_release(gh,row)
    require(draft and draft.get('draft') is True and draft.get('tag_name')==row['version'] and _assets_match(draft.get('assets'),row['files']),
            'No matching authenticated draft was found. Nothing changed.')
    state['progress']['github'].update(state='DRAFT_CREATED',adopted_at=now())
    write(path,state)

def submitted(state,path,key,receipt,approval):
    row=row_for(state,key)
    require(row['files'],'Attach exact reviewed local files before recording a handoff.')
    require(approval=='RECORD SUBMISSION '+key+' '+row['version'],'Explicit handoff receipt confirmation required.')
    require(state['progress'][key]['state'] not in ('PUBLIC_LISTED','PUBLIC_HASH_MATCH','PENDING_APPROVAL','SUBMISSION_REPORTED'),
            'Existing public or pending status; do not repeat submission.')
    u=urlsplit(receipt)
    require(u.scheme=='https' and u.hostname in LINK_HOST[key] and not u.username and not u.password and
            not u.query and not u.fragment and len(receipt)<=1024,'Use the exact official provider receipt URL without credentials.')
    # This is user-reported evidence, not provider approval.
    review=None
    if key=='winget':
        match=re.fullmatch(r'/microsoft/winget-pkgs/pull/([1-9][0-9]{0,9})',u.path)
        require(match,'Use the exact Microsoft WinGet PR URL.')
        review=match[1]
    if key in ('scoop','extras'):
        bucket=row['id'] if key=='scoop' else 'ScoopInstaller/Extras'
        pair(bucket)
        require(re.fullmatch('/'+re.escape(bucket)+r'/(?:pull/[1-9][0-9]{0,9}|commit/[a-fA-F0-9]{40})',u.path,re.I),
                'Use the exact target bucket PR or commit URL.')

    state['progress'][key].update(state='SUBMISSION_REPORTED',receipt=receipt,reported_at=now())
    if review:state['progress'][key]['review']=review
    write(path,state)

def deliver_local(state,path,profile,parent,approval):
    validate(state,profile);row=row_for(state,'file')
    require(state['progress']['file']['state']=='NOT_STARTED' and row['files'],'No fresh local delivery to complete.')
    require(approval=='DELIVER LOCAL FILES '+state['plan']['version'],'Review exact local destination and approve copy.')
    folder=ordinary_parent(parent)
    dest=Path(tempfile.mkdtemp(prefix='DPB-Delivered-',dir=folder))
    state['progress']['file'].update(state='ACTION_STARTED',destination=str(dest));write(path,state)
    for f in row['files']:
        require(pinned_file(f['path'],f['sha256'])==f,'Local file changed.')
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,199}',f['name']),'Choose a simple local filename.')
        target=dest/f['name']
        with target.open('xb') as out,Path(f['path']).open('rb') as source:shutil.copyfileobj(source,out,1024**2)
        require(sha(target)==f['sha256'],'Local delivery copies failed checksum readback.')
    state['progress']['file'].update(state='LOCAL_DELIVERED',checked_at=now());write(path,state)
    return dest

def handoff(row, progress):
    key=row['key']; ident=row['id']; version=row['version']
    if key=='github':return f'https://github.com/{pair(ident)}/releases'
    if key=='ghcr':return f'https://github.com/users/{pair(ident).split("/")[0]}/packages/container/package/{ident.split("/")[1]}'
    if key=='scoop':return f'https://github.com/{pair(ident)}'
    if key=='extras':return 'https://github.com/ScoopInstaller/Extras'
    if key=='winget':
        number=progress.get('review')
        if number and re.fullmatch('[1-9][0-9]{0,9}',number):
            return 'https://github.com/microsoft/winget-pkgs/pull/'+number
        return 'https://github.com/microsoft/winget-pkgs'
    if key=='choco':return f'https://community.chocolatey.org/packages/{word(ident)}/{enc(version)}'
    if key=='store':return 'https://partner.microsoft.com/dashboard'
    if key=='sf':return f'https://sourceforge.net/projects/{word(ident)}/files/'
    if key=='pypi':return f'https://pypi.org/project/{word(ident)}/'
    if key=='npm':
        require(re.fullmatch(r'(?:@[a-z0-9][a-z0-9_.-]*/)?[a-z0-9][a-z0-9_.-]{0,99}',ident),'Invalid npm package name.')
        return f'https://www.npmjs.com/package/{ident}'
    if key=='nuget':return f'https://www.nuget.org/packages/{word(ident)}'
    return ''

def menu(profile, profiles, mode, rows):
    folder=prompt_path('Separate LIVE queue checkpoint folder',directory=True)
    if folder is None:return
    with session(folder) as path:
        if path.exists():state=read(path);validate(state,profile)
        else:
            repo=ask('Reviewed public source GitHub owner/repository (Enter cancels): ')
            if not repo:return
            commit=ask('Full exact signed source commit SHA (Enter cancels): ')
            if not commit:return
            if ask('Type START LIVE QUEUE (Enter cancels): ')!='START LIVE QUEUE':return
            state=start(path,profile,profiles,mode,rows,repo,commit)
        while True:
            print('\nLIVE RELEASE | '+state['plan']['application']+' '+state['plan']['version'])
            for r in state['plan']['rows']:
                print(CHANNELS[r['key']][0]+': '+state['progress'][r['key']]['state'].replace('PUBLIC_LISTED','PUBLIC_LISTED (payload unconfirmed)')+
                      ' | '+r['version']+' | '+str(len(r['files']))+' pinned files')
            action=choose([('check','Check every real public provider'),('one','Select a provider operation')])
            if action is None:return
            validate(state,profile)
            if action=='check':
                if ask('Type CHECK LIVE (Enter cancels): ')!='CHECK LIVE':continue
                for r in state['plan']['rows']:
                    if r['key']=='file':continue
                    obs=check(state,r['key']);print(CHANNELS[r['key']][0]+': '+obs['status'])
                write(path,state);continue
            key=choose([(r['key'],CHANNELS[r['key']][0]) for r in state['plan']['rows']])
            if key is None:continue
            row=row_for(state,key)
            print('Exact target: '+row['id']+' '+row['version'])
            for f in row['files']:print(f['name']+' SHA-256 '+f['sha256'])
            if key=='file':
                print('Standalone files can be copied to a chosen local delivery folder and verified; no separate public listing.')
                parent=prompt_path('Existing local delivery parent',directory=True)
                if parent is not None:
                    try:print('Saved to folder: '+str(deliver_local(state,path,profile,parent,ask('Type DELIVER LOCAL FILES '+state['plan']['version']+': '))))
                    except (CenterError,OSError,ValueError) as e:print('Delivery stopped: '+str(e))
                continue
            print('Provider destination: '+handoff(row,state['progress'][key]))
            print('Provider instructions: '+CHANNEL_HELP[key])
            opts=[('verify','Check actual provider now'),('receipt','Record externally submitted provider receipt (not approval)')]
            if key in DIRECT:opts.append(('execute','Run actual approved native submission or publish a matching GitHub draft'))
            if key=='ghcr':
                opts.append(('workflow','Dispatch an exact reviewed GHCR Actions workflow'))
                if state['progress'][key].get('workflow'):opts.append(('workflow_status','Verify the queued Actions run (read-only)'))
            if key=='github':opts.append(('adopt','Verify and adopt an existing exact GitHub draft (read-only)'))
            op=choose(opts)
            try:
                if op=='verify':
                    if ask('Type CHECK LIVE (Enter cancels): ')=='CHECK LIVE':
                        print(check(state,key));write(path,state)
                elif op=='receipt':
                    receipt=ask('Official submission receipt URL (Enter cancels): ')
                    if receipt:submitted(state,path,key,receipt,ask('Type RECORD SUBMISSION '+key+' '+row['version']+': '))
                elif op=='adopt':
                    print('This rechecks the authenticated tag and matching draft assets; it does not publish.')
                    adopt_draft(state,path,profile,ask('Type ADOPT MATCHING DRAFT '+row['version']+' (Enter cancels): '))
                elif op=='workflow_status':
                    run=state['progress'][key].get('workflow_run_id') or ask('Exact Actions run ID (Enter cancels): ')
                    if run:
                        status,conclusion=verify_workflow_run(state,path,profile,run)
                        print('Actions: '+status+' | '+str(conclusion or 'pending'))
                        print(check(state,key));write(path,state)
                elif op=='workflow':
                    print('Read and review the complete workflow on main first. It must accept approval=UPLOAD <exact GHCR ref> and owner_inventory=existing-package, verify exact payload, and refuse replacement. DPB dispatches one real run; the provider workflow remains responsible for its writes.')
                    workflow=ask('Reviewed workflow filename (Enter cancels): ')
                    if not workflow:continue
                    commit=ask('Verified main workflow commit SHA: ')
                    digest=ask('Reviewed workflow file SHA-256: ')
                    ref='ghcr.io/'+row['id'].lower()+':'+row['version']
                    owner=ask('Type OWNER INVENTORY VERIFIED after review (Enter cancels): ')
                    if owner!='OWNER INVENTORY VERIFIED':continue
                    dispatch_ghcr_workflow(state,path,profile,profiles,workflow=workflow,commit=commit,workflow_sha256=digest,
                         owner_absent=True,approve=ask('Type DISPATCH '+ref+' '+digest+' (Enter cancels): '))
                    run=state['progress'][key].get('workflow_run_id')
                    if run:print('Actions run: https://github.com/'+state['plan']['source_repo']+'/actions/runs/'+run)
                    print('Dispatch acknowledged; verify Actions run and actual public files before calling this published.')
                elif op=='execute':
                    print('Check private owner inventory separately. Existing versions are never knowingly replaced. '
                          'This may submit/publish on your behalf. Required: signed exact source, individual GitHub attestations, '
                          'local Defender scan and existing provider authentication.')
                    owner=ask('Type OWNER INVENTORY VERIFIED after checking provider account for this exact version (Enter cancels): ')
                    if owner!='OWNER INVENTORY VERIFIED':continue
                    expected='EXECUTE '+key+' '+row['id']+' '+row['version']
                    build_commit=None;signer_workflow=None
                    if key in ('choco','nuget'):
                        raw=ask('Separate signed package recipe main commit SHA (Enter uses release source): ')
                        if raw:
                            build_commit=raw;signer_workflow=ask('Exact signer workflow filename: ')
                            expected+=' FROM '+build_commit+' '+signer_workflow
                    execute(state,path,key,profile,profiles,owner_absent=True,approve=ask('Type '+expected+' (Enter cancels): '),
                            build_commit=build_commit,signer_workflow=signer_workflow)
            except (CenterError,OSError,ValueError,KeyError) as e:print('Live action stopped: '+str(e))
