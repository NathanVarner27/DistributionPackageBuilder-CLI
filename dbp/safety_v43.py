"""UDE5: local submission handoffs. No remote submission or certification claims."""
import hashlib,json,re,tempfile,urllib.request,urllib.error,subprocess
from pathlib import Path
from urllib.parse import quote,urlsplit
from . import safety_v42 as prior,safety_v38 as lookup,safety_v12 as validator
from .distribution_safety import SafetyError,digest
from .core import GPBError
v=prior.v; profiles=prior.profiles; m=prior.prior.m

def scalar(s):
    if not isinstance(s,str) or not s.strip() or len(s)>200 or any(ord(c)<32 for c in s):raise SafetyError('Invalid manifest text')
    m.paths.clean_text(s)
    return json.dumps(s,ensure_ascii=True)

def installer_url(p,name):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*\.exe',name,re.I):raise SafetyError('Choose an exact EXE installer name')
    return 'https://github.com/'+p['repository']+'/releases/download/'+quote(p['git_tag'],safe='')+'/'+quote(name,safe='')

class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        u=urlsplit(newurl)
        if u.scheme!='https' or u.username or u.password or not (u.hostname=='github.com' or (u.hostname or '').endswith('.githubusercontent.com')):raise SafetyError('Unexpected installer redirect')
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def public_readback(url,row,opener=None):
    if opener is None:opener=urllib.request.build_opener(HTTPSOnly()).open
    try:
        with opener(urllib.request.Request(url,headers={'User-Agent':'DBP-WinGet-readback'}),timeout=60) as r:
            u=urlsplit(r.geturl())
            if u.scheme!='https' or u.username or u.password or not (u.hostname=='github.com' or (u.hostname or '').endswith('.githubusercontent.com')):raise SafetyError('Unexpected installer response URL')
            h=hashlib.sha256();count=0
            while True:
                chunk=r.read(min(1024*1024,row['size']-count+1))
                if not chunk:break
                count+=len(chunk)
                if count>row['size']:raise SafetyError('Public installer larger than expected')
                h.update(chunk)
        if count!=row['size'] or h.hexdigest()!=row['sha256']:raise SafetyError('Public installer hash or size mismatch')
        return {'verified':True,'status':'exact-byte-match'}
    except urllib.error.HTTPError as e:
        if e.code==404:return {'verified':False,'status':'not-publicly-available'}
        raise SafetyError('Public installer lookup failed') from None
    except urllib.error.URLError:raise SafetyError('Public installer lookup unavailable') from None

def manifest_text(p,row,identifier,publisher,name,license,description,architecture,silent,progress):
    lookup.identifier_path(identifier)
    if architecture not in ('x64','x86','arm64'):raise SafetyError('Invalid architecture')
    q=scalar
    return '\n'.join(['# LOCAL HANDOFF ONLY - not authorized for submission','PackageIdentifier: '+q(identifier),'PackageVersion: '+q(p['version']),'PackageLocale: en-US','Publisher: '+q(publisher),'PackageName: '+q(name),'License: '+q(license),'ShortDescription: '+q(description),'InstallerType: exe','Scope: user','InstallerSwitches:','  Silent: '+q(silent),'  SilentWithProgress: '+q(progress),'Installers:','- Architecture: '+architecture,'  InstallerUrl: '+q(installer_url(p,row['name'])),'  InstallerSha256: '+row['sha256'].upper(),'ManifestType: singleton','ManifestVersion: 1.6.0',''])

def winget_handoff(profile,folder,exe,identifier,publisher,name,license,description,architecture,silent,progress,parent,approval):
    if approval!='PREPARE WINGET HANDOFF':raise SafetyError('Explicit handoff approval required')
    r,_=profiles.load_profile(profile);p=profiles.prepare_saved(profile,folder,['winget'],'REVIEW SAVED DISTRIBUTION')['plan']
    rows=[x for x in p['artifacts'] if x['name']==exe and exe.lower().endswith('.exe')]
    if len(rows)!=1:raise SafetyError('Exact attested EXE required')
    row=rows[0];body=manifest_text(p,row,identifier,publisher,name,license,description,architecture,silent,progress)
    parent=v.root_path(parent);source=v.root_path(r['source_folder']);art=v.root_path(folder)
    if any(parent.is_relative_to(x) or x.is_relative_to(parent) for x in (source,art)) and (parent.is_relative_to(source) or parent.is_relative_to(art)):raise SafetyError('Output must not modify source or artifact folder')
    remote=lookup.winget_lookup(identifier);url=installer_url(p,exe);readback=public_readback(url,row)
    if not profiles.exact_folder(folder,p):raise SafetyError('Artifact inventory changed')
    out=Path(tempfile.mkdtemp(prefix='DBP-WinGet-DRAFT-',dir=parent));f=out/(identifier+'.yaml');f.write_text(body,encoding='utf8');h=digest(f)
    check=validator.validate(f,'VALIDATE LOCAL MANIFEST')
    if digest(f)!=h or not profiles.exact_folder(folder,p):raise SafetyError('Handoff changed during validation')
    result={'distribution':p,'manifest':str(f),'manifest_sha256':h,'schema_validation_passed':check['schema_validation_passed'],'identifier_lookup':remote,'installer_url':url,'public_installer':readback,'switches_independently_verified':False,'architecture_and_scope_independently_verified':False,'submission_authorized':False,'public_mutations':False,'blockers':['Independent shared and destination review outstanding','Identifier ownership, alternate casing and pending PRs not verified','Installer switches, architecture and scope require evidence']+([] if readback['verified'] else ['Public installer unavailable'])+([] if check['schema_validation_passed'] else ['Manifest schema validation failed'])}
    result['record']=v.save('du05ude5-winget-handoff',result);return result

def store_packet(path,name,publisher,approval):
    if approval!='PREPARE STORE HANDOFF':raise SafetyError('Explicit handoff approval required')
    r=m.store_handoff(path,name,publisher)
    out={'package':r,'partner_center_url':'https://partner.microsoft.com/dashboard','submission_authorized':False,'public_mutations':False,'blockers':['Partner Center identity not authenticated','Independent shared and destination review outstanding','Certification and isolated installation not verified']+(['Preview identity is not production'] if r['preview_identity_detected'] else [])+(['Entered identity mismatch'] if not r['matches_entered_identity'] else [])+(['Package signature not verified'] if not r['signature_verified'] else []),'guided_steps':['Sign in to Partner Center independently','Compare reserved identity and production package','Verify applicable signing, certification, listing and privacy requirements','Obtain independent review and destination authorization before submitting']}
    out['record']=v.save('du05ude5-store-packet',out);return out

def menu():
    while True:
        print('\nDBP UDE5 | local submission handoffs | remote submission locked\n1. Prepare WinGet manifest and verify public installer availability\n2. Prepare Microsoft Store guided handoff\n3. Previous UDE4 lifecycle\n0. Return',flush=True)
        try:
            n=input('Number: ').strip()
            if n=='0':return
            if n=='3':prior.menu();continue
            if n=='1':
                profile,folder=prior.prior.choose();out=winget_handoff(profile,folder,*[input(x).strip() for x in ('Exact installer filename: ','Package identifier: ','Publisher: ','Package name: ','License: ','Short description: ','Architecture: ','Silent switch: ','Silent with progress switch: ','Existing output parent: ','Type PREPARE WINGET HANDOFF: ')])
            elif n=='2':out=store_packet(input('MSIX path: ').strip().strip('"'),input('Entered reserved Name: ').strip(),input('Entered reserved Publisher: ').strip(),input('Type PREPARE STORE HANDOFF: ').strip())
            else:continue
            print(json.dumps(out,indent=2),flush=True)
        except (KeyboardInterrupt,EOFError):return
        except (SafetyError,GPBError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked: '+(str(e) if isinstance(e,SafetyError) else type(e).__name__+'; inspect local inputs'),flush=True)
