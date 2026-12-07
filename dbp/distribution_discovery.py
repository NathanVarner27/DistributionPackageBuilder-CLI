"""Read-only executable audits, guarded metadata candidates, local listing exports and Scoop guidance."""
from __future__ import annotations

from ctypes import wintypes
from dataclasses import dataclass
import ctypes
import hashlib
import html
import json
import os
from pathlib import Path
import re
import shutil
import struct
import tempfile
from urllib.parse import urlsplit

from .distribution_center import (
    ask, choose, clean, fresh, prompt_path, release, require,
    run_local, text_file, verify, word,
)
from .static_tools import public_link, regular, sha

MAX_EXE = 256 * 1024 * 1024
FIELDS = {'ProductName':'Product name','ProductVersion':'Product version',
          'FileDescription':'File description','FileVersion':'File version','CompanyName':'Publisher'}
PUBLIC_STATES = {'Public listing confirmed','Public artifact confirmed',
                 'Public manifest confirmed','Public asset link confirmed'}
EXTRAS = 'https://github.com/ScoopInstaller/Extras'
CONTRIBUTING = 'https://github.com/ScoopInstaller/.github/blob/main/.github/CONTRIBUTING.md'
BUCKETS = 'https://github.com/ScoopInstaller/Scoop/wiki/Buckets'


@dataclass(frozen=True)
class PE:
    architecture: str
    subsystem: int
    entry: int
    certificate: bool
    overlay: bool
    strong_name: bool
    executable_sections: tuple


def parse_pe(data):
    def unpack(fmt, offset):
        require(0<=offset and offset+struct.calcsize(fmt)<=len(data),'The Windows executable headers are incomplete.')
        return struct.unpack_from(fmt,data,offset)
    def u16(offset):return unpack('<H',offset)[0]
    def u32(offset):return unpack('<I',offset)[0]
    require(len(data)>=64 and data[:2]==b'MZ','Choose a valid Windows executable.')
    pe=u32(60)
    require(pe>=64 and data[pe:pe+4]==b'PE\0\0','The Windows executable signature was not found.')
    machine, sections, _, _, _, opts, flags=unpack('<HHIIIHH',pe+4)
    known={0x014c:'x86',0x8664:'x64',0xaa64:'ARM64'}
    require(machine in known and 1<=sections<=96 and flags&2 and not flags&0x3000,
            'Choose a Windows application EXE, not a library or driver.')
    start=pe+24
    mode=u16(start)
    require(mode in (0x10b,0x20b) and ((machine==0x014c)==(mode==0x10b)),
            'The executable architecture headers are not consistent.')
    base=96 if mode==0x10b else 112
    require(opts>=base and start+opts+sections*40<=len(data),'The section headers are incomplete.')
    headers=u32(start+60)
    require(start+opts+sections*40<=headers<=len(data),'The executable header size is invalid.')
    num=u32(start+base-4)
    require(num<=16 and base+num*8<=opts,'The executable directory header is not supported.')
    def directory(n):
        return unpack('<II',start+base+n*8) if n<num else (0,0)
    subsystem=u16(start+68)
    entry=u32(start+16)
    require(subsystem in (2,3),'Choose an ordinary Windows graphical or console application.')
    parts=[]
    xcode=[]
    last=headers
    for j in range(sections):
        header=start+opts+j*40
        names=data[header:header+8].rstrip(b'\0')
        vsize, addr, size, raw=unpack('<4I',header+8)
        mark=u32(header+36)
        require(not size or (raw>=headers and raw+size<=len(data)),'The executable contains an invalid section.')
        parts.append((addr,vsize,size,raw))
        if size:last=max(last,raw+size)
        if mark&0x20000000:
            require(size>0,'The executable has an empty code section.')
            xcode.append((names.hex(),addr,sha_bytes(data[raw:raw+size])))
    spans=sorted((raw,raw+size) for _,_,size,raw in parts if size)
    require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])) and xcode,
            'The executable sections are ambiguous or no code section exists.')
    strong=False
    rva,length=directory(14)
    if rva or length:
        require(rva and length>=40,'The managed executable header is incomplete.')
        positions=[raw+rva-addr for addr,_,size,raw in parts if addr<=rva and rva+40<=addr+size]
        require(len(positions)==1,'The managed executable header could not be checked.')
        off=positions[0]
        strong=bool(u32(off+16)&8 or u32(off+32) or u32(off+36))
    cert=any(directory(4))
    return PE(known[machine],subsystem,entry,cert,len(data)>last,strong,tuple(xcode))


def read_pe(path):
    n=regular(path).st_size
    require(path.suffix.lower()=='.exe' and 64<=n<=MAX_EXE,'Choose a local EXE no larger than 256 MiB.')
    with path.open('rb') as f:
        data=f.read(MAX_EXE+1)
    require(len(data)==n,'The EXE size changed while being read.')
    return data,parse_pe(data)


def sha_bytes(value):
    return hashlib.sha256(value).hexdigest()


def version_tuple(value):
    require(bool(re.fullmatch(r'[0-9]{1,5}(?:\.[0-9]{1,5}){0,3}',value)),
            'Enter a Windows version with one to four numeric parts, such as 1.2.0.')
    items=tuple(int(x) for x in value.split('.'))
    require(all(x<=65535 for x in items),'Each Windows version part must be 65535 or less.')
    return items+(0,)*(4-len(items))


def build_metadata(name, version, description, publisher=''):
    number='.'.join(map(str,version_tuple(version)))
    d={'ProductName':clean(name,100),'ProductVersion':number,
       'FileDescription':clean(description,180),'FileVersion':number}
    require(d['ProductName'] and d['FileDescription'],'Enter a product name and file description first.')
    if publisher:d['CompanyName']=clean(publisher,100)
    return d


def padding(block):
    return block + b'\0'*(-len(block)%4)


def version_block(key, value=b'', value_size=0, string=False, children=()):
    payload=padding(b'\0'*6+(key+'\0').encode('utf-16le'))+value
    for child in children:payload=padding(payload)+child
    require(len(payload)<=65535,'The Windows file details are too large.')
    return struct.pack('<HHH',len(payload),value_size,int(string))+payload[6:]


def version_resource(fields):
    n=version_tuple(fields['FileVersion'])
    hi=n[0]<<16|n[1]
    lo=n[2]<<16|n[3]
    fixed=struct.pack('<13I',0xfeef04bd,0x10000,hi,lo,hi,lo,0x3f,0,0x40004,1,0,0,0)
    children=[]
    for key in FIELDS:
        if key in fields:
            encoded=(fields[key]+'\0').encode('utf-16le')
            children.append(version_block(key,encoded,len(encoded)//2,True))
    lang=version_block('040904B0',children=children,string=True)
    strings=version_block('StringFileInfo',children=[lang],string=True)
    var=version_block('Translation',struct.pack('<HH',0x0409,1200),4)
    varfile=version_block('VarFileInfo',children=[var],string=True)
    return version_block('VS_VERSION_INFO',fixed,len(fixed),children=[strings,varfile])


def native_verinfo(path):
    require(os.name=='nt','Viewing embedded Windows file details requires Windows.')
    lib=ctypes.WinDLL('version',use_last_error=True)
    lib.GetFileVersionInfoSizeW.argtypes=[wintypes.LPCWSTR,ctypes.POINTER(wintypes.DWORD)]
    lib.GetFileVersionInfoSizeW.restype=wintypes.DWORD
    lib.GetFileVersionInfoW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p]
    lib.GetFileVersionInfoW.restype=wintypes.BOOL
    lib.VerQueryValueW.argtypes=[ctypes.c_void_p,wintypes.LPCWSTR,ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(wintypes.UINT)]
    lib.VerQueryValueW.restype=wintypes.BOOL
    # GetFileVersionInfo can combine an adjacent .mui. Do not accept this as embedded proof.
    require(not path.with_name(path.name+'.mui').exists() and not any(
        x.is_dir() and re.fullmatch(r'[a-z]{2,3}(?:-[A-Za-z0-9]+)+',x.name) and (x/(path.name+'.mui')).exists()
        for x in path.parent.iterdir()),'An external language resource is present. Review the EXE in an isolated folder.')
    ctypes.set_last_error(0)
    size=lib.GetFileVersionInfoSizeW(str(path),None)
    if not size:
        require(ctypes.get_last_error() in (0,1812,1813,1814,1815),
                'Windows could not read this executable’s file details.')
        return False,{}
    require(size<=1024*1024,'The file-details resource is too large to audit.')
    buf=ctypes.create_string_buffer(size)
    require(lib.GetFileVersionInfoW(str(path),0,size,buf),'Windows could not read the file-details resource.')
    def query(part):
        pointer=ctypes.c_void_p()
        n=wintypes.UINT()
        if lib.VerQueryValueW(buf,part,ctypes.byref(pointer),ctypes.byref(n)) and pointer.value and n.value:
            return pointer,n.value
        return None,0
    pointer,n=query(r'\VarFileInfo\Translation')
    translations=list(struct.iter_unpack('<HH',ctypes.string_at(pointer,n))) if pointer and n<=128 and n%4==0 else []
    translations += [(0x0409,1200),(0x0409,1252),(0,1200)]
    strings={}
    for lang, code in dict.fromkeys(translations):
        for field in FIELDS:
            if field in strings:continue
            pointer,n=query(f'\\StringFileInfo\\{lang:04X}{code:04X}\\{field}')
            if pointer and 0<n<=4096:
                value=ctypes.wstring_at(pointer,n).rstrip('\0')
                if value:strings[field]=' '.join(''.join(c if c.isprintable() else ' ' for c in value).split())
    return True,strings


SIGNATURE_SCRIPT = r"""
$PSModuleAutoLoadingPreference = 'None';
$security = $PSHOME + '\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1';
Import-Module -Name $security -ErrorAction Stop;
$sig = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $a[0] -ErrorAction Stop;
if ($null -eq $sig -or @($sig).Count -ne 1) { throw 'Windows returned no signature result.' };
[string]$sig.Status;
exit 0
"""
SIGNATURE_UNAVAILABLE = 'Not checked (Windows signature check unavailable)'


def signature_probe(path, system_root, check, environment):
    modules = Path(system_root)/'System32'/'WindowsPowerShell'/'v1.0'/'Modules'
    # PowerShell 7 and Windows PowerShell have different modules. Do not inherit its
    # user module folders or import modules by searching the user's path.
    env={k:v for k,v in environment.items() if k.upper()!='PSMODULEPATH'}
    env['PSModulePath']=str(modules)
    result=run_local(check,SIGNATURE_SCRIPT,(str(path),),env=env,
                     operation='Read Windows signature status').strip()
    require(re.fullmatch(r'[A-Za-z]{1,40}',result) is not None,
            'Windows did not return a recognizable signature result.')
    return result


def signature_status(path):
    require(os.name=='nt','Checking Windows signatures requires Windows.')
    from .windows_local_runner import checked
    try:
        return signature_probe(path,os.environ['SystemRoot'],checked,os.environ)
    except (OSError,ValueError,KeyError):
        raise CenterError('Windows could not check the signature. No unsigned result was assumed.') from None


def native_write(path,payload):
    require(os.name=='nt','Creating an EXE with embedded details requires Windows.')
    k=ctypes.WinDLL('kernel32',use_last_error=True)
    k.BeginUpdateResourceW.argtypes=[wintypes.LPCWSTR,wintypes.BOOL]
    k.BeginUpdateResourceW.restype=wintypes.HANDLE
    k.UpdateResourceW.argtypes=[wintypes.HANDLE,ctypes.c_void_p,ctypes.c_void_p,wintypes.WORD,ctypes.c_void_p,wintypes.DWORD]
    k.UpdateResourceW.restype=wintypes.BOOL
    k.EndUpdateResourceW.argtypes=[wintypes.HANDLE,wintypes.BOOL]
    k.EndUpdateResourceW.restype=wintypes.BOOL
    handle=k.BeginUpdateResourceW(str(path),False)
    require(handle,'Windows could not open the copy for a metadata update.')
    committed=False
    try:
        data=ctypes.create_string_buffer(payload)
        require(k.UpdateResourceW(handle,16,1,0x0409,data,len(payload)),
                'Windows refused to add the version resource to this copy.')
        committed=True
        require(k.EndUpdateResourceW(handle,False),'Windows could not save the metadata copy.')
    finally:
        if not committed:k.EndUpdateResourceW(handle,True)


def inspect_exe(path, details=None, sig=None):
    before,pe=read_pe(path)
    read_info=details or (native_verinfo if os.name=='nt' else lambda path:(False,{}))
    read_sig=sig or (signature_status if os.name=='nt' else lambda path:'Not checked')
    has,fields=read_info(path)
    try:
        signing=read_sig(path)
    except (OSError,ValueError,KeyError):
        signing=SIGNATURE_UNAVAILABLE
    require(sha(path)==sha_bytes(before),'The executable changed during the audit.')
    return {'filename':path.name,'sha256':sha_bytes(before),'size':len(before),'architecture':pe.architecture,
            'details_checked':os.name=='nt' or details is not None,'version_resource':has,
            'fields':fields,'windows_signature_status':signing,'certificate_directory':pe.certificate,
            'trailing_payload':pe.overlay,'managed_strong_name':pe.strong_name,
            'executed':False,'independently_searchable':False}


def candidate(source, dest, fields, *, read_details=None, read_signature=None, write_resource=None):
    details=read_details or native_verinfo
    sig=read_signature or signature_status
    write=write_resource or native_write
    data,pe=read_pe(source)
    require(not (pe.certificate or pe.overlay or pe.strong_name),
            'This EXE is signed or has an appended payload. Add version details in the original build before signing or packing.')
    name=source.stem+'-FileDetails.exe'
    result=dest/name
    with tempfile.TemporaryDirectory(prefix='.exe-review-',dir=dest) as scratch:
        pending=Path(scratch)/name
        pending.write_bytes(data)
        require(sha(source)==sha_bytes(data) and sha(pending)==sha_bytes(data),'The source changed while making the copy.')
        # Check the source and copy because trust can be location-specific.
        require(sig(source)=='NotSigned' and sig(pending)=='NotSigned',
                'Windows did not confirm that both files are unsigned. Use the original build process instead.')
        require(not details(pending)[0],
                'This EXE already has version information. Edit the details in its original build instead.')
        write(pending,version_resource(fields))
        after_data,after=read_pe(pending)
        require((pe.architecture,pe.subsystem,pe.entry,pe.executable_sections)==
                (after.architecture,after.subsystem,after.entry,after.executable_sections),
                'Executable sections changed. This candidate is not verified.')
        require(sha_bytes(after_data)!=sha_bytes(data),'No binary changes were recorded; the metadata copy is not verified.')
        has,new=details(pending)
        require(has and all(new.get(k)==v for k,v in fields.items()),
                'Windows did not read back all requested file details.')
        require(not (after.certificate or after.overlay or after.strong_name) and sig(pending)=='NotSigned',
                'The result did not pass the unsigned candidate checks.')
        require(sha_bytes(after_data)==sha(pending) and sha_bytes(data)==sha(source),'The source or result changed during verification.')
        with result.open('xb') as f:f.write(after_data)
    receipt={'source_filename':source.name,'source_sha256':sha_bytes(data),'candidate_filename':result.name,
             'candidate_sha256':sha_bytes(after_data),'fields':new,'architecture':pe.architecture,
             'executable_sections_match':True,'windows_signature_status':'NotSigned','executed':False,
             'ready_to_publish':False}
    text_file(dest/'EXE-Audit.json',json.dumps(receipt,ensure_ascii=False,indent=2))
    return result,receipt


def safe_link(url):
    if not url:return ''
    try:
        return public_link(url)
    except ValueError:
        return ''


def public_channels(p):
    from .distribution_center import CHANNELS
    rows=[]
    for key,c in p['channels'].items():
        last=c.get('check') or {}
        loc=safe_link(last.get('link',''))
        if loc and last.get('status') in PUBLIC_STATES and key in CHANNELS:
            rows.append((CHANNELS[key][0],loc))
    return rows


def listing(p, dest, page_url, download_url):
    m=p['meta']
    title=clean(m['name'],100)
    version=release(m['version'])
    summary=clean(m.get('summary',''),270)
    require(title and summary,'Add an application name and short description before creating the listing.')
    if page_url:public_link(page_url)
    if download_url:public_link(download_url)
    escape=html.escape
    full=clean(m.get('description',''),1500)
    supported=clean(m.get('platform',''),160)
    license=clean(m.get('license',''),80)
    publisher=clean(m.get('publisher',''),100)
    labels={k:clean(m.get(k,''),1024) for k in ('homepage','support','privacy')}
    channels=public_channels(p)
    links=[('Download or release page',download_url)] if download_url else []
    links+=channels
    links += [(k.title(),u) for k,u in labels.items() if safe_link(u)]
    links=list(dict.fromkeys(links))
    info=[
        ('Release',version),
        ('Publisher',publisher),
        ('Platform',supported),
        ('License',license),
    ]
    desc='\n'.join(f'<dt>{escape(k)}</dt><dd>{escape(v)}</dd>' for k,v in info if v)
    link_html='\n'.join(f'<li><a href="{escape(u,quote=True)}">{escape(label)}</a></li>' for label,u in links)
    schema={'@context':'https://schema.org','@type':'SoftwareApplication','name':title,
            'softwareVersion':version,'description':summary}
    if page_url:schema['url']=page_url
    if supported:schema['operatingSystem']=supported
    if publisher:schema['publisher']={'@type':'Organization','name':publisher}
    if download_url and urlsplit(download_url).path.lower().endswith(('.exe','.zip','.msix','.msixbundle','.nupkg')):
        schema['downloadUrl']=download_url
    # Do not make claims about price, ranking, ratings, or retailer availability.
    payload=json.dumps(schema,ensure_ascii=False).replace('&','\\u0026').replace('<','\\u003c').replace('>','\\u003e')
    canonical=(f'<link rel="canonical" href="{escape(page_url,quote=True)}">\n' if page_url else '')
    document=f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} {escape(version)} · Software release</title>
<meta name="description" content="{escape(summary,quote=True)}">
{canonical}<script type="application/ld+json">{payload}</script>
<style>
body {{ margin:0; background:#f4f6fb; color:#17233a; font-family:system-ui,sans-serif; line-height:1.6; }}
main {{ max-width:44rem; margin:2rem auto; padding:clamp(1rem,5vw,2.5rem); background:#fff; }}
h1 {{ line-height:1.2; }} a {{ color:#174473; overflow-wrap:anywhere; }}
a:focus-visible {{ outline:3px solid #174473; outline-offset:3px; }}
dt {{ font-weight:bold; }} dd {{ margin:0 0 .5em; }}
</style>
</head>
<body><main>
<h1>{escape(title)}</h1>
<p>{escape(summary)}</p>
{('<p>'+escape(full)+'</p>') if full else ''}
<h2>Release information</h2>
<dl>{desc}</dl>
<h2>Downloads and support</h2>
{('<ul>'+link_html+'</ul>') if links else '<p>No public download link has been listed yet.</p>'}
</main></body></html>"""
    text_file(dest/'index.html',document)
    text_file(dest/'Listing-Review.txt',
              'Local preview, not a published listing. Host this page on a public HTTPS website and link to it from your repository, release notes or manifest. '
              'Check the exact download version, links, and accessibility before sharing. Structured app metadata can help services understand the page, but cannot guarantee discovery.')
    return dest/'index.html'


def extras_check(alias,version,get=None):
    word(alias)
    return verify('scoop',{'id':'ScoopInstaller/Extras','package':alias,'ref':'master'},version,get)


def own_bucket_check(p):
    row=p['channels'].get('scoop') or {}
    r=row.get('check') or {}
    source=safe_link(r.get('link',''))
    bucket=(row.get('id') or '').casefold()
    if r.get('status')=='Public manifest confirmed' and bucket and bucket not in ('scoopinstaller/extras','scoopinstaller/main'):
        return source
    return ''


def lift_manifest(p, path, dest):
    require(path.suffix=='.json' and regular(path).st_size<=128*1024,'Choose a reviewed Scoop JSON manifest no larger than 128 KiB.')
    alias=word(path.stem)
    raw=path.read_bytes()
    d=json.loads(raw.decode('utf-8-sig'))
    require(isinstance(d,dict) and d.get('version')==p['meta']['version'],'The manifest version must match this application release.')
    for key in ('description','homepage','license'):
        require(isinstance(d.get(key),str) and d[key],f'Add the manifest {key} before preparing an Extras review copy.')
    public_link(d['homepage'])
    addresses=[]
    configs=[d]
    if 'architecture' in d:
        require(isinstance(d['architecture'],dict) and d['architecture'],'The manifest architecture section is invalid.')
        configs.extend(d['architecture'].values())
    for x in configs:
        require(isinstance(x,dict),'The manifest download section is invalid.')
        if 'url' not in x and 'hash' not in x:continue
        require(isinstance(x.get('url'),str) and isinstance(x.get('hash'),str) and re.fullmatch(r'[0-9a-fA-F]{64}',x['hash']),
                'This helper expects one public ZIP and SHA-256 for each configured architecture.')
        public_link(x['url'])
        addresses.append(x['url'])
    require(addresses,'The manifest has no verifiable public download.')
    require(any(bool(x.get('bin') or x.get('shortcuts')) for x in configs),
            'Review the manifest’s launcher or shortcut mapping before submitting.')
    folder=dest/'bucket'
    folder.mkdir()
    out=folder/(alias+'.json')
    with out.open('xb') as f:f.write(raw)
    require(sha(out)==sha_bytes(raw) and sha(path)==sha_bytes(raw),'The manifest changed during the copy.')
    text_file(dest/'Scoop-Extras-Review.txt','\n'.join([
        'Scoop Extras contribution review for '+p['meta']['name']+' '+d['version'],
        'Extras is optional. Your own public Scoop bucket already gives users a direct install route. Submit to Extras only if you want discovery for users who enable Extras.',
        'Official bucket: '+EXTRAS,
        'Contribution guide: '+CONTRIBUTING,
        'Suggested contribution title: '+alias+': Add version '+d['version'],
        'First check that this name is not already in Extras and inspect any open review.',
        'Review the exact download URL and checksum, launcher mapping, and all installation actions. Test in an isolated standard-user Windows account before a submission.',
        'In your fork, add only the reviewed manifest in the bucket folder and request a review in the official repository.',
        'This is a review copy only. DBP did not run the manifest, contact moderators, open a request, or publish anything.',
        'Manifest SHA-256: '+sha_bytes(raw),
    ]))
    return out


def show_audit(audit):
    print('File: '+audit['filename']+' ('+audit['architecture']+')')
    print('SHA-256: '+audit['sha256'])
    if audit['details_checked']:
        for key,label in FIELDS.items():
            print(label+': '+(audit['fields'].get(key) or 'Not embedded'))
    else:
        print('Embedded file details must be read on Windows.')
    print('Windows signature status: '+audit['windows_signature_status'])
    if audit['windows_signature_status']==SIGNATURE_UNAVAILABLE:
        print('The file details and checksum were still recorded. DBP will not create a metadata copy until Windows confirms the file is unsigned.')
    if audit['certificate_directory'] or audit['trailing_payload'] or audit['managed_strong_name']:
        print('This file is not eligible for metadata stamping. Use the original build pipeline if changes are needed.')
    print('No executable was run. File details help Windows identify the file, not people find it online.')


def menu(p):
    while True:
        print('\nExecutable details and public discovery')
        k=choose([('audit','Audit a Windows EXE and save an evidence file'),
                  ('stamp','Create an unsigned copy with embedded Windows file details'),
                  ('listing','Export a standalone discovery page'),
                  ('extras','Check Scoop Extras or prepare an optional contribution')])
        if k is None:return
        if k=='audit':
            path=prompt_path('Windows executable')
            if not path:continue
            row=inspect_exe(path)
            show_audit(row)
            dst=fresh()
            text_file(dst/'EXE-Audit.json',json.dumps(row,ensure_ascii=False,indent=2))
            print('Audit saved in: '+str(dst))
        elif k=='stamp':
            require(os.name=='nt','Creating an EXE with embedded details requires Windows.')
            source=prompt_path('Original unsigned Windows EXE')
            if not source:continue
            m=p['meta']
            desc=ask('File description, up to 180 characters (Enter uses saved short description): ') or m.get('summary','')
            v=ask('Windows numeric file version (Enter uses the saved release version): ') or m['version']
            fields=build_metadata(m['name'],v,desc,m.get('publisher',''))
            print('Original stays unchanged. Use a new version or unpublished build; never overwrite an already published file.')
            print('Signed, already versioned, and appended-payload executables are not supported by this preparation step.')
            if ask('Type PREPARE to create a new unsigned test copy: ')!='PREPARE':continue
            out=fresh()
            result,receipt=candidate(source,out,fields)
            print('New unsigned EXE: '+str(result))
            print('Windows read back the details, and the executable code sections matched.')
            print('SHA-256: '+receipt['candidate_sha256'])
            print('Run your normal install and launch acceptance before distribution. Sign separately if needed.')
        elif k=='listing':
            page=ask('Final HTTPS address where this page will be hosted, if known (Enter skips): ')
            url=ask('Official public release or download link (Enter skips): ')
            pth=listing(p,fresh(),page,url)
            print('Open your local listing preview: '+str(pth))
            print('It will not be discoverable until you host and link to it. Nothing was uploaded.')
        else:
            extras_menu(p)


def extras_menu(p):
    print('Extras is optional. If you already have a public custom Scoop bucket, users can install from it after adding that bucket.')
    custom=own_bucket_check(p)
    if custom:
        print('This release already has a verified public custom bucket manifest: '+custom)
    else:
        print('No exact public custom bucket manifest has been verified in this workspace yet.')
    k=choose([('check','Check the official Extras bucket for this app and version'),
              ('handoff','Export optional Extras manifest and review guide')])
    if k=='check':
        name=ask('Package name in Scoop (without .json): ')
        if not name:return
        if ask('Type CHECK to read the public Extras manifest: ')!='CHECK':return
        check=extras_check(name,p['meta']['version'])
        print(check.status+': '+check.detail)
        if check.link:print(check.link)
        print('This result does not affect your custom bucket.')
    elif k=='handoff':
        path=prompt_path('Reviewed Scoop manifest')
        if path:
            dest=fresh()
            print('Extras review copy: '+str(lift_manifest(p,path,dest)))
            print('No pull request or submission was made.')


def walkthrough(p):
    print('\nHow Distribution Center works')
    print('1. Start with one application and version.')
    print('   Pick an existing release or add a new one. Keep each version separate so its files and status cannot be confused.')
    print('2. Tell people what the application does.')
    print('   Add your description, publisher, supported platform, license, support and privacy links. AI writing is not available yet.')
    print('3. Choose where to send it.')
    print('   Add a channel and its identifier in the app. The same reviewed ZIP can go to more than one channel.')
    print('   A custom public Scoop bucket works on its own; Scoop Extras is optional.')
    print('4. Build local files or attach files you already trust.')
    print('   A prepared file is not a public release. Give DBP the existing project or prepared installer when a build needs one.')
    print('   Audit Windows file details without opening the EXE. Use a new test copy for metadata changes, never an old public installer.')
    print('5. Finish account-only steps on the provider website.')
    print('   Use the channel’s help link when you need to upload, sign, submit for review, or publish. Then record the status you saw.')
    print('6. Verify what someone else can find.')
    print('   Check one public channel or all configured channels. Keep local files, your submission status, and public results separate.')
    print('   A public manifest does not prove installation. Compare the download, then test install and launch separately.')
    print('7. Share or archive the result.')
    print('   Export a public status and listing copy for your destination, or an internal one for review. Nothing is sent automatically.')
    print('   A discovery-page preview becomes searchable only after you host it and link to it.')
    print('   Marketing and outreach ideas (AI) is a coming-soon option, not an active service.')
    from .distribution_center import CHANNELS, CHANNEL_HELP
    if p['channels']:
        print('\nOfficial help for your selected channels')
        for k in p['channels']:
            if k in CHANNEL_HELP:print(CHANNELS[k][0]+': '+CHANNEL_HELP[k])
    else:
        print('Choose a distribution channel to see its official help link here.')
