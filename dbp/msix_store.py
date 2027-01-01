"""Offline desktop MSIX inspection, unsigned packaging and Store worksheet."""
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from tempfile import mkdtemp
import xml.etree.ElementTree as ET
from pathlib import Path
from zipfile import BadZipFile, ZipFile
from urllib.parse import unquote
from .static_tools import folder, path_prompt, public_link, regular, sha, text_prompt

PACKAGE_NS='http://schemas.microsoft.com/appx/manifest/foundation/windows10'
RESTRICTED_NS='http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities'
UAP5_NS='http://schemas.microsoft.com/appx/manifest/uap/windows10/5'
CONSOLE_NAMESPACES={
    'desktop4':'http://schemas.microsoft.com/appx/manifest/desktop/windows10/4',
    'iot2':'http://schemas.microsoft.com/appx/manifest/iot/windows10/2',
    'uap10':'http://schemas.microsoft.com/appx/manifest/uap/windows10/10',
}
MAX_XML=256*1024
MAX_TOTAL=512*1024*1024
MAX_FILES=4096
STORE_DOC='https://learn.microsoft.com/en-us/windows/apps/publish/store-readiness-checklist'
CAPS_DOC='https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/manage-submission-options#restricted-capabilities'
PRIVACY_DOC='https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/enter-app-properties'
STAGING_GENERATED={'appxblockmap.xml','[content_types].xml','appxsignature.p7x','appxmetadata/codeintegrity.cat'}

def require(ok,message):
    if not ok:
        raise ValueError(message)


def safe_name(name):
    s=name.replace(chr(92),'/')
    require(s and not s.startswith('/') and not re.search(r'[:\x00-\x1f\x7f]',s)
            and all(x not in ('','.','..') and x==x.rstrip(' .') for x in s.split('/')),
            'Unsafe Windows package path.')
    return s


def package_member_name(name):
    """Map an OPC part name to its literal Windows package path exactly once."""
    # MakeAppx stores e.g. Review Tools as Review%20Tools. Decode each
    # component separately, never allow an escape to introduce a separator,
    # and retain all existing path, collision and traversal checks.
    name = safe_name(name)
    parts = []
    for part in name.split('/'):
        require(not re.search(r'%(?![0-9A-Fa-f]{2})', part),
                'Malformed MSIX part escape.')
        try:
            decoded = unquote(part, encoding='utf-8', errors='strict')
        except UnicodeDecodeError as exc:
            raise ValueError('Invalid UTF-8 MSIX part escape.') from exc
        require('/' not in decoded and chr(92) not in decoded,
                'MSIX part escape introduces a path separator.')
        parts.append(decoded)
    return safe_name('/'.join(parts))


def check_console_alias(app):
    for alias in app.iter(f'{{{UAP5_NS}}}AppExecutionAlias'):
        for prefix,namespace in CONSOLE_NAMESPACES.items():
            if alias.get(f'{{{namespace}}}Subsystem')=='console':
                require(app.get(f'{{{namespace}}}SupportsMultipleInstances') in ('true','1'),
                        f'Console AppExecutionAlias in Application {app.get("Id", "[no Id]")} '
                        f'requires {prefix}:SupportsMultipleInstances="true" on that Application.')


def parse_manifest(raw):
    require(0<len(raw)<=MAX_XML,'Manifest exceeds local review limits.')
    if raw.startswith((b'\xff\xfe',b'\xfe\xff')):
        text=raw.decode('utf-16')
    else:
        text=raw.decode('utf-8-sig')
    require(not re.search(r'<!\s*(?:DOCTYPE|ENTITY)',text,re.I),'External or expanded XML declarations are not allowed.')
    root=ET.fromstring(text)
    ns={'p':PACKAGE_NS}
    require(root.tag=='{'+PACKAGE_NS+'}Package','Not a Windows 10 MSIX package manifest.')
    ids=root.findall('p:Identity',ns)
    require(len(ids)==1,'Manifest must declare one package identity.')
    i=ids[0]
    name,publisher,version,arch=(i.get(k,'') for k in ('Name','Publisher','Version','ProcessorArchitecture'))
    require(re.fullmatch(r'[A-Za-z0-9.-]{3,50}',name) and publisher and len(publisher)<=512
            and not any(ord(c)<32 or ord(c)==127 for c in publisher) and arch in ('x86','x64','arm','arm64','neutral'),
            'Missing or invalid package name, publisher, or architecture.')
    require(re.fullmatch(r'[0-9]{1,5}(?:\.[0-9]{1,5}){3}',version)
            and all(int(n)<=65535 for n in version.split('.')),'Invalid four-part package version.')
    targets=[(t.get('Name',''),t.get('MinVersion','')) for t in root.findall('p:Dependencies/p:TargetDeviceFamily',ns)]
    caps=sorted({c.get('Name') for c in root.findall('p:Capabilities/*',ns)
                 if c.tag.startswith('{'+RESTRICTED_NS+'}') and c.get('Name')})
    paths=set()
    for app in root.findall('p:Applications/p:Application',ns):
        check_console_alias(app)
        if app.get('Executable'):
            paths.add(safe_name(app.get('Executable')))
        for entry in app:
            if entry.tag.endswith('}VisualElements'):
                paths.update(safe_name(value) for key,value in entry.attrib.items() if key.endswith('Logo') and value)
    logo=root.find('p:Properties/p:Logo',ns)
    if logo is not None and logo.text:
        paths.add(safe_name(logo.text.strip()))
    return {'identity':name,'publisher':publisher,'version':version,'architecture':arch,
            'device_families':targets,'restricted_capabilities':caps,'referenced_files':sorted(paths)}


def zip_payload(path):
    regular(path)
    require(path.suffix.lower() in ('.msix','.appx'),'Choose a single .msix or .appx package.')
    require(path.stat().st_size<=MAX_TOTAL,'Archive exceeds the 512 MiB review limit.')
    with ZipFile(path) as z:
        info=z.infolist()
        require(len(info)<=MAX_FILES and sum(x.file_size for x in info)<=MAX_TOTAL,
                'Archive exceeds local review limits.')
        found={}
        for member in info:
            if member.is_dir():
                package_member_name(member.filename.rstrip('/'))
                continue
            n=package_member_name(member.filename)
            k=n.lower()
            require(k not in found and not stat.S_ISLNK(member.external_attr >> 16),
                    'Archive has duplicate file names or symlinks.')
            found[k]=(n,member)
        require('appxmanifest.xml' in found,'Missing AppxManifest.xml.')
        manifest=found['appxmanifest.xml'][1]
        require(manifest.file_size<=MAX_XML,'Package manifest is too large.')
        m=parse_manifest(z.read(manifest))
        missing=[r for r in m['referenced_files'] if r.lower() not in found]
        digests={}
        for k,(_,i) in found.items():
            with z.open(i) as f:
                digests[k]=hashlib.file_digest(f,'sha256').hexdigest()
        m.update(file_count=len(found),manifest_references_missing=missing,
                 signature_entry_present='appxsignature.p7x' in found,
                 package_sha256=sha(path),expected_hash_status='not supplied',
                 package_format_entries_present={'appxblockmap.xml','[content_types].xml'}<=found.keys(),
                 certification_status='not checked')
        return m,digests


def inspect(path,expected=''):
    if expected:
        require(re.fullmatch(r'[A-Fa-f0-9]{64}',expected),'Expected SHA-256 must be 64 hex characters.')
    report,_=zip_payload(path)
    if expected:
        report['expected_hash_status']='MATCH' if report['package_sha256']==expected.lower() else 'MISMATCH'
    return report


def ordinary_dir(path):
    i=path.lstat()
    require(stat.S_ISDIR(i.st_mode) and not getattr(i,'st_file_attributes',0)&0x400,
            'Choose a real local staging directory, not a linked directory.')
    for parent in path.parents:
        i=parent.lstat()
        require(not stat.S_ISLNK(i.st_mode) and not getattr(i,'st_file_attributes',0)&0x400,
                'Staging path traverses a linked directory.')
    return path


def stage_files(source):
    ordinary_dir(source)
    files={}
    total=0
    for root,dirs,names in os.walk(source,followlinks=False):
        here=Path(root)
        for name in dirs:
            ordinary_dir(here/name)
        for name in names:
            f=here/name
            rel=safe_name(f.relative_to(source).as_posix())
            k=rel.lower()
            require(k not in files and k not in STAGING_GENERATED and len(files)<MAX_FILES,
                    'Stage contains duplicate, generated, signed, or too many files.')
            total+=regular(f).st_size
            require(total<=MAX_TOTAL,'Stage exceeds the 512 MiB limit.')
            files[k]=(rel,f)
    require('appxmanifest.xml' in files,'Stage needs AppxManifest.xml at its root.')
    p=files['appxmanifest.xml'][1]
    require(regular(p).st_size<=MAX_XML,'Manifest is too large.')
    with p.open('rb') as f:
        report=parse_manifest(f.read(MAX_XML+1))
    require(report['version'].endswith('.0'),'Store package revision must be zero for this build workflow.')
    require(report['architecture']=='x64' and len(report['device_families'])==1
            and report['device_families'][0][0]=='Windows.Desktop',
            'This builder supports reviewed x64 Windows.Desktop staging only.')
    require(all(n.lower() in files for n in report['referenced_files']),
            'A manifest executable or logo is missing from the stage.')
    return report,files


def native_pack(sdk,stage,pkg):
    require(os.name=='nt','Building requires Windows and a signed Windows SDK MakeAppx.')
    require(sdk.name.lower()=='makeappx.exe','Choose a Windows SDK makeappx.exe.')
    regular(sdk)
    from .windows_local_runner import checked
    script=r"""$security=Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1';
Import-Module -Name $security -ErrorAction Stop;
$q=Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $a[0] -ErrorAction Stop;
if($q.Status -ne 'Valid' -or $q.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)'){
    throw 'MakeAppx is not verified as Microsoft signed.'
};
& $a[0] pack /d $a[1] /p $a[2] /no; exit $LASTEXITCODE"""
    checked(script,(str(sdk),str(stage),str(pkg)),operation='Verify SDK publisher and build unsigned MSIX')


def check_build_parent(source,parent):
    require(parent.is_absolute() and not parent.drive.startswith(chr(92)*2),
            'Use a full local path to an existing output folder.')
    ordinary_dir(parent)
    source,parent=source.resolve(strict=True),parent.resolve(strict=True)
    require(source not in (parent,*parent.parents),
            'Choose an output folder outside the source staging folder.')
    return parent


def new_build_folder(source,parent):
    parent=check_build_parent(source,parent)
    return Path(mkdtemp(prefix='DPB-MSIX-',dir=parent))


def build(source,sdk,dest,packer=native_pack):
    report,files=stage_files(source)
    dest=check_build_parent(source,dest.absolute())
    snapshot=dest/'Stage'
    snapshot.mkdir()
    expected={}
    for key,(rel,original) in files.items():
        before=sha(original)
        candidate=snapshot/rel
        candidate.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(original,candidate)
        require(before==sha(candidate) and sha(original)==before,
                'Source file changed during staging; nothing verified.')
        expected[key]=before
    check,_=stage_files(snapshot)
    require(check==report,'Manifest changed during copy.')
    pkg=dest/'Store-Candidate-UNSIGNED.msix'
    packer(sdk,snapshot,pkg)
    result,actual=zip_payload(pkg)
    require(not result['signature_entry_present'] and result['package_format_entries_present']
            and not result['manifest_references_missing'] and set(actual)-set(expected)<=STAGING_GENERATED
            and all(actual.get(k)==h for k,h in expected.items()),'Package does not match the staged payload.')
    result['staged_members_verified']=len(expected)
    result['staged_sha256']=expected
    result['uploaded']=False
    with (dest/'MSIX-Verification.json').open('x',encoding='utf-8') as f:
        json.dump(result,f,indent=2)
    return pkg,result


def worksheet(info, policy=''):
    if policy:
        public_link(policy)
    privacy_status=('URL supplied; signed-out reachability and exact-build coverage still require review.'
                    if policy else 'BLOCKED: no public privacy policy URL supplied.')
    notes=['MSIX Store preparation - review before submitting',
           'Identity: '+info['identity'],'Version: '+info['version'],'Architecture: '+info['architecture'],
           'Restricted capabilities: '+(', '.join(info['restricted_capabilities']) or 'none declared'),
           '','This is a local worksheet. No capability approval or Store certification was performed.',
           '',STORE_DOC,CAPS_DOC,'','[ ] Match Partner Center product identity and publisher.',
           '[ ] Review desktop device families, minimum Windows version, and package version.',
           '[ ] Review the uploaded package and note any Partner Center validation warnings.',
           '[ ] Run isolated install, launch and removal against the exact tested build; test signing is not public publisher trust.',
           '[ ] Verify pricing, markets, hardware requirements, IARC, listing text and real screenshots.',
           '[ ] Enter a public privacy policy URL in Partner Center. Win32/Desktop Bridge apps always need one.',
           'Privacy policy URL: '+(policy or '[not supplied]'),
           'Privacy review status: '+privacy_status,
           '[ ] Open the URL signed out and confirm readability and exact-build data handling.',
           PRIVACY_DOC,
           '[ ] Disclose known WACK warnings and include short reviewer test steps. Submit only after owner review.',
           '', 'Restricted capability justification: confirm each claim against the shipped build.']
    for capability in info['restricted_capabilities']:
        notes += ['',capability]
        if capability=='runFullTrust' and info['identity']=='NathanVarner27.ProjectShell' and info['publisher']=='CN=1FFDF845-F97E-45FB-9F58-B0BE9D443336':
            notes+=['ProjectShell example; review, edit and paste only if it matches this build:',
                    'ProjectShell is a local Windows project and PowerShell session manager. Its packaged desktop launcher starts Windows PowerShell to run the included ProjectShell script. It saves local project profiles, creates desktop shortcuts, and launches the local folders, scripts, or tools the user chooses.',
                    'Normal launches use the signed-in user permissions. Administrator mode is explicitly selected by the user and Windows UAC handles approval; the app does not bypass UAC.',
                    'Reviewer test: create a shortcut to an existing writable folder, open it, and confirm it starts a standard-user PowerShell session in that folder.']
        else:
            notes+=['Why needed: [describe the exact user-facing operation and why a nonrestricted option is insufficient]',
                    'When used: [describe user action, files or APIs accessed, and permission boundaries]',
                    'Tester steps: [provide a short reproducible standard-user test]']
    return '\n'.join(notes)+'\n'


def github_policy(repo,ref,path):
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}',repo) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',ref):
        raise ValueError('Enter GitHub owner/repo and a simple branch, tag or commit.')
    rel=safe_name(path)
    require(all(re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',x) for x in rel.split('/'))
            and all(x not in ('.','..') for x in (*repo.split('/'),ref)),
            'Enter a simple repository file path, such as PRIVACY.md.')
    return public_link(f'https://github.com/{repo}/blob/{ref}/{rel}')


def privacy_review(access,collect,transmit,dependencies,policy='',capabilities=None):
    answers=(access,collect,transmit,dependencies)
    require(all(a in ('yes','no','unsure') for a in answers),'Use yes, no or unsure for each privacy question.')
    if policy:
        public_link(policy)
    if 'yes' in answers[:3]:
        outcome='Provide a public privacy-policy URL for Microsoft Store review: you reported personal-information handling.'
    elif 'unsure' in answers or dependencies=='yes':
        outcome='Review the actual app and third-party integrations before deciding. Do not treat this result as optional.'
    else:
        outcome='You reported no personal-information handling. Verify the exact package and its capabilities.'
    return '\n'.join(['DBP privacy-policy link worksheet','User-reported answers only; no legal or Store compliance certification.',
           'Accesses personal information (including on-device access): '+access,
           'Collects or stores personal information: '+collect,
           'Transmits or shares personal information: '+transmit,
           'SDKs, telemetry, crash reporting or integrations need review: '+dependencies,
           'Restricted capabilities observed: '+(', '.join(capabilities) if capabilities else ('none observed' if capabilities is not None else 'package not inspected')),
           '',outcome,
           'Desktop Bridge and Win32 products still need a privacy policy for Microsoft Store. Enter its public URL in Partner Center.','',
           'Privacy policy URL: '+(policy or '[not supplied]'),
           'URL status: '+('Entered but not fetched or verified.' if policy else 'No URL entered.'),
           'Store privacy review status: '+('Pending signed-out and exact-build review.' if policy else 'BLOCKED: no public privacy policy URL supplied.'),
           'Open the URL signed out. Confirm it is public, readable, describes this exact app/version, and matches its data handling.',
           'Review local data, optional network features, support requests, and third-party services.',
           'A GitHub file or other public HTTPS policy page can be used if the destination accepts it. A repository or release-list home page is not a policy.',
           'For non-Store channels, check the destination rules and applicable privacy obligations separately.',
           'Microsoft Store guidance: '+PRIVACY_DOC,''])


def privacy_menu(info, saved_policy=''):
    print('Privacy policy: answer for the exact build, including optional features and bundled services.')
    ans=[]
    for label in ('Accesses personal information, including on-device access',
                  'Collects or stores personal information',
                  'Transmits or shares personal information',
                  'Uses SDKs, telemetry, crash reporting or integrations that need review'):
        raw=text_prompt(label+' [yes/no/unsure; Enter = unsure]: ').lower()
        ans.append({'y':'yes','n':'no','u':'unsure','':'unsure'}.get(raw,raw))
    print('1. Use an existing public HTTPS policy link')
    print('2. Build a GitHub file link from owner/repo, ref and policy path')
    if saved_policy:
        print('3. Use the saved policy link (review for this exact build)')
    print('Enter. Skip link')
    n=text_prompt('Number: ')
    link=''
    if n=='1':
        link=text_prompt('Public policy HTTPS URL: ')
    elif n=='2':
        repo=text_prompt('GitHub owner/repo: ')
        ref=text_prompt('Branch, tag or commit (Enter = main): ') or 'main'
        path=text_prompt('Policy file path (Enter = PRIVACY.md): ') or 'PRIVACY.md'
        link=github_policy(repo,ref,path)
    elif n=='3' and saved_policy:
        link=saved_policy
    elif n:
        raise ValueError('Choose a listed link option.')
    report=privacy_review(*ans,policy=link,capabilities=info['restricted_capabilities'] if info is not None else None)
    print(report)
    if text_prompt('Type EXPORT to write Privacy-Policy-Link.txt (Enter returns): ')=='EXPORT':
        dest=folder()/'Privacy-Policy-Link.txt'
        with dest.open('x',encoding='utf-8') as f:f.write(report)
        print('Local privacy worksheet: '+str(dest))
    return link


def default_sdk():
    base=Path(os.environ.get('ProgramFiles(x86)',r'C:\Program Files (x86)'))/'Windows Kits'/'10'/'bin'
    paths=[p for p in base.glob('10.0.*.*/x64/makeappx.exe')
           if re.fullmatch(r'10\.0\.\d+\.\d+',p.parents[1].name)]
    return max(paths,key=lambda p:tuple(map(int,p.parents[1].name.split('.'))),default=None)


def menu():
    current=None
    current_policy=''
    while True:
        print('\nDBP MSIX Store Preparation (local only)')
        print('1. Inspect MSIX identity, capability, contents and checksum\n2. Inspect a reviewed staging folder\n3. Build unsigned desktop MSIX and verify the staged bytes\n4. Export Store readiness and restricted-capability worksheet\n5. Privacy-policy guidance and link export\n0. Return')
        try:
            n=text_prompt('Number: ')
            if n=='0':
                return
            if n=='1':
                p=path_prompt('Single MSIX path (Enter cancels): ')
                if p:
                    current=inspect(p,text_prompt('Trusted SHA-256 (optional): '))
                    current_policy=''
                    print(json.dumps(current,indent=2))
                    print('A signature entry is not a trusted signature. No certification performed.')
            elif n in ('2','3'):
                p=path_prompt('Reviewed stage folder (Enter cancels): ')
                if not p:continue
                stage,files=stage_files(p.absolute())
                print(json.dumps({**stage,'staged_files':len(files)},indent=2))
                if n=='2':
                    current=stage
                    current_policy=''
                    continue
                require(os.name=='nt','Building requires Windows.')
                sdk=default_sdk()
                override=path_prompt('MakeAppx path (Enter uses '+(str(sdk) if sdk else 'no available default')+'): ')
                sdk=override or sdk
                require(sdk is not None,'No MakeAppx selected.')
                output=path_prompt('Existing local output folder (Enter cancels): ')
                if output is None:continue
                output=check_build_parent(p,output)
                if text_prompt('Type BUILD UNSIGNED MSIX to continue: ')!='BUILD UNSIGNED MSIX':
                    continue
                dest=new_build_folder(p,output)
                print('Build and readback folder: '+str(dest))
                pkg,current=build(p.absolute(),sdk.absolute(),dest)
                current_policy=''
                print('PASS: package structure and staged bytes match: '+str(pkg))
                print('SHA-256: '+current['package_sha256'])
                print('No signing, installation, upload, or certification.')
            elif n=='5':
                current_policy=privacy_menu(current,current_policy)
            elif n=='4':
                require(current is not None,'Inspect a package or staging folder first.')
                p=folder()/'Store-Capability-Worksheet.txt'
                with p.open('x',encoding='utf-8') as f:f.write(worksheet(current,current_policy))
                print('Local worksheet: '+str(p))
            else:
                print('Choose a displayed number.')
        except (EOFError,KeyboardInterrupt):
            return
        except (ValueError,OSError,BadZipFile,ET.ParseError,subprocess.SubprocessError) as e:
            print('Blocked: '+str(e)+'; nothing uploaded.')
