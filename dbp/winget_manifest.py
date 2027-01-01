"""WinGet community manifest preparation and fail-closed preflight.

Only official version metadata / schema documents are fetched. Privacy policy
links are reviewed by the operator, never fetched by this module. No submission.
"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from urllib.parse import urlsplit

from .distribution_safety import SafetyError, digest, linked, PATTERNS
from .static_tools import public_link

MINIMUM_SCHEMA = '1.28.0'
SCHEMA_INDEX = 'https://api.github.com/repos/microsoft/winget-pkgs/contents/doc/manifest/schema?ref=master'
SCHEMA_SOURCE = 'https://raw.githubusercontent.com/microsoft/winget-cli/master/schemas/JSON/manifests'
PROJECTSHELL_PRIVACY = 'https://github.com/NathanVarner27/ProjectShell/blob/main/PRIVACY.md'
TYPE_SUFFIX = {'version': '', 'installer': '.installer', 'defaultLocale': '.locale.en-US'}
KINDS = tuple(TYPE_SUFFIX)
VERSION = re.compile(r'(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}')
PACKAGE_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)+')
PACKAGE_VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9.+_-]{0,69}')
HASH = re.compile(r'[0-9a-fA-F]{64}')
REVIEW_KEYS = {'PackageIdentifier','PackageVersion','ManifestType','ManifestVersion','PackageLocale','DefaultLocale','PrivacyUrl'}
MAX_YAML = 256 * 1024


def version_tuple(value):
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        raise SafetyError('Invalid WinGet manifest schema version.')
    return tuple(map(int, value.split('.')))


def schema_header(kind, version):
    version_tuple(version)
    if kind not in KINDS:
        raise SafetyError('A community submission needs version, installer and default-locale manifests.')
    return f'https://aka.ms/winget-manifest.{kind}.{version}.schema.json'


@dataclass(frozen=True)
class Schema:
    version: str
    def __post_init__(self):
        if version_tuple(self.version) < version_tuple(MINIMUM_SCHEMA):
            raise SafetyError('Obsolete WinGet schema; refresh official Microsoft metadata.')
    def url(self, kind):
        return schema_header(kind, self.version)


def current_schema(fetch=None):
    """Use highest stable schema listed by Microsoft, never a saved profile value.

    Fail closed if discovery is unavailable, older than the reviewed floor,
    or official JSON documents cannot be confirmed. Local winget validates the
    actual YAML afterwards; a stale client cannot grant acceptance.
    """
    if fetch is None:
        from .distribution_center import fetch
    try:
        status, raw = fetch(SCHEMA_INDEX)
        if status != 200:
            raise SafetyError('Current Microsoft WinGet schema could not be checked. Retry; no old-schema fallback.')
        items = json.loads(raw)
        if not isinstance(items, list) or not items or len(items)>=1000:
            raise SafetyError('Unexpected Microsoft schema index; no manifest generated.')
        candidates = [x.get('name') for x in items if isinstance(x, dict) and x.get('type') == 'dir'
                      and isinstance(x.get('name'), str) and VERSION.fullmatch(x['name'])]
        if not candidates:
            raise SafetyError('No stable official WinGet schema found.')
        schema = Schema(max(candidates, key=version_tuple))
        for kind in KINDS:
            path = f'{SCHEMA_SOURCE}/v{schema.version}/manifest.{kind}.{schema.version}.json'
            status, raw = fetch(path)
            data = json.loads(raw) if status == 200 else {}
            if not isinstance(data, dict) or not isinstance(data.get('$id'), str) or data['$id'].casefold() != schema.url(kind).casefold() or not isinstance(data.get('properties'), dict):
                raise SafetyError('Official WinGet schema document could not be verified. No manifest generated.')
        return schema
    except SafetyError:
        raise
    except (OSError, ValueError, KeyError, TypeError):
        raise SafetyError('Current Microsoft WinGet schema unavailable. Retry; no old-schema fallback.') from None


def privacy_review(required, url, *, projectshell=False):
    """Explicit privacy decision, not a legal judgment or automated URL read."""
    if type(required) is not bool:
        raise SafetyError('Privacy applicability must be explicitly reviewed for this release.')
    if projectshell and not required:
        raise SafetyError('ProjectShell processes project names, paths and settings; review its public privacy policy.')
    if required:
        try:
            url = public_link(url)
            host = urlsplit(url).hostname
            if not host or host.lower() == 'localhost' or '.' not in host or host.lower().endswith(('.local', '.localhost', '.internal')):
                raise ValueError()
            try:
                ipaddress.ip_address(host)
            except ValueError:
                pass
            else:
                raise ValueError()
        except (ValueError, TypeError):
            raise SafetyError('A reviewed public HTTPS privacy policy URL is required.') from None
        if projectshell and url != PROJECTSHELL_PRIVACY:
            raise SafetyError('Review the exact published ProjectShell privacy policy URL.')
        return {'required': True, 'url': url}
    if url:
        raise SafetyError('Privacy policy URL and not-applicable decision conflict.')
    return {'required': False, 'url': ''}


def prompt_privacy(existing='', *, projectshell=False, ask=input):
    print('Privacy review is required for every WinGet preparation. Review policy 1.5.1:')
    print('https://learn.microsoft.com/windows/package-manager/package/windows-package-manager-policies#151')
    print('Local names, paths, accounts, commands, diagnostics and saved settings may identify a person.')
    if projectshell:
        required = True
        print('ProjectShell uses locally stored project information; a public privacy policy is required.')
    else:
        answer = ask('Does this application access, store, collect or transmit personal information, or otherwise require a privacy policy? YES / NO (Enter or unknown stops): ').strip().upper()
        if answer not in ('YES','NO'):
            raise SafetyError('Privacy applicability unresolved; no manifest prepared.')
        required = answer == 'YES'
    if not required:
        if existing:
            raise SafetyError('A privacy URL is already recorded; review metadata before marking it not applicable.')
        if ask('Type PRIVACY NOT APPLICABLE only after reviewing the application and policy (Enter stops): ').strip() != 'PRIVACY NOT APPLICABLE':
            raise SafetyError('Privacy applicability unresolved; no manifest prepared.')
        return privacy_review(False, '')
    candidate = PROJECTSHELL_PRIVACY if projectshell else existing
    if candidate:
        print('Existing policy URL: ' + candidate)
    entered = ask('Exact public privacy policy URL (Enter uses the URL shown, if any): ').strip()
    policy = privacy_review(True, entered or candidate, projectshell=projectshell)
    print('Open this URL signed out in your browser, check it describes this release, and correct outdated policy content before continuing.')
    if ask('Type VERIFY PRIVACY URL after that review (Enter stops): ').strip() != 'VERIFY PRIVACY URL':
        raise SafetyError('Privacy policy review not confirmed; no manifest prepared.')
    return policy


def filename(kind, identifier):
    if not isinstance(identifier, str) or not PACKAGE_ID.fullmatch(identifier) or len(identifier) > 128:
        raise SafetyError('Invalid WinGet PackageIdentifier.')
    return identifier + TYPE_SUFFIX[kind] + '.yaml'


def scalar(value, name, limit=256):
    if (not isinstance(value, str) or not value.strip() or len(value)>limit or
            any(ord(c)<32 or ord(c)==127 or c in '\u2028\u2029' for c in value)):
        raise SafetyError('Invalid WinGet ' + name + '.')
    if any(re.search(pattern,value.encode('utf-8')) for pattern in PATTERNS.values()):
        raise SafetyError('Manifest metadata contains restricted content.')
    return json.dumps(value, ensure_ascii=False)


def documents(schema, privacy, *, identifier, version, publisher, name, license, description,
              url, sha256, architecture, silent, progress, scope='user'):
    """Create deterministic WinGet v1.28+ multi-file YAML, no singleton output."""
    policy = privacy_review(privacy.get('required'), privacy.get('url',''))
    filename('version', identifier)
    if not isinstance(version,str) or not PACKAGE_VERSION.fullmatch(version):
        raise SafetyError('Invalid exact WinGet package version.')
    if architecture not in ('x64','x86','arm64') or scope not in ('user','machine'):
        raise SafetyError('Review installer architecture and scope.')
    if not isinstance(sha256,str) or not HASH.fullmatch(sha256):
        raise SafetyError('Trusted installer SHA-256 required.')
    try:
        public_link(url)
    except (ValueError, TypeError):
        raise SafetyError('Public HTTPS installer URL required.') from None
    q=scalar
    base=['PackageIdentifier: '+q(identifier,'identifier',128),'PackageVersion: '+q(version,'version',70)]
    metadata=['PackageLocale: en-US','Publisher: '+q(publisher,'publisher'),
              'PackageName: '+q(name,'name'),'License: '+q(license,'license',512),
              'ShortDescription: '+q(description,'short description',256)]
    if policy['required']:
        metadata.append('PrivacyUrl: '+q(policy['url'],'privacy policy URL',1024))
    fields={
        'version':['DefaultLocale: en-US'],
        'installer':['InstallerType: exe', 'Scope: '+scope, 'InstallerSwitches:',
                     '  Silent: '+q(silent,'silent switch',512),
                     '  SilentWithProgress: '+q(progress,'silent-with-progress switch',512),
                     'Installers:', '- Architecture: '+architecture,
                     '  InstallerUrl: '+q(url,'installer URL',1024),
                     '  InstallerSha256: '+sha256.upper()],
        'defaultLocale':metadata,
    }
    return {filename(kind, identifier): '\n'.join(
        ['# LOCAL REVIEW ONLY - no submission or publication',
         '# yaml-language-server: $schema='+schema.url(kind), *base, *fields[kind],
         'ManifestType: '+kind, 'ManifestVersion: '+schema.version, '']) for kind in KINDS}


def _simple_value(raw):
    """Read the simple canonical values used by our guarded metadata keys.

    Full YAML/schema validation is always delegated to winget. Reject non-simple
    representations of these keys, aliases, multiline values, and ambiguity.
    """
    raw=raw.strip()
    if raw.startswith('"'):
        value, end = json.JSONDecoder().raw_decode(raw)
        tail=raw[end:].strip()
        if not isinstance(value,str) or (tail and not tail.startswith('#')):
            raise ValueError()
        return value
    if raw.startswith("'"):
        match=re.fullmatch(r"'((?:[^']|'')*)'(?:\s+#.*)?",raw)
        if not match:
            raise ValueError()
        return match[1].replace("''","'")
    value=re.split(r'\s+#',raw,1)[0].strip()
    if not value or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_./:+%~-]*',value):
        raise ValueError()
    return value


def _read_fields(path):
    try:
        if linked(path) or not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_size > MAX_YAML:
            raise ValueError()
        body=path.read_text(encoding='utf-8-sig')
        if any(re.search(pattern,body.encode('utf-8')) for pattern in PATTERNS.values()):
            raise SafetyError('Manifest metadata contains restricted content.')
        headers=[]
        fields={}
        seen=set()
        for line in body.splitlines():
            if re.match(r'^\s*#.*\$schema\b',line):
                h=re.fullmatch(r'\s*#\s*yaml-language-server:\s*\$schema\s*=\s*(\S+)\s*',line)
                if not h: raise ValueError()
                headers.append(h[1])
            if not line.strip() or line.startswith(('#',' ','- ')):
                continue
            match=re.fullmatch(r'([A-Za-z][A-Za-z0-9]*):(?:[ \t]+(.*)|[ \t]*)',line)
            if not match or match[1].casefold() in seen:
                raise ValueError()
            seen.add(match[1].casefold())
            if match[1] in REVIEW_KEYS:
                fields[match[1]]=_simple_value(match[2] or '')
        if len(headers)!=1:
            raise SafetyError('Missing or duplicate WinGet schema header; regenerate the manifest set.')
        return fields, headers[0]
    except SafetyError:
        raise
    except (OSError, UnicodeError, ValueError, TypeError):
        raise SafetyError('Ambiguous or unsupported manifest metadata; use simple YAML root fields and regenerate if necessary.') from None


def check_manifest_set(path, schema, privacy, *, identifier=None, version=None):
    policy=privacy_review(privacy.get('required'),privacy.get('url',''))
    path=Path(path).absolute()
    folder=path.parent if path.is_file() else path
    if not folder.is_dir() or any(linked(p) for p in (folder,*folder.parents)):
        raise SafetyError('Choose an existing non-linked WinGet three-manifest folder.')
    entries=sorted(folder.iterdir(),key=lambda p:p.name.casefold())
    if len(entries)!=3 or any(p.suffix.lower()!='.yaml' for p in entries):
        raise SafetyError('WinGet Community requires exactly version, installer and default-locale YAML files. Regenerate the complete set.')
    seen={}
    for f in entries:
        fields, header = _read_fields(f)
        kind=fields.get('ManifestType')
        ident=fields.get('PackageIdentifier')
        release=fields.get('PackageVersion')
        if kind not in KINDS or kind in seen or f.name!=filename(kind,ident):
            raise SafetyError('Wrong, duplicate or renamed WinGet manifest type; singleton files are not community submission candidates.')
        if fields.get('ManifestVersion')!=schema.version or header!=schema.url(kind):
            raise SafetyError('Outdated or inconsistent WinGet schema header/ManifestVersion. Regenerate for '+schema.version+'.')
        if not isinstance(release,str) or not PACKAGE_VERSION.fullmatch(release):
            raise SafetyError('Invalid exact WinGet package version.')
        if ident.casefold() in ('nathanvarner.projectshell','nathanvarner27.projectshell'):
            privacy_review(policy['required'],policy['url'],projectshell=True)
        if identifier is None: identifier=ident
        if version is None: version=release
        if identifier!=ident or version!=release:
            raise SafetyError('PackageIdentifier / PackageVersion mismatch; stale release manifests blocked.')
        if kind=='defaultLocale':
            if fields.get('PackageLocale')!='en-US':
                raise SafetyError('Expected the en-US default-locale manifest.')
            if policy['required'] and fields.get('PrivacyUrl')!=policy['url']:
                raise SafetyError('Missing or incorrect PrivacyUrl in default-locale manifest.')
            if not policy['required'] and fields.get('PrivacyUrl'):
                raise SafetyError('Privacy not-applicable decision conflicts with default-locale PrivacyUrl.')
        elif 'PrivacyUrl' in fields:
            raise SafetyError('PrivacyUrl belongs in the default-locale manifest.')
        if kind=='version' and fields.get('DefaultLocale')!='en-US':
            raise SafetyError('DefaultLocale must agree with the default-locale manifest.')
        seen[kind]=f
    if set(seen)!=set(KINDS):
        raise SafetyError('Incomplete WinGet manifest set.')
    return {'folder':folder,'identifier':identifier,'version':version,'files':seen,
            'hashes':{f.name:digest(f) for f in seen.values()}}


def validate_set(path, privacy, *, schema=None, identifier=None, version=None, run=None, which=None):
    schema = schema or current_schema()
    result=check_manifest_set(path,schema,privacy,identifier=identifier,version=version)
    folder=result['folder']
    before=result['hashes']
    which=which or shutil.which
    run=run or subprocess.run
    exe=which('winget')
    code=None
    reason='WinGet unavailable; install/update App Installer via approved instructions and revalidate.'
    if exe:
        try:
            p=run([exe,'validate','--manifest',str(folder)],stdin=subprocess.DEVNULL,
                  stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120,check=False)
            code=p.returncode
            reason=('Native WinGet schema validation passed; review package policies, installer and moderation separately.'
                    if code==0 else 'Native WinGet rejected the set; review its schema/metadata diagnostic. If client is old, update it and retry.')
        except (OSError,subprocess.SubprocessError):
            reason='Native WinGet validation unavailable; retry with a current client.'
    after=check_manifest_set(folder,schema,privacy,identifier=result['identifier'],version=result['version'])
    if after['hashes'] != before:
        raise SafetyError('WinGet manifest bytes changed during validation.')
    return {'manifest':str(result['files']['installer']),
            'manifest_sha256':before[result['files']['installer'].name],
            'manifest_folder':str(folder),'manifest_hashes':before,
            'package_identifier':result['identifier'],'package_version':result['version'],
            'catalog_relative_path':'/'.join(['manifests',result['identifier'][0].lower(),*result['identifier'].split('.'),result['version']]),
            'schema_version':schema.version,'schema_source':SCHEMA_INDEX,
            'privacy_review':privacy_review(privacy.get('required'),privacy.get('url','')),
            'operator_privacy_review_required_each_release':True,
            'policy_metadata_checks_passed':True,'schema_validation_passed':code==0,
            'exit':code,'diagnostic':reason,'submission_ready':False,'release_ready':False}


def write_set(parent, schema, privacy, **fields):
    """Write new local folder only after all inputs are validated."""
    contents=documents(schema,privacy,**fields)
    parent=Path(parent)
    if not parent.is_absolute() or not parent.is_dir() or any(linked(p) for p in (parent,*parent.parents)):
        raise SafetyError('Existing non-linked output parent required.')
    folder=Path(tempfile.mkdtemp(prefix='DBP-WinGet-DRAFT-',dir=parent))
    for name,text in contents.items():
        with (folder/name).open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    return validate_set(folder,privacy,schema=schema,identifier=fields['identifier'],version=fields['version'])


def projectshell_draft(parent, identifier, sha256, silent, progress, url, *, privacy=None, schema=None, publisher='Nathan Varner'):
    policy = privacy_review((privacy or {}).get('required'),(privacy or {}).get('url',''),projectshell=True)
    return write_set(parent,schema or current_schema(),policy,identifier=identifier,version='1.2.0',
                     publisher=publisher,name='ProjectShell',license='Apache-2.0',
                     description='Accessibility-first PowerShell project manager',url=url,sha256=sha256,
                     architecture='x64',silent=silent,progress=progress,scope='user')


def validate_legacy(path, approval, *, privacy=None, schema=None):
    if approval!='VALIDATE LOCAL MANIFEST':
        raise SafetyError('Explicit validation approval required.')
    if privacy is None:
        raise SafetyError('Old WinGet receipt has no explicit privacy review. Reopen the current preparation or validation menu.')
    return validate_set(path,privacy,schema=schema)


def profile_target(profile):
    meta=profile.get('meta',{})
    channel=profile.get('channels',{}).get('winget',{})
    identifier=channel.get('id')
    version=channel.get('version') or meta.get('version')
    filename('version',identifier)
    if not isinstance(version,str) or not PACKAGE_VERSION.fullmatch(version):
        raise SafetyError('Enter the exact WinGet version for this release.')
    projectshell=(identifier.casefold() in ('nathanvarner.projectshell','nathanvarner27.projectshell') or
                  profile.get('channels',{}).get('github',{}).get('id','').casefold()=='nathanvarner27/projectshell')
    return identifier,version,projectshell


def prompt_profile_privacy(profile, ask=input):
    _,_,projectshell=profile_target(profile)
    existing=profile.get('meta',{}).get('privacy','')
    policy=prompt_privacy(existing,projectshell=projectshell,ask=ask)
    if existing and existing!=policy['url']:
        raise SafetyError('The saved listing privacy URL differs from this review. Correct listing metadata first.')
    return policy


def attached_manifest_rows(profile):
    return [a for a in profile.get('artifacts',[]) if a.get('channel')=='winget'
            and Path(a.get('name','')).suffix.lower() in ('.yaml','.yml')]


def preflight_attached(profile, privacy):
    """Before copying staged files, re-review the exact current attached set."""
    rows=attached_manifest_rows(profile)
    if not rows:return
    if privacy is None:
        raise SafetyError('WinGet YAML export requires a fresh schema and privacy review. Use Build/prepare → WinGet manifest controls.')
    identifier,version,projectshell=profile_target(profile)
    policy=privacy_review(privacy.get('required'),privacy.get('url',''),projectshell=projectshell)
    if policy['url']!=profile.get('meta',{}).get('privacy',''):
        raise SafetyError('Save the reviewed exact privacy URL in listing metadata before exporting manifests.')
    paths=[Path(a['path']) for a in rows]
    if len(paths)!=3 or len({p.parent for p in paths})!=1 or any(not p.is_absolute() or p.name!=a['name'] for p,a in zip(paths,rows)):
        raise SafetyError('Attach all three manifests from a single exact WinGet folder. Old singleton / partial sets cannot be exported.')
    checked=validate_set(paths[0].parent,policy,identifier=identifier,version=version)
    if checked['manifest_hashes']!={a['name']:a['sha256'] for a in rows}:
        raise SafetyError('The attached WinGet set changed or is stale. Reattach the reviewed current set.')
    if not checked['schema_validation_passed']:
        raise SafetyError('WinGet validation failed or unavailable; cannot export a manifest candidate. Update the client and revalidate.')
    return checked


def center_menu(profile):
    """Distribution Center entry point for generating or revalidating the active release."""
    from . import distribution_center as dc
    try:
        identifier,version,projectshell=profile_target(profile)
        print('WinGet manifest preflight | '+identifier+' '+version)
        print('Current Microsoft schema and privacy review required. No publication or installation.')
        action=dc.choose([('create','Prepare the exact public Windows EXE as a three-file manifest'),
                          ('validate','Validate an existing three-file manifest set for this release')])
        if action is None:return
        if action=='create':
            meta=profile['meta']
            gh=profile.get('channels',{}).get('github',{})
            repository=dc.pair(gh.get('id',''))
            tag=dc.release(gh.get('version') or meta['version'])
            if tag not in (version,'v'+version):
                raise SafetyError('Saved GitHub tag and WinGet version do not match; review channel settings.')
            for field in ('publisher','name','license','summary'):
                if not meta.get(field):
                    raise SafetyError('Enter publisher, name, license and short description in listing metadata first.')
            local=dc.prompt_path('Exact reviewed local Setup EXE')
            if local is None:return
            dc.regular(local)
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*\.exe',local.name,re.I):
                raise SafetyError('Choose an exact Setup EXE filename.')
            trusted=dc.ask('Independently trusted installer SHA-256: ').strip()
            if not HASH.fullmatch(trusted) or digest(local)!=trusted.lower():
                raise SafetyError('Local installer does not match the trusted SHA-256.')
            url='https://github.com/'+repository+'/releases/download/'+tag+'/'+local.name
            print('Exact public installer URL: '+url)
            architecture=dc.choose([(i,i) for i in ('x64','x86','arm64')])
            scope=dc.choose([('user','Per-user installer'),('machine','Per-machine installer')])
            if architecture is None or scope is None:return
            silent=dc.ask('Reviewed silent switch (required): ')
            progress=dc.ask('Reviewed silent-with-progress switch (required): ')
            policy=prompt_profile_privacy(profile,ask=dc.ask)
            print('Only official Microsoft schema metadata and the exact public GitHub installer are fetched. Your local files and privacy policy text are not uploaded.')
            if dc.ask('Type PREPARE WINGET MANIFESTS after installer and privacy review (Enter cancels): ')!='PREPARE WINGET MANIFESTS':return
            schema=current_schema()
            fields=dict(identifier=identifier,version=version,publisher=meta['publisher'],name=meta['name'],
                        license=meta['license'],description=meta['summary'],url=url,sha256=trusted,
                        architecture=architecture,scope=scope,silent=silent,progress=progress)
            documents(schema,policy,**fields)
            matched,size=dc.verify_github_bytes(url,trusted)
            if not matched or local.stat().st_size!=size or digest(local)!=trusted.lower():
                raise SafetyError('Exact public installer bytes do not match; no manifest generated.')
            dest=dc.fresh()
            result=write_set(dest,schema,policy,**fields)
            result['public_installer_hash_verified']=True
            if digest(local)!=trusted.lower():
                raise SafetyError('Installer bytes changed during review.')
            dc.text_file(dest/'WinGet-Preflight.json',json.dumps(result,indent=2,ensure_ascii=False))
            print('Local manifest files: '+result['manifest_folder'])
            print('Private preflight receipt: '+str(dest/'WinGet-Preflight.json'))
        else:
            path=dc.prompt_path('Existing WinGet three-manifest folder',directory=True)
            if path is None:return
            policy=prompt_profile_privacy(profile,ask=dc.ask)
            print('This fetches generic official Microsoft schema metadata and validates the local files. No app details are sent to the schema endpoint.')
            if dc.ask('Type VALIDATE WINGET MANIFESTS (Enter cancels): ')!='VALIDATE WINGET MANIFESTS':return
            result=validate_set(path,policy,identifier=identifier,version=version)
        print('Current Microsoft schema: '+result['schema_version']+' | exact metadata checks passed.')
        print('Reviewed catalog directory: '+result['catalog_relative_path'])
        print(result['diagnostic'])
        print('Privacy applicability is operator-reviewed, not legal certification. Publication, installer behavior and moderator approval remain separate.')
        if not result['schema_validation_passed']:
            print('HOLD: do not submit or export these files. Correct the local manifest/client and revalidate.')
    except (SafetyError,OSError,ValueError,TypeError,KeyError) as err:
        if isinstance(err,SafetyError):
            raise dc.CenterError(str(err)) from None
        raise dc.CenterError('WinGet preparation stopped; check selected local files and public destination.') from None
