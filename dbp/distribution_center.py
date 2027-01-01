"""Local-first distribution workspace. Public checks are explicit, read-only and credential-free."""
from __future__ import annotations

from contextlib import redirect_stdout, redirect_stderr
import csv
import io
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener
from xml.etree import ElementTree as ET
from zipfile import BadZipFile, ZipFile

from .core import GPBError
from .static_tools import public_link, regular, sha

CHANNELS = {
    'github': ('GitHub Releases', 'owner/repository', 'Enter a public repository, then verify the exact release tag and listed assets.'),
    'ghcr': ('GitHub Container Registry', 'owner/package', 'Verify that the version can be fetched without an account.'),
    'winget': ('WinGet', 'Publisher.App', 'Verify the exact catalog version or check a submission number. Catalog entry and client discovery are separate.'),
    'choco': ('Chocolatey', 'package ID', 'Check the exact version and its moderation state.'),
    'scoop': ('Scoop bucket', 'owner/repository', 'Verify the manifest in the specified public bucket. This is not a check of Scoop Extras.'),
    'store': ('Microsoft Store', 'Store product ID', 'Check certification in Partner Center and open the listing signed out in the intended market.'),
    'sf': ('SourceForge', 'project name in the link', 'Check the exact version folder; review any operating-system defaults on the project page.'),
    'pypi': ('PyPI', 'package name', 'Verify the exact version and the files listed by the index.'),
    'npm': ('npm', 'package name, with scope if applicable', 'Verify the exact version in the public npm registry.'),
    'nuget': ('NuGet', 'package ID', 'Verify the exact version and whether it is listed in NuGet registration.'),
    'file': ('Standalone files', '', 'Files can carry identity or version information, but need a hosting page or manifest for search discovery.'),
    'extras': ('Scoop Extras (optional)', 'Scoop package name', 'Check the official Extras catalog independently of a custom bucket.'),
}
CHANNEL_HELP = {
    'github':'https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases',
    'ghcr':'https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry',
    'winget':'https://learn.microsoft.com/en-us/windows/package-manager/package/',
    'choco':'https://docs.chocolatey.org/en-us/community-repository/moderation/',
    'scoop':'https://github.com/ScoopInstaller/Scoop/wiki/Buckets',
    'extras':'https://github.com/ScoopInstaller/Extras',
    'store':'https://partner.microsoft.com/dashboard',
    'sf':'https://sourceforge.net/p/forge/documentation/Files/',
    'pypi':'https://packaging.python.org/en/latest/tutorials/packaging-projects/',
    'npm':'https://docs.npmjs.com/creating-and-publishing-unscoped-public-packages',
    'nuget':'https://learn.microsoft.com/en-us/nuget/nuget-org/publish-a-package',
}

# Supported reads. A saved webpage URL is never fetched by DBP.
HOSTS = {'api.github.com','raw.githubusercontent.com','ghcr.io','community.chocolatey.org',
         'sourceforge.net','pypi.org','registry.npmjs.org','api.nuget.org','displaycatalog.mp.microsoft.com'}
PUBLIC = ('Not checked','Public listing confirmed','Listed in catalog source','Public artifact confirmed',
          'Public manifest confirmed','Public asset link confirmed','Pending approval','Exact version not found',
          'Unlisted','Unable to verify','Manual check needed')
REVIEW_CHANNELS = frozenset({'winget','choco','store','extras'})
PRIVATE = ('Not recorded','Not submitted','Draft','Submitted','Awaiting approval','Action needed','Approved')
FIELDS = (
    ('name','Application name',100),('version','Release version',70),('publisher','Publisher',100),
    ('summary','Short description',270),('description','Full description',1500),('keywords','Search keywords',260),
    ('license','License identifier or name',80),('homepage','Public website',1024),
    ('support','Public support link',1024),('privacy','Public privacy policy link',1024),
    ('platform','Supported platforms and architecture',160),('notes','Release notes',1500),
)
LINK_FIELDS = {'homepage','support','privacy'}
META_FIELDS = ('name','version','publisher','summary','description','keywords','license','homepage','support','privacy','platform','notes')


@dataclass(frozen=True)
class Check:
    status: str
    detail: str
    time: str
    link: str = ''


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


class CenterError(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise CenterError(reason)


def clean(value, cap=100):
    require(isinstance(value,str) and len(value)<=cap and all(32<=ord(x)!=127 and x not in ('\u2028','\u2029') and not 128<=ord(x)<=159 for x in value),
            'Enter plain text within the length shown, without line breaks.')
    return value.strip()


def token(value, pattern, reason):
    require(isinstance(value,str) and re.fullmatch(pattern,value),reason)
    return value


def word(value):
    return token(value,r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}','Enter a valid name or identifier.')


def pair(value):
    return token(value,r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}',
                 'Enter owner/repository or owner/package, as shown.')


def release(value):
    return token(value,r'[A-Za-z0-9][A-Za-z0-9.+_-]{0,69}','Enter an exact version or tag, without spaces.')


def relative(value):
    return token(value,r'(?!.*\.\.)[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)*',
                 'Enter a relative file or branch path without spaces or parent folders.')


def enc(value):
    return quote(value,safe='')


def folder_base():
    return Path(os.environ.get('LOCALAPPDATA') or Path.home())/'DBP'/'DistributionCenter'


def config_path():
    return folder_base()/'Applications.json'


def load():
    p=config_path()
    if not p.exists():
        return {}
    require(regular(p).st_size<=2*1024*1024,'The application list is too large to read safely.')
    d=json.loads(p.read_text(encoding='utf-8'))
    require(isinstance(d,dict) and d.get('version')==1 and isinstance(d.get('applications'),dict),
            'The saved application list could not be read. It has not been replaced.')
    return d['applications']


def save(data):
    require(len(data)<=100,'The local application list is full.')
    p=config_path()
    p.parent.mkdir(parents=True,exist_ok=True)
    payload=json.dumps({'version':1,'applications':data},ensure_ascii=False,indent=2)
    require(len(payload.encode())<=2*1024*1024,'The saved application list is too large.')
    with tempfile.NamedTemporaryFile(prefix='.DBP-',dir=p.parent,delete=False,mode='w',encoding='utf-8') as f:
        temp=Path(f.name)
        try:
            f.write(payload+'\n')
            f.close()
            os.replace(temp,p)
        finally:
            temp.unlink(missing_ok=True)


def fresh():
    base=folder_base()/'Output'
    base.mkdir(parents=True,exist_ok=True)
    return Path(tempfile.mkdtemp(prefix='Release-',dir=base))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch(url, headers=None):
    p=urlsplit(url)
    require(p.scheme=='https' and p.hostname in HOSTS and p.port is None and not p.username
            and not p.password and not p.fragment,'That address is not an approved public channel endpoint.')
    h={'User-Agent':'DBP-Distribution-Center/1','Accept':'application/json, application/atom+xml, text/html, */*'}
    if p.hostname=='community.chocolatey.org':
        h['Accept']='application/atom+xml'
    h.update(headers or {})
    opener=build_opener(ProxyHandler(), NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(Request(url,headers=h),timeout=8) as r:
            data=r.read(8*1024*1024+1)
            require(len(data)<=8*1024*1024,'The public response is too large to verify.')
            return r.status, data
    except HTTPError as e:
        e.close()
        return e.code,b''


def obj(data):
    d=json.loads(data)
    require(isinstance(d,dict),'The channel returned an unexpected response.')
    return d


def result(status, detail, link=''):
    return Check(status,detail,now(),link)


def noresult(code,link=''):
    if code==404:
        return result('Exact version not found','This public endpoint did not find the requested version. That does not prove rejection or no submission.',link)
    return result('Unable to verify','The public service did not provide a usable response. Try again later or open the channel page.',link)


def verify(key, channel, product_version, get=None):
    if get is None:
        get=fetch
    version=release(channel.get('version') or product_version)
    ident=channel.get('id','')
    try:
        return _verify(key,ident,version,channel,get)
    except (URLError,TimeoutError,OSError,ValueError,KeyError,TypeError,AttributeError,ET.ParseError):
        return result('Unable to verify','The response or channel details could not be verified. Check the identifier and version, or try again later.',channel.get('link',''))


def _verify(key, ident, version, c, get):
    if key=='file':
        return result('Manual check needed','Individual files have no independent search listing. Verify a file locally or choose its publishing channel.')
    if key=='store':
        token(ident,r'[A-Za-z0-9]{8,20}','Enter the Microsoft Store product ID.')
        return result('Manual check needed','DBP cannot read a private certification decision. Check Partner Center, then open the public listing in the target market.',
                      'https://apps.microsoft.com/detail/'+ident)
    if key=='github':
        pair(ident)
        link=f'https://github.com/{ident}/releases/tag/{enc(version)}'
        status,data=get(f'https://api.github.com/repos/{ident}/releases/tags/{enc(version)}')
        if status!=200: return noresult(status,link)
        d=obj(data)
        require(d.get('tag_name')==version and d.get('draft') is False,'No matching public release.')
        assets=d.get('assets',[])
        require(isinstance(assets,list),'Unexpected asset list.')
        mode='prerelease' if d.get('prerelease') else 'release'
        return result('Public listing confirmed',f'The exact public {mode} lists {len(assets)} uploaded asset(s). Downloads and installation were not tested.',link)
    if key=='extras':
        return _verify('scoop','ScoopInstaller/Extras',version,{'package':word(ident),'ref':'master'},get)
    if key=='scoop':
        pair(ident)
        name=word(c.get('package') or ident.rsplit('/',1)[-1])
        ref=relative(c.get('ref') or 'main')
        link=f'https://github.com/{ident}/blob/{ref}/bucket/{name}.json'
        status,data=get(f'https://raw.githubusercontent.com/{ident}/{ref}/bucket/{name}.json')
        if status!=200:return noresult(status,link)
        d=obj(data)
        if d.get('version')!=version:
            return result('Exact version not found','The public bucket has a manifest, but not for the requested version.',link)
        meta=sum(bool(d.get(k)) for k in ('homepage','description','license'))
        def has_download(row):
            return isinstance(row,dict) and bool(row.get('url')) and bool(row.get('hash'))
        arches=d.get('architecture',{})
        require(has_download(d) or (isinstance(arches,dict) and any(has_download(a) for a in arches.values())),
                'The manifest does not declare a download and checksum.')
        return result('Public manifest confirmed',f'The exact manifest is public and has a download and checksum. {meta} of 3 description, homepage and license fields are present. Download bytes were not checked.',link)
    if key=='winget':
        token(ident,r'[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)+','Enter the exact WinGet package identifier.')
        parts=ident.split('.')
        path='/'.join([parts[0][0].lower(),*parts,version])
        link='https://github.com/microsoft/winget-pkgs/tree/master/manifests/'+path
        status,data=get('https://api.github.com/repos/microsoft/winget-pkgs/contents/manifests/'+path)
        if status==200:
            entries=json.loads(data)
            require(isinstance(entries,list) and any(isinstance(x,dict) and x.get('name')==ident+'.yaml' for x in entries),'Version manifest not found.')
            return result('Listed in catalog source','The exact version manifest is in the public catalog source. The installed WinGet client may not have received it yet.',link)
        if c.get('review'):
            num=token(c['review'],r'[1-9][0-9]{0,9}','Enter a numeric WinGet review number.')
            link='https://github.com/microsoft/winget-pkgs/pull/'+num
            pr_code, data=get('https://api.github.com/repos/microsoft/winget-pkgs/pulls/'+num)
            if pr_code==200:
                pr=obj(data)
                title=pr.get('title','')
                require(ident.casefold() in title.casefold() and re.search(r'(?<![A-Za-z0-9.])'+re.escape(version)+r'(?![A-Za-z0-9.])',title),
                        'The pull request does not match this package and version.')
                if pr.get('state')=='open' and pr.get('draft') is False:
                    return result('Pending approval','The matching community pull request is open. Check the review page for requests or validation results.',link)
                if pr.get('merged') is True:
                    return result('Manual check needed','The review merged, but the exact catalog entry was not confirmed.',link)
                return result('Manual check needed','The review is not an open submission. Check the review page for the reason.',link)
        return noresult(status,link)
    if key=='choco':
        word(ident)
        link=f'https://community.chocolatey.org/packages/{ident}/{enc(version)}'
        status,data=get(f"https://community.chocolatey.org/api/v2/Packages(Id='{ident}',Version='{enc(version)}')")
        if status!=200:return noresult(status,link)
        require(isinstance(data,bytes),'The package feed returned an unexpected response.')
        s=data.decode('utf-8-sig')
        require(not re.search(r'<!\s*(?:doctype|entity)',s,re.I),'Feed response cannot be parsed safely.')
        root=ET.fromstring(s)
        ns='{http://schemas.microsoft.com/ado/2007/08/dataservices}'
        def getfield(field): return root.findtext('.//'+ns+field,default='')
        require(getfield('Version')==version and root.findtext('{http://www.w3.org/2005/Atom}title',default='').casefold()==ident.casefold(),
                'This is not the requested package.')
        state=getfield('PackageStatus').lower()
        if state in ('submitted','pending','waiting','ready','exempted'):
            return result('Pending approval','The exact package is in the public moderation feed, not confirmed as an approved search result.',link)
        if getfield('Listed').lower()=='false':
            return result('Unlisted','The exact version exists but is marked unlisted.',link)
        if state in ('approved','trusted') and getfield('IsLatestVersion').lower()=='true':
            return result('Public listing confirmed','The exact approved version is exposed in the public feed. No installation was performed.',link)
        return result('Manual check needed','The exact version has a feed record, but its public listing status could not be confirmed.',link)
    if key=='sf':
        word(ident)
        name=token(c.get('asset',''),r'[A-Za-z0-9][A-Za-z0-9 _.-]{0,145}','Enter the exact public asset filename.')
        link=f'https://sourceforge.net/projects/{ident}/files/{enc(version)}/'
        status,data=get(link)
        if status!=200:return noresult(status,link)
        expected=(f'/projects/{ident}/files/{enc(version)}/{enc(name)}/download').encode()
        if expected not in data:
            return result('Manual check needed','The version folder responded, but the exact download route was not confirmed. Open the folder to check it.',link)
        return result('Public asset link confirmed','The exact file link is in the version folder. The download bytes and operating-system defaults were not checked.',link)
    if key=='ghcr':
        pair(ident)
        ident=ident.lower()
        link=f'https://ghcr.io/v2/{ident}/manifests/{enc(version)}'
        auth,data=get('https://ghcr.io/token?'+urlencode({'scope':f'repository:{ident}:pull'}))
        if auth!=200:return noresult(auth)
        bearer=obj(data).get('token','')
        require(re.fullmatch(r'[A-Za-z0-9_.~=+/\-]{1,8192}',bearer),'Registry token could not be checked.')
        status,data=get(link,{'Authorization':'Bearer '+bearer,'Accept':'application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json'})
        if status!=200:return noresult(status)
        d=obj(data)
        require(d.get('schemaVersion')==2 and ('layers' in d or 'manifests' in d),'The registry response is not a manifest.')
        return result('Public artifact confirmed','An anonymous registry request returned the exact tag. Manifest SHA-256: '+hashlib.sha256(data).hexdigest()+'. Package files were not downloaded.')
    if key=='pypi':
        word(ident)
        norm=lambda s:re.sub(r'[-_.]+','-',s).lower()
        link=f'https://pypi.org/project/{ident}/{enc(version)}/'
        status,data=get(f'https://pypi.org/pypi/{ident}/{enc(version)}/json')
        if status!=200:return noresult(status,link)
        d=obj(data)
        info=d['info']
        require(info.get('version')==version and norm(info.get('name',''))==norm(ident),'Not the requested PyPI package.')
        files=d.get('urls',[])
        if not files or all(r.get('yanked') for r in files):
            return result('Unlisted','PyPI has a version record but no non-withdrawn files were confirmed.',link)
        return result('Public listing confirmed',f'The exact version lists {len(files)} file(s). No install or hash download was performed.',link)
    if key=='npm':
        token(ident,r'(?:@[a-z0-9][a-z0-9_.-]*/)?[a-z0-9][a-z0-9_.-]{0,99}','Enter an npm package name, with its scope if applicable.')
        link=f'https://www.npmjs.com/package/{ident}/v/{enc(version)}'
        status,data=get(f'https://registry.npmjs.org/{enc(ident)}/{enc(version)}')
        if status!=200:return noresult(status,link)
        d=obj(data)
        require(d.get('version')==version and d.get('name')==ident and d.get('dist',{}).get('tarball'),'Not the requested npm release.')
        return result('Public listing confirmed','The exact public npm version declares a distribution file. It was not downloaded or installed.',link)
    if key=='nuget':
        word(ident)
        link=f'https://www.nuget.org/packages/{ident}/{enc(version)}'
        status,data=get(f'https://api.nuget.org/v3/registration5-semver1/{ident.lower()}/{enc(version.lower())}.json')
        if status!=200:return noresult(status,link)
        d=obj(data)
        require(bool(d.get('packageContent')),'No package file in this record.')
        if d.get('listed') is False:
            return result('Unlisted','NuGet has the exact package version, but it is marked unlisted.',link)
        require(d.get('listed') is True,'Public listing status was not confirmed.')
        return result('Public listing confirmed','NuGet reports the exact version as listed. It was not downloaded or installed.',link)
    return result('Manual check needed','No automatic check is available for this channel.')


def report_rows(p):
    out=[]
    for key,(label,_,_) in CHANNELS.items():
        c=p['channels'].get(key)
        if c is None:continue
        check=c.get('check') or {}
        expected={
            'ghcr':{'summary','homepage','license'},'winget':{'publisher','summary','homepage','license'},
            'choco':{'publisher','summary','homepage','license','keywords'},'scoop':{'summary','homepage','license'},'extras':{'summary','homepage','license'},
            'store':{'publisher','description','keywords','support','platform'},'sf':{'summary','homepage','license'},
            'pypi':{'description','homepage','license'},'npm':{'description','homepage','license','keywords'},
            'nuget':{'description','homepage','license'},'github':{'summary','homepage','license','notes'},'file':set(),
        }[key]
        missing=[label for name,label,_ in FIELDS if name in expected and not p['meta'].get(name)]
        readiness=('Not a searchable listing' if key=='file' else
                   ('Needs: '+', '.join(missing) if missing else 'Shared fields complete; destination metadata not independently checked'))
        if key=='winget':readiness+='; current schema and privacy applicability/URL review required before manifest export'
        out.append({'Channel':label,'Local files':sum(a['channel']==key for a in p['artifacts']),
                    'Submission (your record)':c.get('private','Not recorded') if key in REVIEW_CHANNELS else 'Not applicable','Public result':check.get('status','Not checked'),
                    'Discovery metadata':readiness,
                    'Checked (UTC)':check.get('time',''), 'Link':check.get('link') or c.get('link',''),
                    'Evidence':check.get('detail','No public check recorded.')})
    return out


PUBLIC_EVIDENCE = frozenset({
    'Public listing confirmed', 'Public manifest confirmed', 'Listed in catalog source',
    'Public asset link confirmed', 'Public artifact confirmed',
})


def print_status_summary(rows):
    groups = {'Check or follow up': [], 'Pending public review': [],
              'Public evidence recorded': [], 'No separate public listing': []}
    for row in rows:
        status = row['Public result']
        if row['Discovery metadata'] == 'Not a searchable listing':
            group = 'No separate public listing'
        elif status == 'Pending approval':
            group = 'Pending public review'
        elif status in PUBLIC_EVIDENCE:
            group = 'Public evidence recorded'
        else:
            group = 'Check or follow up'
        groups[group].append(row['Channel'])

    print('At a glance (saved results only; no new checks run):')
    for group, channels in groups.items():
        if channels:
            print(f"  {group}: {', '.join(channels)}")
    if groups['Check or follow up']:
        print('  Options 6 and 16 run public checks. A missing listing is not proof of rejection.')
    if groups['Public evidence recorded']:
        print('  Public evidence does not verify downloads or installation.')


def dashboard(p):
    print('\nDistribution status: '+p['meta']['name']+' '+p['meta']['version'])
    rows=report_rows(p)
    if not rows:
        print('No channels selected. Choose option 3 to add a distribution channel.')
        return
    print_status_summary(rows)
    print('\nChannel details:')
    for r in rows:
        print(f"{r['Channel']}: {r['Public result']} | {r['Local files']} local file(s)")
        print('  Submission: '+r['Submission (your record)']+' | '+r['Discovery metadata'])
        print('  '+r['Evidence'])
        if r['Checked (UTC)']: print('  Checked: '+r['Checked (UTC)'])
        if r['Link']:print('  '+r['Link'])


def text_file(path, text):
    with path.open('x',encoding='utf-8') as f:f.write(text+'\n')


def spreadsheet_value(text):
    return "'"+text if isinstance(text,str) and text.lstrip().startswith(('=','+','-','@')) else text


def report(p):
    dst=fresh()
    rows=report_rows(p)
    columns=list(rows[0]) if rows else ['Channel','Local files','Submission (your record)','Public result','Discovery metadata','Checked (UTC)','Link','Evidence']
    with (dst/'Distribution-Status.csv').open('x',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=columns);w.writeheader()
        for row in rows:w.writerow({k:spreadsheet_value(v) for k,v in row.items()})
    lines=['Distribution status for '+p['meta']['name']+' '+p['meta']['version'],
           'Submission states are self-reported; public evidence is listed separately.']
    for row in rows:
        lines+=['']+[f'{k}: {v}' for k,v in row.items() if v!='']
    text_file(dst/'Distribution-Status.txt','\n'.join(lines))
    if rows:
        from .distribution_import import write_settings
        write_settings(dst/'Distribution-Settings.csv',p,rows)
    return dst


def register(p, key, path, expected=''):
    require(key in p['channels'],'Add this channel before attaching a file.')
    info=regular(path)
    require(info.st_size<=1024*1024*1024,'Choose a file no larger than 1 GiB.')
    actual=sha(path)
    if expected:
        token(expected,r'[0-9A-Fa-f]{64}','Enter a 64-character SHA-256 checksum.')
        require(expected.lower()==actual,'The file does not match the trusted checksum.')
    require(len(p['artifacts'])<100,'This application already has 100 attached files.')
    row={'channel':key,'name':path.name,'path':str(path.absolute()),'sha256':actual,'checked':bool(expected)}
    clean(path.name,200)
    require(not any(a['channel']==key and a['name'].casefold()==path.name.casefold() for a in p['artifacts']),
            'A file with that name is already attached to this channel.')
    p['artifacts'].append(row)
    return row


def review_bundle(p, copy_files=False, *, winget_privacy=None):
    if copy_files:
        from .winget_manifest import preflight_attached
        from .distribution_safety import SafetyError
        try:preflight_attached(p,winget_privacy)
        except SafetyError as e:raise CenterError(str(e)) from None
    dst=fresh()
    lines=['Listing metadata for '+p['meta']['name']+' '+p['meta']['version'],'Fill in missing values before submitting.']
    lines.extend(f"{label}: {p['meta'].get(k) or '[not entered]'}" for k,label,_ in FIELDS)
    text_file(dst/'Listing-Metadata.txt','\n'.join(lines))
    sums=[]
    for key in p['channels']:
        label,_,hint=CHANNELS[key]
        out=dst/key
        out.mkdir()
        guide=f'{label}\n{hint}'
        if key in CHANNEL_HELP:guide+='\nOfficial help: '+CHANNEL_HELP[key]
        text_file(out/'Next-Steps.txt',guide+'\nNo submission or publication was performed.')
        if copy_files:
            for a in p['artifacts']:
                if a['channel']!=key:continue
                path=Path(a['path'])
                require(path.name==a['name'] and Path(a['name']).name==a['name'],'An attached filename is invalid.')
                regular(path)
                require(sha(path)==a['sha256'],'An attached file changed. Nothing is ready to submit.')
                target=out/a['name']
                with path.open('rb') as src,target.open('xb') as d:
                    shutil.copyfileobj(src,d)
                require(sha(target)==a['sha256'],'A staged copy could not be verified.')
                sums.append(f"{a['sha256']}  {key}/{a['name']}")
    if copy_files:
        text_file(dst/'SHA256SUMS.txt','\n'.join(sums))
    text_file(dst/'READY-FOR-REVIEW.txt','Local review only. No upload, signing, installation or approval was performed.')
    return dst


def scoop_manifest(meta, archive, url, launcher, alias):
    require(meta.get('summary') and meta.get('homepage') and meta.get('license'),
            'Enter short description, homepage, and license before creating a Scoop manifest.')
    release(meta['version']);public_link(url);public_link(meta['homepage'])
    match=re.fullmatch(r'https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/releases/download/([^/]+)/([^/?#]+)',url)
    require(match is not None and match[2] in {meta['version'],'v'+meta['version']} and match[3]==archive.name and archive.suffix.lower()=='.zip',
            'Use the exact GitHub Releases URL and filename for the reviewed ZIP and version.')
    org=urlsplit(meta['homepage'])
    require(org.hostname=='github.com' and org.path.strip('/').casefold()==match[1].casefold(),
            'The ZIP must use the same public GitHub repository as the application homepage.')
    relative(launcher);word(alias)
    require(Path(launcher).suffix.lower() in ('.exe','.cmd','.bat','.ps1'),'Choose an executable launcher inside the ZIP.')
    from .static_tools import package_report
    regular(archive)
    before=sha(archive)
    package_report(archive,before)
    with ZipFile(archive) as z:require(launcher in z.namelist() and not z.getinfo(launcher).is_dir(),'The launcher is not in the ZIP at that path.')
    require(sha(archive)==before,'The ZIP changed during review.')
    return {'version':meta['version'],'description':meta['summary'],'homepage':meta['homepage'],
            'license':meta['license'],'architecture':{'64bit':{'url':url,'hash':before}},'bin':[[launcher,alias]]}


class QuietOutput(io.TextIOBase):
    def write(self, text):
        return len(text)


def run_local(fn, *args, **kwargs):
    print('Working locally. This may take a few minutes.', flush=True)
    with redirect_stdout(QuietOutput()), redirect_stderr(QuietOutput()):
        return fn(*args, **kwargs)


def ask(label):
    return input(label).strip()


def prompt_path(label, directory=False):
    value=ask(label+' (paste a local '+('folder' if directory else 'file')+' path, B to browse, Enter to go back): ').strip('"')
    if value.startswith(('\\\\','//')):
        raise ValueError('Choose a local path, not a network share.')
    if value.upper()=='B':
        if os.name!='nt':
            print('Browsing is not available here. Enter a local path instead.')
            return None
        root=None
        try:
            import tkinter
            from tkinter import filedialog
            try:
                root=tkinter.Tk()
            except tkinter.TclError:
                print('The folder picker was unavailable. Enter a local path instead.')
                return None
            root.withdraw()
            value=filedialog.askdirectory(parent=root) if directory else filedialog.askopenfilename(parent=root)
        except (ImportError,RuntimeError,OSError) as err:
            print('The folder picker was unavailable. Enter a local path instead.')
            return None
        finally:
            if root is not None:root.destroy()
    return Path(value).expanduser() if value else None


def choose(options, prompt='Number: '):
    for i,(key,label) in enumerate(options,1):
        print(f'{i}. {label}')
    print('0. Back')
    n=ask(prompt)
    if not n or n=='0':
        return None
    require(n.isdecimal() and len(n)<=4 and 1<=int(n)<=len(options),'Choose one of the displayed numbers.')
    return options[int(n)-1][0]


def select_channel(p, all_channels=False):
    return choose([(k,v[0]) for k,v in CHANNELS.items() if all_channels or k in p['channels']])


def pick_application(data):
    options=[(key,p['meta']['name']+' '+p['meta']['version']) for key,p in data.items()]
    options.append(('!new','Add an application or version'))
    while True:
        print('Choose an application and version before using the Distribution Center menu.')
        try:
            return choose(options, 'Application selection (number): ')
        except CenterError as err:
            print(err)


def application_field(prompt, validate):
    while True:
        value=ask(prompt)
        if not value:return None
        try:
            return validate(value)
        except CenterError as err:
            print(err)


def copy_channel_version(key, saved, old_version, new_version):
    """Suggest a new channel version only when the prior naming rule is clear."""
    if key == 'store':
        if re.fullmatch(r'[0-9]+(?:\.[0-9]+){2}', new_version):
            if not saved or saved == old_version + '.0':
                return release(new_version + '.0')
        return None
    if not saved:
        if key == 'github' and not new_version.startswith(('v', 'V')):
            return release('v' + new_version)
        return new_version
    if saved == old_version:
        return new_version
    if saved[:1] in ('v', 'V') and saved[1:] == old_version:
        return new_version if new_version.startswith(('v', 'V')) else release(saved[0] + new_version)
    return None


def preview_version_copy(source, name, version):
    """Build a fresh profile from an allowlist; never copy evidence or paths."""
    old_version = release(source['meta']['version'])
    meta = {'name': name, 'version': version}
    for field, _, cap in FIELDS:
        if field in ('name', 'version', 'notes'):
            continue
        value = clean(source['meta'].get(field, ''), cap)
        if value:
            if field in LINK_FIELDS:
                public_link(value)
            meta[field] = value

    channels = {}
    print(f'Copy setup from {old_version} to {version}.')
    for key, (label, _, _) in CHANNELS.items():
        old = source['channels'].get(key, {})
        ident = clean(old.get('id', ''), 205)
        if key == 'file' or not ident:
            continue
        new = copy_channel_version(key, old.get('version', ''), old_version, version)
        if new is None:
            new = application_field(f'{label} exact new version or tag (Enter skips channel): ', release)
            if not new:
                continue
        channel = {'id': ident, 'version': new}
        if key == 'scoop':
            channel['package'] = word(old.get('package') or pair(ident).rsplit('/', 1)[-1])
            ref = old.get('ref') or 'main'
            if ref not in ('main', 'master'):
                ref = application_field('Scoop branch or tag for the new version (Enter skips channel): ', relative)
                if not ref:
                    continue
            channel['ref'] = ref
        channels[key] = channel

    print(f'\nNew release: {name} {version}')
    copied = [label for field, label, _ in FIELDS if field not in ('name', 'version') and field in meta]
    print('Listing fields to copy: ' + (', '.join(copied) if copied else 'none'))
    for key, channel in channels.items():
        extra = f" | {channel['package']} on {channel['ref']}" if key == 'scoop' else ''
        print(f"  {CHANNELS[key][0]}: {channel['id']} | {channel['version']}{extra}")
    if not channels:
        print('No channel setup to copy.')
    print('Release notes, channel links, review numbers, exact file names, attached files, and saved statuses stay with the old version.')
    print('Review copied listing text for old version references. No checks, uploads, or submissions run here.')
    if ask('Type COPY SETUP to save this new release locally (Enter cancels): ') != 'COPY SETUP':
        print('Cancelled. No release was saved.')
        return None
    return {'meta': meta, 'channels': channels, 'artifacts': []}


def new_application(data):
    print('Enter the application name and release version, not menu numbers.')
    name=application_field('Application name (Enter to cancel): ', clean)
    if not name:return None
    version=application_field('Release version (e.g. 1.2.0; Enter to cancel): ', release)
    if not version:return None
    key=name.casefold()+' | '+version.casefold()
    if key in data:
        print('This application and version are already saved. Select the existing entry.')
        return None
    if name.isdecimal():
        print(f'Application name "{name}" looks like a menu number. Release version: "{version}".')
        if ask('Type SAVE RELEASE if this is the actual name, or press Enter to cancel: ')!='SAVE RELEASE':
            print('Cancelled. No release was saved.')
            return None
    profile={'meta':{'name':name,'version':version},'channels':{},'artifacts':[]}
    sources=[(k, p['meta']['version']) for k,p in data.items() if p['meta']['name'].casefold()==name.casefold()]
    if sources:
        while True:
            print('Start blank or copy setup from one of this application’s saved versions.')
            try:
                source=choose([('!blank','Start with a blank release'), *((k,'Copy setup from '+v) for k,v in sources)])
                break
            except CenterError as err:
                print(err)
        if source is None:
            print('Cancelled. No release was saved.')
            return None
        if source!='!blank':
            profile=preview_version_copy(data[source], name, version)
            if profile is None:return None
    data[key]=profile
    return key


def save_new_application(data):
    updated = dict(data)
    key = new_application(updated)
    if key is not None:
        require(load() == data, 'The release settings changed. Reopen Distribution Center before saving.')
        save(updated)
        data.update(updated)
    return key


def edit_metadata(p):
    while True:
        print('\nDiscovery metadata')
        opts=[(key,label+(' (saved)' if p['meta'].get(key) else ' (not entered)')) for key,label,_ in FIELDS if key not in ('version','name')]
        opts.extend([('ai_short','Suggest a description (AI)'),('ai_keywords','Suggest search keywords (AI)'),('ai_notes','Draft release notes (AI)')])
        field=choose(opts)
        if field is None:return
        if field.startswith('ai_'):
            print('AI coming soon. You can enter or edit this field manually now.')
            continue
        _,label,cap=next(f for f in FIELDS if f[0]==field)
        value=clean(ask(f'{label} (up to {cap} characters, Enter keeps current, type CLEAR to remove): '),cap)
        if not value:continue
        if value=='CLEAR':
            p['meta'].pop(field,None)
        else:
            if field in LINK_FIELDS:public_link(value)
            p['meta'][field]=value
        print('Metadata updated.')


def edit_channel(p):
    k=select_channel(p,True)
    if k is None:return
    label, hint, help_text=CHANNELS[k]
    old=p['channels'].get(k,{})
    c=dict(old)
    print(label+': '+help_text)
    if hint:
        value=clean(ask(f'{label} identifier ({hint}; Enter keeps current): '),205)
        if value:c['id']=value
        v=clean(ask('Exact channel version or release tag (Enter uses saved or application version): '),70)
        if v:c['version']=release(v)
        extra={'scoop':{'package':'Manifest name without .json','ref':'Branch or tag'},
               'winget':{'review':'WinGet pull request number'},
               'sf':{'asset':'Exact filename shown on the version page'}}
        for field, desc in extra.get(k,{}).items():
            v=clean(ask(desc+' (optional; Enter keeps current): '),150)
            if v:c[field]=v
    value=clean(ask('Public webpage link (optional; Enter keeps current, CLEAR removes): '),1024)
    if value=='CLEAR':c.pop('link',None)
    elif value:c['link']=public_link(value)
    if any(old.get(field)!=c.get(field) for field in ('id','version','package','ref','review','asset')):
        c.pop('check',None)
        c.pop('store_live',None)
        c.pop('private',None)
        c.pop('private_time',None)
    p['channels'][k]=c
    print('Channel saved. This does not submit it.')


def record_status(p):
    channels=[(key,CHANNELS[key][0]) for key in CHANNELS if key in REVIEW_CHANNELS and key in p['channels']]
    print('Only channels with a provider review process appear here.')
    if not channels:
        print('No configured channels require provider review. Check public listings under option 6.')
        return
    k=choose(channels)
    if k is None:return
    v=choose([(x,x) for x in PRIVATE])
    if v:
        p['channels'][k].update(private=v,private_time=now())
        print('Saved as your report, not independent verification.')


def attach(p):
    k=select_channel(p)
    if not k:return
    path=prompt_path('Local deliverable')
    if path is None:return
    expected=ask('Trusted SHA-256 (Enter calculates a hash without comparing): ')
    a=register(p,k,path,expected)
    print('File attached: '+a['name'])
    print('Trusted checksum matches.' if a['checked'] else 'Local checksum calculated. It is not independently verified.')
    print('SHA-256: '+a['sha256'])


def prepare(p, selected):
    options=[('source','Build a reviewed source ZIP'),('winzip','Build a Windows ZIP from prepared files'),
             ('prebuilt','Prepare a reviewed standalone Windows installer'),('npm','Build an npm package from a compatible project'),
             ('msix','Build an unsigned MSIX from reviewed staging'),('art','Create correctly sized artwork from a PNG'),
             ('scoop','Create a Scoop candidate manifest from a reviewed ZIP'),
             ('folder','Collect attached files and metadata in separate channel folders'),
             ('python_exe','Build a portable Windows EXE from Python source'),
             ('winget','WinGet: prepare current-schema manifests or validate an existing set')]
    k=choose(options)
    if not k:return
    if k=='winget':
        from .winget_manifest import center_menu as winget_menu
        winget_menu(p)
        return
    if k=='python_exe':
        from .portable_exe import menu as portable_menu
        portable_menu(p,selected)
        return
    if k=='msix':
        try:
            from .msix_store import build, check_build_parent, default_sdk, new_build_folder, stage_files
            stage=prompt_path('Reviewed Windows desktop MSIX staging folder',directory=True)
            if stage is None:return
            info,files=stage_files(stage)
            print('Package: '+info['identity']+' '+info['version']+' ('+info['architecture']+')')
            print(str(len(files))+' files are ready for a local packaging check.')
            print('Restricted capabilities: '+(', '.join(info['restricted_capabilities']) or 'none observed'))
            require(os.name=='nt','A Windows computer with the Windows SDK is needed to build this package.')
            sdk=default_sdk()
            if sdk is None:
                sdk=prompt_path('Microsoft Windows SDK MakeAppx program')
            require(sdk is not None,'Install the Windows SDK separately or choose its MakeAppx program.')
            output_parent=prompt_path('Existing output folder for unsigned MSIX',directory=True)
            if output_parent is None:return
            output_parent=check_build_parent(stage,output_parent)
            if ask('Type BUILD to create an unsigned local package. Nothing is installed or uploaded: ')!='BUILD':return
            dest=new_build_folder(stage,output_parent)
            print('Build and readback folder: '+str(dest))
            pkg,evidence=build(stage.resolve(),sdk.resolve(),dest)
            print('Verified local MSIX: '+str(pkg))
            print('SHA-256: '+evidence['package_sha256'])
            print(str(evidence['staged_members_verified'])+' staged files matched the package. Not signed or certified.')
        except (ValueError,BadZipFile) as err:
            detail=(str(err).splitlines() or ['Review the stage and output folder.'])[0][:180]
            print('MSIX preparation stopped: '+detail+' Nothing was installed or uploaded.')
        return
    if k=='art':
        from .static_tools import ART, generate_art
        source=prompt_path('Original PNG artwork')
        if source is None:return
        preset=choose([(key,label) for key,(label,_) in ART.items()])
        if preset is None:return
        mode=choose([('fit','Keep the whole image with navy padding'),('transparent','Keep the whole image with transparent padding'),
                     ('crop','Center crop; edges may be removed')])
        if mode is None:return
        if mode=='crop' and ask('Type CROP to confirm edge removal: ')!='CROP': return
        require(os.name=='nt','Native artwork rendering needs Windows.')
        dst=fresh()
        r=run_local(generate_art,source,preset,'crop' if mode=='crop' else 'fit','transparent' if mode=='transparent' else 'navy',dst)
        for name,row in r['outputs'].items():
            print(f"Verified {name}: {row['size'][0]} by {row['size'][1]} pixels")
        print('Verified copies saved in: '+str(dst)+'. Your original was not changed.')
        return
    if k=='folder':
        require(p['artifacts'],'Attach at least one file before collecting deliverables.')
        if ask('Type PREPARE to copy the exact attached files into a new local review folder: ')=='PREPARE':
            from .winget_manifest import attached_manifest_rows, prompt_profile_privacy
            from .distribution_safety import SafetyError
            privacy=None
            if attached_manifest_rows(p):
                try:privacy=prompt_profile_privacy(p,ask=ask)
                except SafetyError as e:raise CenterError(str(e)) from None
                print('Checking official current Microsoft schema metadata and native WinGet validation before copying the attached set.')
            dst=review_bundle(p,True,winget_privacy=privacy)
            print('Local review folder: '+str(dst))
        return
    if k=='scoop':
        path=prompt_path('Reviewed Windows x64 portable ZIP')
        if not path:return
        url=ask('Exact public GitHub Releases ZIP URL: ')
        launcher=ask('Launcher location inside the ZIP (example: App.exe): ')
        alias=ask('Launch command name (example: myapp): ')
        m=scoop_manifest(p['meta'],path,url,launcher,alias)
        dst=fresh()
        bucket=dst/'bucket'
        bucket.mkdir()
        text_file(bucket/(alias+'.json'),json.dumps(m,indent=2,ensure_ascii=False))
        print('Local Scoop candidate: '+str(bucket/(alias+'.json')))
        print('Review in a disposable test account before publishing. Nothing was uploaded.')
        return
    if k in ('source','npm'):
        if selected and ask('Use the selected project folder? Enter YES, or press Enter to choose another: ')=='YES':
            source=Path(selected)
        else:
            source=prompt_path('Application project',directory=True)
        if source is None:return
        print('This creates a local artifact. It does not publish or install it.')
        if ask('Type BUILD to continue: ')!='BUILD': return
        from .builders import build_zip, build_npm
        record=run_local(build_zip if k=='source' else build_npm,source,fresh())
    else:
        source=prompt_path('Reviewed Windows build',directory=True)
        if source is None:return
        entry=ask('Relative filename of the prepared Windows executable: ')
        require(bool(entry),'Choose a prepared Windows executable.')
        if ask('Type BUILD to continue with a local copy: ')!='BUILD':return
        from .windows_distribution import build_distribution_zip, prepare_prebuilt_exe
        args=(source,fresh(),p['meta']['name'],p['meta']['version'],entry)
        if k=='winzip':
            record=run_local(build_distribution_zip,*args)
        else:
            if ask('Type STANDALONE only if you verified this installer can run by itself: ')!='STANDALONE':return
            record=run_local(prepare_prebuilt_exe,*args,standalone_confirmed=True)
    print('Local file created: '+str(record['artifact']))
    print('SHA-256: '+str(record['sha256']))
    if p['channels'] and ask('Type ATTACH to add this local file to a channel: ')=='ATTACH':
        dest=select_channel(p)
        if dest:
            row=register(p,dest,Path(record['artifact']),record['sha256'])
            row['checked']=False
            print('Local file attached. Its hash was generated by DBP, not supplied independently.')


def public_check(p):
    k=select_channel(p)
    if k is None:return
    if k not in ('file','store'):
        print('This sends a read-only public request using the channel identifier and version. Local files and listing text are not sent.')
        if ask('Type CHECK to continue: ')!='CHECK': return
    c=p['channels'][k]
    if k!='file' and not c.get('id'):
        print('Enter the destination identifier under Add or edit a distribution channel first.')
        return
    r=verify(k,c,p['meta']['version'])
    c['check']=asdict(r)
    print(r.status+': '+r.detail)
    if r.link:print(r.link)


def check_all(p):
    from concurrent.futures import ThreadPoolExecutor
    portfolio=[(k,c) for k,c in p['channels'].items() if k not in ('file','store') and c.get('id')]
    require(bool(portfolio),'Add a public channel and enter its identifier before running a group check.')
    print(f'Check {len(portfolio)} public channel(s) for the saved package or version? This does not install anything or change any listing.')
    if 'store' in p['channels']:
        print('Microsoft Store is not checked automatically. Verify the listing and install separately.')
    if ask('Type CHECK to continue: ')!='CHECK':
        print('Cancelled. No checks run.')
        return False
    print('Checking public channels. Private approvals are not read.',flush=True)
    changes, first, unavailable = [], [], []
    unchanged = 0
    with ThreadPoolExecutor(max_workers=3) as pool:
        rows=[(k,c,pool.submit(verify,k,c,p['meta']['version'])) for k,c in portfolio]
        for k,c,f in rows:
            r=f.result()
            label=CHANNELS[k][0]
            prev=(c.get('check') or {}).get('status')
            if r.status=='Unable to verify':
                unavailable.append(f'{label}: could not verify'
                                   + ('; saved result kept.' if prev else '; no previous result.'))
                continue
            c['check']=asdict(r)
            if prev in (None,'Not checked','Unable to verify'):
                first.append(f'{label}: {r.status}')
            elif prev!=r.status:
                changes.append(f'{label}: {prev} -> {r.status}')
            else:
                unchanged+=1
    print('\nPublic status updates (not installation results):')
    if changes:
        for line in changes:print('  Changed: '+line)
    elif unchanged:
        print('  No status changes among channels with comparable results.')
    for line in first:print('  First result: '+line)
    for line in unavailable:print('  Check incomplete: '+line)
    if unchanged:print(f'  Unchanged: {unchanged}')
    print('WinGet catalog status does not prove the client can install it. Chocolatey feed visibility alone does not prove approval.')
    dashboard(p)
    return bool(changes or first or unchanged)


class DownloadRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        p=urlsplit(newurl)
        if (p.scheme!='https' or p.port is not None or p.username or p.password or p.fragment
                or p.hostname not in ('github.com','objects.githubusercontent.com','release-assets.githubusercontent.com')):
            raise ValueError('The download redirected outside the approved GitHub download service.')
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def verify_github_bytes(url, expected, open_download=None):
    public_link(url)
    require(re.fullmatch(r'https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/releases/download/[^/]+/[^/]+',url),
            'Enter an exact public GitHub release file download link.')
    token(expected,r'[0-9A-Fa-f]{64}','Enter the trusted 64-character SHA-256 checksum.')
    if open_download is None:
        opener=build_opener(ProxyHandler(), DownloadRedirect(), HTTPSHandler(context=ssl.create_default_context()))
        open_download=opener.open
    h=hashlib.sha256()
    size=0
    limit=256*1024*1024
    with open_download(Request(url,headers={'User-Agent':'DBP-Distribution-Center/1'}),timeout=12) as r:
        require(getattr(r,'status',200)==200,'The public file could not be retrieved.')
        while piece:=r.read(256*1024):
            size+=len(piece)
            require(size<=limit,'The download is larger than the 256 MiB check limit.')
            h.update(piece)
    require(size>0,'The public download was empty.')
    return h.hexdigest()==expected.lower(),size


def public_download():
    url=ask('Exact public GitHub release file link (Enter goes back): ')
    if not url:return
    expected=ask('Trusted SHA-256: ')
    if ask('Type CHECK to download the bytes for comparison only. Nothing is installed: ')!='CHECK':return
    matched,size=verify_github_bytes(url,expected)
    if matched:
        print(f'Public download matches the trusted checksum ({size} bytes). No file was installed.')
    else:
        print('The public download does not match the trusted checksum. Do not use it.')


def verify_local():
    path=prompt_path('Local deliverable')
    if path is None:return
    expected=ask('Trusted SHA-256 (Enter to calculate only): ')
    from .static_tools import package_report
    print(package_report(path,expected))


def next_steps(p):
    print('A local build and a public listing are different. DBP does not submit, sign, or publish from this menu.')
    print('Build a Windows ZIP or source ZIP once; attach the reviewed file separately to GitHub Releases and SourceForge as needed.')
    print('A generic app still needs a reviewed installer or package when its channel requires one. DBP does not invent install or uninstall behavior.')
    if not p['channels']:return
    for k in p['channels']:
        label,_,hint=CHANNELS[k]
        print(label+': '+hint)
        print({
            'github':'Use your GitHub release editor to upload reviewed files and publish.',
            'ghcr':'Prepare and push a reviewed registry artifact using your connected release workflow.',
            'winget':'Use Build/prepare → WinGet manifest controls to recheck current schema, privacy policy applicability and complete three-file YAML before independently submitting to the community catalog. A moderator may need to approve it.',
            'choco':'Attach a reviewed package made for the application. Submit through the community publisher account; moderation is separate.',
            'scoop':'Prepare a candidate manifest here, then publish it to a bucket you control or submit it for community review.',
            'store':'Use Partner Center for account-only fields, certification and publishing. App identity, signing and listing acceptance are separate.',
            'sf':'Upload the reviewed exact-version files and review download defaults in the file manager.',
            'pypi':'Attach a reviewed Python wheel or source distribution; publish it in your project account.',
            'npm':'Build a reviewed npm package here; publish separately through your npm account or approved release workflow.',
            'nuget':'Attach a reviewed NuGet package and publish separately in your account.',
            'file':'Publish through a real hosting channel to make this file discoverable.',
            'extras':'Only needed if you want users of the official Extras bucket to find this app. A verified custom public bucket already works.'
        }[k])
        if k in CHANNEL_HELP:print('Official help: '+CHANNEL_HELP[k])


DPB_RELEASE_CHANNELS = (
    ('github', 'GitHub Release', 'Reviewed public destination and draft asset verification'),
    ('ghcr', 'GitHub Packages (GHCR)', 'Versioned Windows artifact and public digest readback'),
    ('winget', 'WinGet', 'Portable manifest, public download, moderation and clean install'),
    ('choco', 'Chocolatey', 'Portable package, local install test and moderation'),
    ('scoop', 'Scoop', 'Owned bucket manifest and clean install'),
    ('store', 'Microsoft Store', 'DPB product identity, MSIX certification and Store-signed install'),
)


def dpb_release_path(profile):
    """Preview or stage a six-channel self-release profile without provider writes."""
    meta=profile['meta']
    if meta['name'].casefold()!='distribution package builder':
        print('Select or add a Distribution Package Builder release with option 11 first.')
        return None
    version=meta['version']
    require(re.fullmatch(r'(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}',version),
            'Use a three-part DPB release version, for example 0.4.3.')
    print(f'\nDPB self-release | {version}')
    print('This plan is local. It cannot submit, publish, or confirm provider approval.')
    missing=[]
    for key,label,gate in DPB_RELEASE_CHANNELS:
        channel=profile['channels'].get(key)
        if channel is None:
            missing.append(key)
        state='Destination entered' if channel and channel.get('id') else 'Destination not entered'
        print(f'  {label} | {state}: {gate}.')
    print('Next in Distribution Center: 2 listing metadata; 3 destinations; 4 prepare; 5 attach; 16 compare public status.')
    print('Confirm license provenance, Windows acceptance, and exact artifact hashes before opening any provider submission.')
    if not missing:
        print('All six channel slots already exist. Nothing was changed.')
        return None
    print('Only absent channel slots will be added. All existing settings, evidence, and other apps are left alone.')
    if ask('Type PLAN DPB RELEASE to add these local channel slots (Enter cancels): ')!='PLAN DPB RELEASE':
        print('Cancelled. Nothing was saved.')
        return None
    channels=dict(profile['channels'])
    for key in missing:
        channels[key]=({} if key=='store' else {'version': ('v' if key=='github' else '') + version})
    return {**profile,'channels':channels}


def dpb_self_release_menu(profile):
    if profile['meta']['name'].casefold()!='distribution package builder':
        print('Select or add a Distribution Package Builder release with option 11 first.')
        return None
    from .self_release import (GHCR_WORKFLOWS, build_app_only_release, build_local_release, github_draft_release,
                               github_packages_release, prepare_local_release,
                               resume_local_release, review_local_release)
    version=profile['meta']['version']
    while True:
        print('\nDPB self-release | '+version)
        choices=[('plan','Preview or set up the six distribution channels'),
                 ('build','Build and verify a local Windows release candidate (Windows source checkout)'),
                 ('assets','Review the exact release files before a GitHub draft (source checkout)'),
                 ('draft','Preview or create an unpublished GitHub draft (source checkout)')]
        if version in GHCR_WORKFLOWS:
            choices.append(('ghcr',f'Upload the reviewed v{version} files to GitHub Packages'))
        else:
            print(f'GitHub Packages upload unavailable for DPB {version}: no reviewed workflow is configured for this version.')
        choices.append(('prepare','Guided local build and exact-file review (Windows source checkout)'))
        choices.append(('resume','Resume a completed guided review without rebuilding (source checkout)'))
        choices.append(('checks','Run remaining checks from a completed guided review (Windows source checkout)'))
        if version=='0.5.0':
            choices.append(('choco_recipe','Prepare the reviewed Chocolatey recipe (local only)'))
        if version != '0.5.0':
            choices.append(('app_only','Build reviewed Python-required app-only ZIPs (source checkout)'))
        choice=choose(choices)
        if choice is None:return None
        if choice=='choco_recipe':
            from .dpb_chocolatey import menu as chocolatey_menu
            chocolatey_menu(version)
            continue
        if choice=='app_only':
            build_app_only_release(version)
            continue
        if choice=='plan':return dpb_release_path(profile)
        if choice=='checks':
            resume_local_release(version, checks=True)
            continue
        action={'build':build_local_release,'assets':review_local_release,'draft':github_draft_release,
                'ghcr':github_packages_release,'prepare':prepare_local_release,'resume':resume_local_release}[choice]
        action(profile['meta']['version'])


def menu(selected=None):
    try:
        data=load()
        if not data:
            print('Distribution Center: create your first application release. Nothing is published.')
            current=save_new_application(data)
            if current is None:return
        else:
            current=pick_application(data)
            if current=='!new':
                current=save_new_application(data)
            if current is None:return
    except (EOFError,KeyboardInterrupt):
        return
    except (OSError,ValueError,KeyError,TypeError,AttributeError):
        print('The saved application details could not be opened. No existing release settings were replaced.')
        return
    opts=[('view','View distribution status and links'),('metadata','Enter or edit listing metadata'),
          ('channel','Add or edit a distribution channel'),('create','Build or prepare local distribution files'),
          ('attach','Attach a local deliverable to a channel'),('verify','Check a public channel'),
          ('record','Record a private submission or review status'),('export','Export the status table as text and CSV'),
          ('listing','Export listing metadata and channel instructions'),('file','Verify a local package or checksum'),
          ('switch','Switch application or add a version'),('ai','Write listing text or release notes (AI)'),
          ('privacy','Review privacy-policy needs and export its link'),('info','What still needs a provider account?'),
          ('download','Verify the bytes of a public GitHub download'),('all','Check public channels for status changes'),
          ('formats','Export status and metadata for GitHub, Discord, CommonMark, Reddit or Slack'),
          ('discovery','Audit EXE details, export a discovery page, or check Scoop Extras'),
          ('guide','How Distribution Center works: start-to-finish walkthrough'),
          ('outreach','Marketing and outreach ideas (AI)'),
          ('csv_import','Import a distribution CSV or export Markdown feedback'),
          ('dpb_release','DPB self-release: plan, build, review, or draft'),
          ('store_launcher','Microsoft Store: shortcut and Web Installer'),
          ('signature_review','GitHub signing: check a local commit and tag'),
          ('release_everywhere','Update or Publish Everywhere: dry run'),
          ('channel_variants','Prepare DPB channel-specific source'),
          ('market_readiness','Market Readiness: review exact local files'),
          ('readme_updates','README and release-notes layout / preview update')]
    while True:
        p=data[current]
        print('\nDBP Distribution Center | '+p['meta']['name']+' '+p['meta']['version'])
        print('New here? Choose 19 to see how a release goes from local files to a public listing.')
        try:
            k=choose(opts)
            if k is None:return
            if k=='view':
                dashboard(p)
                continue
            elif k=='metadata':edit_metadata(p)
            elif k=='channel':edit_channel(p)
            elif k=='create':prepare(p,selected)
            elif k=='attach':attach(p)
            elif k=='verify':public_check(p)
            elif k=='record':record_status(p)
            elif k=='export':
                print('Status table saved in: '+str(report(p)))
                if p['channels']:print('For future imports, keep the separate Distribution-Settings.csv file.')
            elif k=='csv_import':
                from .distribution_import import menu as import_menu
                def save_import(candidate):
                    require(load()==data,'The release settings changed since you opened this menu. Reopen Distribution Center before importing.')
                    updated=dict(data)
                    updated[current]=candidate
                    save(updated)
                    data[current]=candidate
                import_menu(p,save_import)
                continue
            elif k=='listing':print('Listing metadata and next steps saved in: '+str(review_bundle(p)))
            elif k=='file':verify_local()
            elif k=='download':public_download()
            elif k=='all':
                if not check_all(p):continue
            elif k=='dpb_release':
                candidate=dpb_self_release_menu(p)
                if candidate is not None:
                    require(load()==data,'The release settings changed. Reopen Distribution Center before saving.')
                    updated={**data,current:candidate}
                    save(updated)
                    data=updated
                    print('Six-channel DPB release plan saved locally. Nothing was submitted.')
                continue
            elif k=='channel_variants':
                from .channel_variants import menu as variant_menu
                variant_menu()
                continue
            elif k=='market_readiness':
                from .market_readiness import menu as readiness_menu
                readiness_menu()
                continue
            elif k=='readme_updates':
                from .readme_updates import menu as readme_menu
                readme_menu(p, selected)
                continue
            elif k=='release_everywhere':
                from .release_everywhere import menu as everywhere_menu
                everywhere_menu(p, tuple(data.values()), selected=selected)
                continue
            elif k=='signature_review':
                from .github_signature_preflight import menu as signature_menu
                signature_menu(selected)
                continue
            elif k=='store_launcher':
                from .store_launcher import menu as store_launcher_menu
                store_launcher_menu(p)
            elif k=='formats':
                from .distribution_exports import menu as export_menu
                export_menu(p)
            elif k=='discovery':
                from .distribution_discovery import menu as discovery_menu
                discovery_menu(p)
            elif k=='guide':
                from .distribution_discovery import walkthrough
                walkthrough(p)
            elif k=='outreach':
                print('AI coming soon.')
                print('Planned help: find relevant subreddits, communities, newsletters and news sites.')
                print('Find publicly listed press or submission emails and links, and check posting and pitch rules.')
                print('Draft post titles, email subject lines, outreach emails, tags, and launch announcement ideas.')
                print('You will be able to review suggestions yourself. DBP will not send emails or post on your behalf from this menu.')
            elif k=='ai':print('AI coming soon. Enter descriptions, keywords, or release notes manually under listing metadata.')
            elif k=='privacy':
                from .msix_store import privacy_menu
                privacy_menu(None,p['meta'].get('privacy',''))
            elif k=='info':
                next_steps(p)
            elif k=='switch':
                key=pick_application(data)
                if key=='!new':
                    key=save_new_application(data)
                if key is not None:current=key
                continue
            save(data)
        except (EOFError,KeyboardInterrupt):
            return
        except (ValueError,GPBError) as e:
            # Existing builders can include paths and tool logs. Avoid leaking raw error output here.
            msg=(str(e).splitlines() or ['Check the selected input.'])[0]
            if not isinstance(e,CenterError) or len(msg)>220:
                print('Could not complete that step. Check the selected folder, application files, and destination prerequisites.')
            else: print('Not completed: '+msg)
        except (OSError,KeyError,AttributeError,TypeError,BadZipFile):
            print('Could not complete that step. Check that the file or folder is available and try again.')
