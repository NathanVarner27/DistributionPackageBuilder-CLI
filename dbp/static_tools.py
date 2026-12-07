"""Local, repository-independent artwork and distribution review tools."""
import hashlib
import json
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import uuid
import zlib
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import BadZipFile, ZipFile

MAX_PNG = 50 * 1024 * 1024
MAX_PIXELS = 24_000_000
ART = {
    '1': ('Windows Store app tiles', [('tile-300',300,300),('tile-150',150,150),('tile-71',71,71)]),
    '2': ('Store box art', [('box-1080',1080,1080),('box-2160',2160,2160)]),
    '3': ('Store poster art', [('poster-720',720,1080),('poster-1440',1440,2160)]),
    '4': ('Store screenshots', [('screenshot-1366',1366,768),('screenshot-1920',1920,1080),('screenshot-4k',3840,2160)]),
    '5': ('Store hero art', [('hero-1920',1920,1080),('hero-4k',3840,2160)]),
    '6': ('Xbox artwork (Xbox only)', [('xbox-key',584,800),('xbox-hero',1920,1080),('xbox-promo',1080,1080)]),
}
CHANNELS = {
 '1':('GitHub Releases','https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases',
      'Open the tagged release signed out. Verify stable/draft status, tag, commit, asset names and hashes. Download the exact ZIP or installer with no credentials.'),
 '2':('GitHub Packages / GHCR','https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry',
      'Confirm public visibility and anonymous pull by exact tag. Inspect OCI source, revision, license and version annotations. Compare every downloaded layer with the expected digest.'),
 '3':('WinGet','https://learn.microsoft.com/windows/package-manager/winget/show',
      'After PR merge and catalog propagation, search by display name; use winget show with exact identifier, version and source. Verify publisher, architecture, installer URL and hash.'),
 '4':('Chocolatey','https://community.chocolatey.org/packages',
      'Search the community feed by exact package ID and version. Check moderation, architecture, license, maintainer and the embedded installer URL/checksum. Local .nupkg testing is separate.'),
 '5':('Scoop','https://github.com/ScoopInstaller/Scoop/wiki/Buckets',
      'Open the public bucket and inspect the exact manifest version, homepage, license, architecture, executable mapping, URL and hash. scoop search only checks available buckets.'),
 '6':('Microsoft Store','https://learn.microsoft.com/en-us/windows/apps/publish/get-started',
      'Check the draft, certification or published status in Partner Center. In an enabled market, test the public link and search signed out. Check package identity, architecture, requirements, screenshots and capabilities.'),
 '7':('SourceForge','https://sourceforge.net/',
      'Visit the version directory signed out. Download each mirrored file and compare SHA-256. Verify OS defaults only point to builds that support that OS. Check summary, categories and primary website.'),
 '8':('PyPI','https://pypi.org/',
      'Find the exact project and release. Review package identity, Requires-Python, platforms, license and project links. Verify index hashes for wheels and source archives before testing.'),
 '9':('npm','https://www.npmjs.com/',
      'Check the exact scoped/unscoped package and version, dist tags, integrity, project links, license and engines. Verify the published tarball, not the working directory.'),
 '10':('NuGet','https://www.nuget.org/',
      'Check exact package ID and version, listed status, framework targets, ownership, license and package signatures if present. Verify the downloaded .nupkg.'),
}
# Use Windows PowerShell and System.Drawing, already part of this Windows workflow.
# Inputs use the existing JSON bridge; user-supplied paths are never script code.
RENDER = r"""
Add-Type -AssemblyName System.Drawing
$im = [Drawing.Image]::FromFile($a[0],$true)
try {
    $specs = ConvertFrom-Json -InputObject $a[2]
    foreach($s in $specs) {
        $w=[int]$s.w; $h=[int]$s.h
        if($a[3] -eq 'crop') {
            $scale=[Math]::Max($w / $im.Width, $h / $im.Height)
        } else {
            $scale=[Math]::Min($w / $im.Width, $h / $im.Height)
        }
        $dw=[int][Math]::Max(1,[Math]::Round($im.Width*$scale))
        $dh=[int][Math]::Max(1,[Math]::Round($im.Height*$scale))
        $x=[int][Math]::Floor(($w-$dw)/2)
        $y=[int][Math]::Floor(($h-$dh)/2)
        $canvas=New-Object Drawing.Bitmap -ArgumentList $w,$h,([Drawing.Imaging.PixelFormat]::Format32bppArgb)
        try {
            $g=[Drawing.Graphics]::FromImage($canvas)
            try {
                if($a[4] -eq 'transparent') { $g.Clear([Drawing.Color]::Transparent) }
                else { $g.Clear([Drawing.Color]::FromArgb(24,35,57)) }
                $g.InterpolationMode=[Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
                $g.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
                $rect=New-Object Drawing.Rectangle -ArgumentList $x,$y,$dw,$dh
                $g.DrawImage($im,$rect)
            } finally { $g.Dispose() }
            $canvas.Save((Join-Path $a[1] ($s.name+'.png')),[Drawing.Imaging.ImageFormat]::Png)
        } finally { $canvas.Dispose() }
    }
} finally { $im.Dispose() }
"""

def regular(path):
    info=path.lstat()
    if (not stat.S_ISREG(info.st_mode) or getattr(info,'st_file_attributes',0) & 0x400):
        raise ValueError('Choose a regular local file, not a directory, alias, or reparse point.')
    return info


def png_bytes(path):
    if path.suffix.lower()!='.png' or regular(path).st_size > MAX_PNG:
        raise ValueError('Choose a local PNG no larger than 50 MiB.')
    with path.open('rb') as stream:
        data=stream.read(MAX_PNG+1)
    if len(data)>MAX_PNG:
        raise ValueError('PNG exceeds the 50 MiB review limit.')
    return data


def png_size(data):
    if data[:8] != b'\x89PNG\r\n\x1a\n' or len(data)<33:
        raise ValueError('Not a PNG file.')
    offset=8
    dimensions=None
    seen_data=False
    for _ in range(16384):
        if offset+12>len(data):
            break
        length=struct.unpack_from('>I',data,offset)[0]
        end=offset+8+length
        if end+4>len(data):
            break
        kind=data[offset+4:offset+8]
        if zlib.crc32(memoryview(data)[offset+4:end])!=struct.unpack_from('>I',data,end)[0]:
            raise ValueError('PNG chunk checksum mismatch.')
        if dimensions is None:
            if kind!=b'IHDR' or length!=13:
                raise ValueError('Missing valid PNG header.')
            dimensions=struct.unpack_from('>II',data,offset+8)
            w,h=dimensions
            if not 1<=w<=8192 or not 1<=h<=8192 or w*h>MAX_PIXELS:
                raise ValueError('PNG dimensions exceed the local size limit.')
        elif kind==b'IHDR' or kind==b'acTL':
            raise ValueError('Invalid header or animated PNG not supported.')
        if kind==b'IDAT' and length:
            seen_data=True
        if kind==b'IEND':
            if length==0 and end+4==len(data) and seen_data:
                return dimensions
            break
        offset=end+4
    raise ValueError('PNG structure incomplete or invalid.')


def sha(path):
    regular(path)
    with path.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


def folder():
    base=Path(os.environ.get('LOCALAPPDATA') or Path.home())/'DBP'/'StaticTools'
    base.mkdir(parents=True,exist_ok=True)
    dest=base/('Review-'+uuid.uuid4().hex[:12])
    dest.mkdir()
    return dest


def render_windows(source,dest,specs,mode,padding):
    if os.name!='nt':
        raise ValueError('Rendering requires Windows PowerShell and System.Drawing.')
    from .windows_local_runner import checked
    checked(RENDER,(str(source),str(dest),json.dumps(specs),mode,padding),operation='Resize artwork with Windows System.Drawing')


def generate_art(path,target,mode,padding,dest,renderer=render_windows):
    source=png_bytes(path)
    before=png_size(source)
    if target not in ART or mode not in ('fit','crop') or padding not in ('navy','transparent'):
        raise ValueError('Invalid artwork settings.')
    specs=[dict(name=name,w=w,h=h) for name,w,h in ART[target][1]]
    with tempfile.TemporaryDirectory() as temp:
        snapshot=Path(temp)/'original.png'
        snapshot.write_bytes(source)
        renderer(snapshot,dest,specs,mode,padding)
    checks={}
    for s in specs:
        p=dest/(s['name']+'.png')
        actual=png_size(png_bytes(p))
        if actual!=(s['w'],s['h']):
            raise ValueError('Output dimensions differ: '+p.name)
        checks[p.name]={'size':list(actual),'sha256':sha(p)}
    receipt={'source_dimensions':list(before),'source_sha256':hashlib.sha256(source).hexdigest(),
             'mode':mode,'padding':padding,'outputs':checks,'privacy_review_required':True}
    with (dest/'ArtworkVerification.json').open('x',encoding='utf-8') as stream:
        json.dump(receipt,stream,indent=2)
    return receipt


def package_report(path,expected=''):
    actual=sha(path)
    if expected and not re.fullmatch(r'[0-9a-fA-F]{64}',expected):
        raise ValueError('Expected hash must be 64 hexadecimal characters.')
    lines=['File: '+path.name,'SHA-256: '+actual,
           'Checksum: '+('MATCH' if actual==expected.lower() else 'MISMATCH') if expected
           else 'Checksum: computed only; no trusted expected hash supplied.']
    if path.suffix.lower() in ('.zip','.msix','.appx','.nupkg'):
        with ZipFile(path) as z:
            files=z.infolist()
            if len(files)>10000 or sum(i.file_size for i in files)>512*1024*1024:
                raise ValueError('Archive outside bounded review limits; no extraction or execution.')
            names=[i.filename.replace(chr(92),'/') for i in files]
            if len({n.casefold().rstrip('/') for n in names})!=len(names) or any(
                n.startswith('/') or ':' in n or '..' in n.split('/') for n in names):
                raise ValueError('Archive has unsafe or ambiguous paths.')
            if bad:=z.testzip():
                raise ValueError('Archive CRC did not verify.')
            lines+=['Archive CRC: verified; members: '+str(len(files))]
            if path.suffix.lower() in ('.msix','.appx'):
                lines+=['AppxManifest.xml: '+('present' if 'AppxManifest.xml' in names else 'missing'),
                        'Signature entry: '+('present (not cryptographically verified)' if 'AppxSignature.p7x' in names else 'not present')]
    return '\n'.join(lines+['No installation, signature verification, certification, or publication performed.'])


def public_link(text):
    try:
        p=urlsplit(text)
        port=p.port
    except ValueError:
        raise ValueError('Enter an absolute public HTTPS URL.')
    if (not text or len(text)>1024 or any(ord(x)<33 or ord(x)==127 for x in text)
          or p.scheme!='https' or not p.hostname or p.username or p.password or port not in (None,443)
          or p.query or p.fragment or chr(92) in text):
        raise ValueError('Use a public HTTPS link without credentials, queries, or fragments.')
    return text


def discoverability(name,version,site,links):
    for value in (name,version):
        if not value or len(value)>100 or any(ord(x)<32 or ord(x)==127 for x in value):
            raise ValueError('Enter a single-line product name and version.')
    if site:
        public_link(site)
    lines=[f'DBP public distribution checklist: {name} {version}',
           'This is an offline guide, not a record of successful publication.',
           'Primary project URL: '+(site or 'Not provided'),'',
           'Use a signed-out browser and a clean Windows account or VM.',
           'Record date/time, market, query, first relevant hit, download URL, version, and result.',
           'Metadata: consistent name, publisher, version, license, platform, architecture, website, support link, and short description.',
           'Discovery: test the exact product name plus the publisher, then a generic query describing the use case.',
           'Review image captions, alt text where available, and personal data in screenshots.',
           'Do not advertise an install command until the exact public version is discoverable.',
           'Verify independently: listing visible -> download works -> checksum matches -> install/launch/version/removal in isolation.',
           'Track these as separate results. A missing result is not evidence of a rejection.', '']
    for key,(label,docs,how) in CHANNELS.items():
        link=links.get(key,'')
        lines += [label,'  Public listing: '+(public_link(link) if link else 'Not provided / not verified'),
                  '  Reference: '+docs,'  Verify: '+how,'  Result: [not checked]','']
    return '\n'.join(lines)+'\n'


def text_prompt(label):
    return input(label).strip()


def path_prompt(label):
    s=text_prompt(label).strip('"')
    return Path(s).expanduser() if s else None


def menu():
    source=None
    target='1'
    mode='fit'
    padding='navy'
    while True:
        print('\nDBP static artwork and distribution tools (offline; no publication)')
        print('Source: '+(source.name if source else '[not attached]')
              +' | '+ART[target][0]+' | '+mode+' | '+padding)
        print('1. Attach local PNG path\n2. Choose artwork preset\n3. Change fit/crop and padding\n4. Resize and verify artwork\n5. Verify an existing PNG\n6. Verify a local package or deliverable\n7. View channel verification guide and export TXT\n8. Reset artwork selections (keep all files)\n0. Return')
        try:
            n=text_prompt('Number: ')
            if n=='0':
                return
            if n=='1':
                p=path_prompt('PNG path (Enter cancels): ')
                if p:
                    size=png_size(png_bytes(p))
                    source=p.absolute()
                    print(f'Attached: {size[0]} x {size[1]}. Source will not be edited.')
            elif n=='2':
                for k,(label,items) in ART.items():
                    print(k+'. '+label+' — '+', '.join(f'{w}x{h}' for _,w,h in items))
                k=text_prompt('Preset (Enter keeps current): ')
                if k and k not in ART: raise ValueError('Choose a listed preset.')
                target=k or target
            elif n=='3':
                print('1. Fit with navy padding (no crop)\n2. Fit with transparent padding\n3. Center crop (edges may be removed)')
                selection=text_prompt('Number (Enter keeps current): ')
                if selection in ('1','2','3'):
                    mode,padding={'1':('fit','navy'),'2':('fit','transparent'),'3':('crop','navy')}[selection]
                elif selection: raise ValueError('Choose a listed mode.')
            elif n=='4':
                if source is None: raise ValueError('Attach a PNG first.')
                if os.name!='nt': raise ValueError('Rendering requires Windows.')
                if mode=='crop' and text_prompt('Type CROP to allow edge removal: ')!='CROP':
                    continue
                dest=folder()
                try:
                    result=generate_art(source,target,mode,padding,dest)
                except Exception:
                    print('No verification receipt issued. Check any partial output in: '+str(dest))
                    raise
                for name,result_row in result['outputs'].items():
                    print(f"PASS: {name}: {result_row['size'][0]} x {result_row['size'][1]}")
                print('Verified copies and SHA-256 receipt: '+str(dest))
                print('Review screenshots for private text and visual accuracy before uploading.')
            elif n=='5':
                p=path_prompt('PNG path (Enter cancels): ')
                if p:
                    actual=png_size(png_bytes(p))
                    matches=[spec for label,items in ART.values() for spec,w,h in items if (w,h)==actual]
                    print(f'PNG CRC and dimensions: {actual[0]} x {actual[1]}')
                    print('Exact preset matches: '+(', '.join(matches) if matches else 'none'))
                    print('SHA-256: '+sha(p)+'; visual/privacy review still required.')
            elif n=='6':
                p=path_prompt('Local deliverable path (Enter cancels): ')
                if p:
                    expected=text_prompt('Trusted SHA-256 (Enter computes only): ')
                    report=package_report(p,expected)
                    print(report)
            elif n=='7':
                for k,(label,docs,how) in CHANNELS.items():
                    print(f'{k}. {label}: {how}\n   {docs}')
                if text_prompt('Type EXPORT to write a checklist TXT (Enter returns): ')!='EXPORT':
                    continue
                name=text_prompt('Product name: ')
                version=text_prompt('Product version: ')
                site=text_prompt('Primary public HTTPS link (optional): ')
                links={}
                while True:
                    k=text_prompt('Channel number to record a known public link (Enter finishes): ')
                    if not k:
                        break
                    if k not in CHANNELS:
                        print('Choose a listed channel.')
                        continue
                    link=text_prompt(CHANNELS[k][0]+' HTTPS link (Enter skips): ')
                    if link: links[k]=public_link(link)
                report=discoverability(name,version,site,links)
                output=folder()/'Discoverability-Checklist.txt'
                with output.open('x',encoding='utf-8') as stream:stream.write(report)
                print('Local TXT: '+str(output))
            elif n=='8':
                source,target,mode,padding=None,'1','fit','navy'
                print('Artwork selections reset. No files removed.')
            else:
                print('Choose a displayed number.')
        except (EOFError,KeyboardInterrupt):
            return
        except (OSError,ValueError,BadZipFile,subprocess.SubprocessError) as exc:
            print('Blocked: '+str(exc)+'; nothing published.')
