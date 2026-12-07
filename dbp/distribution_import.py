"""Offline import of DBP release reports and lossless listing/channel settings."""
from copy import deepcopy
import csv
import io
import re
from urllib.parse import unquote, urlsplit

from . import distribution_center as dc

SCHEMA = 'DBP Distribution Settings 1'
SETTINGS = ('id','version','link','package','ref','review','asset')
BASE = ('Channel','Public result','Checked (UTC)','Link','Evidence')
EXTRAS = {'scoop':('package','ref'),'winget':('review',),'sf':('asset',)}
MISSING = {'id':'destination identifier','version':'exact channel version',
           'asset':'exact filename','package':'manifest name','ref':'branch'}
TIPS = {
    'winget':'Check the pull request for moderator feedback. If it merges, verify the exact version in WinGet.',
    'choco':'Wait for moderator review. Do not push again unless the reviewer requests changes.',
    'store':'Check certification in Partner Center, then open the Store listing signed out in the target market.',
    'sf':'Check which download SourceForge offers by default on Windows. Verify the files separately if needed.',
    'scoop':'A custom bucket works after users add it. Scoop Extras is optional.',
    'ghcr':'This registry artifact is not a desktop app listing. Check its files separately if needed.',
    'github':'Verify the checksum of any public asset you have not checked independently.',
}


def read_csv(path):
    dc.require(path.suffix.lower()=='.csv','Choose a DBP CSV file.')
    dc.require(dc.regular(path).st_size<=512*1024,'Choose a DBP CSV smaller than 512 KB.')
    try:
        with path.open('rb') as f:
            raw=f.read(512*1024+1)
        dc.require(len(raw)<=512*1024,'Choose a DBP CSV smaller than 512 KB.')
        return parse_csv(raw.decode('utf-8-sig'))
    except (UnicodeError,csv.Error):
        raise dc.CenterError('The CSV could not be read. Export it from DBP again.')


def parse_csv(content):
    reader=csv.DictReader(io.StringIO(content,newline=''),strict=True)
    cols=reader.fieldnames or []
    known={item[0].casefold():key for key,item in dc.CHANNELS.items()}
    dc.require(len(cols)==len(set(cols)) and set(BASE)<=set(cols),
               'Choose a DBP distribution status or settings CSV with its original column headings.')
    rows={}
    for row in reader:
        dc.require(None not in row and all(v is not None and len(v)<=4096 for v in row.values()),
                   'A CSV row has missing or extra columns, or an entry is too long.')
        key=known.get(row['Channel'].strip().casefold())
        dc.require(key is not None and key not in rows,'A channel name is unknown or repeated. No settings were changed.')
        rows[key]=row
    dc.require(rows,'This CSV has no channels to import.')
    if 'Schema' in cols:
        dc.require(all(r['Schema']==SCHEMA for r in rows.values()),'This DBP settings CSV version is not supported.')
        dc.require({*['Setting '+k for k in SETTINGS],*['Listing '+k for k in dc.META_FIELDS]}<=set(cols),
                   'Required settings columns are missing.')
    return rows


def unspread(value):
    # Undo the single safety prefix the DBP exporter adds for spreadsheet cells.
    return value[1:] if value.startswith("'") and value[1:].lstrip().startswith(('=','+','-','@')) else value


def write_settings(path,p,rows):
    cols=['Schema',*rows[0],*['Setting '+k for k in SETTINGS],*['Listing '+k for k in dc.META_FIELDS]]
    keys={v[0]:k for k,v in dc.CHANNELS.items()}
    with path.open('x',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=cols)
        w.writeheader()
        for r in rows:
            c=p['channels'][keys[r['Channel']]]
            fields={'Schema':SCHEMA,**r}
            fields.update({'Setting '+k:c.get(k,'') for k in SETTINGS})
            if keys[r['Channel']]!='file' and not fields['Setting version']:
                fields['Setting version']=p['meta']['version']
            fields.update({'Listing '+k:p['meta'].get(k,'') for k in dc.META_FIELDS})
            w.writerow({k:dc.spreadsheet_value(v) for k,v in fields.items()})


def url_parts(url):
    dc.public_link(url)
    p=urlsplit(url)
    dc.require(re.fullmatch(r'[A-Za-z0-9.-]+',p.hostname or ''),'The public link is not valid.')
    return p.hostname.lower(),[unquote(x) for x in p.path.strip('/').split('/')]


def identity(k,value):
    if k in ('github','ghcr','scoop'):
        return dc.pair(value)
    if k=='winget':
        return dc.token(value,r'[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)+','Invalid WinGet identifier.')
    if k=='store':
        return dc.token(value,r'[A-Za-z0-9]{8,20}','Invalid Store product ID.')
    if k=='npm':
        return dc.token(value,r'(?:@[a-z0-9][a-z0-9_.-]*/)?[a-z0-9][a-z0-9_.-]{0,99}','Invalid npm package name.')
    return dc.word(value)


def infer(k,url):
    try:
        h,a=url_parts(url)
    except ValueError:
        return {}
    ix='/'.join
    c={}
    if k=='github' and h=='github.com' and len(a)==5 and a[2:4]==['releases','tag']:
        c=dict(id=ix(a[:2]),version=a[4])
    elif k=='winget' and h=='github.com' and a[:3]==['microsoft','winget-pkgs','pull'] and len(a)==4:
        c=dict(review=a[3])
    elif k=='winget' and h=='github.com' and a[:5]==['microsoft','winget-pkgs','tree','master','manifests'] and len(a)>=9:
        if a[6] and a[5]==a[6][0].lower():
            c=dict(id='.'.join(a[6:-1]),version=a[-1])
    elif k=='scoop' and h=='github.com' and len(a)>=6 and a[2]=='blob' and a[-2]=='bucket' and a[-1].endswith('.json'):
        c=dict(id=ix(a[:2]),ref=ix(a[3:-2]),package=a[-1][:-5])
    elif k=='choco' and h=='community.chocolatey.org' and len(a)==3 and a[0]=='packages':
        c=dict(id=a[1],version=a[2])
    elif k=='store' and h=='apps.microsoft.com' and len(a)==2 and a[0]=='detail':
        c=dict(id=a[1])
    elif k=='sf' and h=='sourceforge.net' and len(a) in (4,6) and a[0]=='projects' and a[2]=='files':
        c=dict(id=a[1],version=a[3])
        if len(a)==6 and a[5]=='download':c['asset']=a[4]
    elif k=='ghcr' and h=='ghcr.io' and len(a)==5 and a[0]=='v2' and a[3]=='manifests':
        c=dict(id=ix(a[1:3]),version=a[-1])
    elif k=='ghcr' and h=='github.com' and len(a)==5 and a[1:4]==['packages','container','package']:
        c=dict(id=ix((a[0],a[4])))
    elif k=='pypi' and h=='pypi.org' and len(a)==3 and a[0]=='project':
        c=dict(id=a[1],version=a[2])
    elif k=='nuget' and h=='www.nuget.org' and len(a)==3 and a[0]=='packages':
        c=dict(id=a[1],version=a[2])
    elif k=='npm' and h=='www.npmjs.com' and len(a) in (4,5) and a[0]=='package' and a[-2]=='v':
        c=dict(id=ix(a[1:-2]),version=a[-1])
    elif k=='extras' and h=='github.com' and len(a)==6 and a[:5]==['ScoopInstaller','Extras','blob','master','bucket'] and a[5].endswith('.json'):
        c=dict(id=a[5][:-5])
    if c:c['link']=url
    return c


def field(k,key,value):
    if key=='id':return identity(k,value)
    if key=='version':return dc.release(value)
    if key=='package':return dc.word(value)
    if key=='ref':return dc.relative(value)
    if key=='review':return dc.token(value,r'[1-9][0-9]{0,9}','Invalid WinGet pull request number.')
    if key=='asset':return dc.token(value,r'[A-Za-z0-9][A-Za-z0-9 _.-]{0,145}','Invalid release filename.')
    url_parts(value)
    return value


def build_plan(p,rows):
    target=deepcopy(p)
    changes,notes,follow=[],[],[]
    rich='Schema' in next(iter(rows.values()))
    if not rich:
        notes.append('This older report has no application name or version. Make sure it belongs to the release shown above.')
    for meta,label,cap in dc.FIELDS:
        if not rich:break
        vals={unspread(r.get('Listing '+meta,'')) for r in rows.values()}
        dc.require(len(vals)==1,'Listing details disagree across rows. No settings were changed.')
        value=vals.pop()
        if meta in ('name','version'):
            dc.require(value==p['meta'][meta],'This CSV belongs to a different application or version. Switch releases before importing.')
        elif value:
            try:
                value=dc.clean(value,cap)
                if meta in dc.LINK_FIELDS:url_parts(value)
            except ValueError:
                notes.append('Ignored invalid listing field: '+label)
                continue
            if not p['meta'].get(meta):
                target['meta'][meta]=value
                changes.append('Fill in '+label+'.')
            elif p['meta'][meta]!=value:
                notes.append('Kept your saved '+label.lower()+'.')
    for k,r in rows.items():
        label=dc.CHANNELS[k][0]
        source=infer(k,r.get('Link',''))
        if rich:
            source={field:unspread(r['Setting '+field]) for field in SETTINGS if r['Setting '+field]}
        existing=p['channels'].get(k,{})
        c=dict(existing)
        valid={}
        for key,v in source.items():
            if key not in ('id','version','link',*EXTRAS.get(k,())) or (k=='file' and key in ('id','version')):
                continue
            try:
                valid[key]=field(k,key,v)
            except ValueError:
                notes.append(label+': ignored an invalid '+MISSING.get(key,key)+'.')
        # A different destination or identity-defining setting is not the same submission.
        conflict=any(existing.get(key) and existing[key]!=val for key,val in valid.items() if key!='link')
        if conflict:
            notes.append(label+': the CSV and saved destination differ. Kept the saved channel and status.')
        else:
            if k not in p['channels']:
                changes.append('Add '+label+'.')
            new_fields=[key for key,val in valid.items() if not c.get(key)]
            for key in new_fields:c[key]=valid[key]
            if new_fields:
                changes.append(label+': '+', '.join(f'{MISSING.get(key,key)} = {valid[key]}' for key in new_fields)+'.')
            if existing.get('check') and any(key!='link' for key in new_fields):
                c.pop('check')
                notes.append(label+': run a fresh public check after completing the destination settings.')
            personal=r.get('Submission (your record)','')
            if k in dc.REVIEW_CHANNELS and personal in dc.PRIVATE[1:] and existing.get('private') not in dc.PRIVATE[1:]:
                c['private']=personal
                c.pop('private_time',None)
                changes.append(label+': record '+personal+' as reported in the CSV.')
            target['channels'][k]=c
        missing=[MISSING[x] for x in (('id','version') if k!='file' else ()) if not c.get(x)]
        if k=='sf' and not c.get('asset'):missing.append('exact filename')
        if missing:follow.append(label+': add '+', '.join(missing)+' under option 3.')
        if r.get('Discovery metadata','').startswith('Needs: '):
            follow.append(label+': '+r['Discovery metadata']+' in the imported report. Review shared listing text under option 2.')
        if k in TIPS:follow.append(label+': '+TIPS[k])
    return target, changes, notes, follow


def export_markdown(p,rows,plan):
    from .distribution_exports import literal, table
    _,changes,notes,follow=plan
    L=lambda value:literal(value,'github')
    lines=['# '+L(p['meta']['name']+' '+p['meta']['version']+' CSV review'),'',
           'Imported snapshot only. DBP did not check any public listing, download or install anything.','',
           'The settings section shows proposed changes. This report does not confirm that settings were saved.','',
           '## Imported channel status','']
    columns=('Channel','Public result','Checked (UTC)','Submission (your record)','Link')
    cells=[]
    for k,r in rows.items():
        row={name:r.get(name,'') for name in columns}
        if k not in dc.REVIEW_CHANNELS:row['Submission (your record)']='Not applicable'
        if not infer(k,row['Link']):row['Link']=''
        cells.append(row)
    lines += [table(columns,cells,'github'),'','## Settings changes','']
    lines += ['- '+L(x) for x in changes or ['No settings changes needed.']]
    if notes:
        lines += ['','## What DBP did not import','']+['- '+L(x) for x in notes]
    lines += ['','## Suggested next steps','']+['- '+L(x) for x in follow]
    lines += ['- Run option 16 to refresh configured public channels after reviewing the settings.',
              '- A status export has file counts, not file paths. Attach local files separately if needed.']
    out=dc.fresh()/'CSV-Release-Review.md'
    dc.text_file(out,'\n'.join(lines))
    return out


def menu(p,apply_settings):
    print('Choose your DBP status or settings CSV. Nothing is sent or published.')
    path=dc.prompt_path('Distribution CSV')
    if path is None:return
    rows=read_csv(path)
    plan=build_plan(p,rows)
    target,changes,notes,follow=plan
    print(f"CSV preview for {p['meta']['name']} {p['meta']['version']}: {len(rows)} channel(s).")
    for msg in changes or ['No settings changes needed.']:print('  '+msg)
    for msg in notes:print('  '+msg)
    print('Old public checks and local file counts are not applied to your settings.')
    print('Suggested next steps:')
    for msg in follow:print('  '+msg)
    options=[('export','Export Markdown feedback without changing settings')]
    if changes:options.append(('apply','Apply these changes and export Markdown feedback'))
    choice=dc.choose(options)
    if not choice:return
    if choice=='apply' and dc.ask('Type APPLY CSV to confirm these local changes: ')!='APPLY CSV':
        print('Cancelled. Nothing changed.')
        return
    # Build the output before touching the live profile, so export failure is nonmutating.
    out=export_markdown(p,rows,plan)
    if choice=='apply':
        apply_settings(target)
        print('CSV settings applied. Nothing was submitted or published.')
    print('Markdown feedback saved to: '+str(out))
