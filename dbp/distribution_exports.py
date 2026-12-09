"""Destination-aware, local-only exports for the Distribution Center."""
from __future__ import annotations

import csv
import re
import textwrap
from urllib.parse import quote, urlsplit, urlunsplit

from .distribution_center import (
    CHANNELS, FIELDS, LINK_FIELDS, choose, enc, fresh, pair, relative, release,
    report_rows, require, spreadsheet_value, text_file, token, word,
)

FORMATS = {
    'github': ('GitHub Flavored Markdown', '.md', 'Use the Markdown editor for a README, release, issue or PR.'),
    'discord': ('Discord', '.txt', 'Paste each numbered part as a separate Discord message.'),
    'commonmark': ('CommonMark', '.md', 'Works with a standard Markdown editor. Uses labeled lists, not tables.'),
    'reddit': ('Reddit Markdown', '.md', 'Switch Reddit to Markdown mode. Check the community rules before posting.'),
    'slack': ('Slack mrkdwn (app or webhook format)', '.txt',
              'This is Slack API or webhook message text, not Slack’s rich-text clipboard format. Paste numbered parts separately into your app editor.'),
}
TABLES = {'github', 'reddit'}
CHAT_LIMITS = {'discord': 1800, 'slack': 2500}
PUBLIC_KEYS = ('Channel','Public result','Checked (UTC)','Link','Evidence')
PRIVATE_KEYS = ('Channel','Local files','Submission (your record)','Public result','Discovery metadata','Checked (UTC)','Link','Evidence')
# A WinGet catalog entry does not prove that the version reached the client.
# Store and standalone files have no automated download evidence.
DOWNLOAD_RESULTS = {
    'github': 'Public listing confirmed', 'ghcr': 'Public artifact confirmed',
    'scoop': 'Public manifest confirmed', 'extras': 'Public manifest confirmed',
    'choco': 'Public listing confirmed', 'sf': 'Public asset link confirmed',
    'pypi': 'Public listing confirmed', 'npm': 'Public listing confirmed',
    'nuget': 'Public listing confirmed',
}
PUNCT = re.compile(r"([\\`*_{}\[\]()#+\-.!|>~])")
DISCORD_PUNCT = re.compile(r"([\\`*_~|\[\]()])")
# Normalize formatting and mention controls in free text on chat platforms.
SLACK_LITERAL = str.maketrans({'*':'＊','_':'＿','~':'～','`':'｀'})


def plain(value):
    value = str(value)
    return ' '.join(''.join(c if c.isprintable() and c not in ('\u2028','\u2029') else ' ' for c in value).split())


def literal(value, style):
    value = plain(value).replace('@','＠')
    if style == 'slack':
        return value.translate(SLACK_LITERAL).replace('&','&amp;').replace('<','&lt;').replace('>','&gt;')
    # Entities stop raw HTML/autolink syntax. Backslash escaping covers Markdown controls.
    value = value.replace('&','&amp;').replace('<','&lt;').replace('>','&gt;')
    pattern=DISCORD_PUNCT if style=='discord' else PUNCT
    return pattern.sub(r'\\\1', value)


def link(value, style, label):
    raw = plain(value)
    try:
        p=urlsplit(raw)
        ok=(p.scheme=='https' and p.hostname and not p.username and not p.password and p.port in (None,443)
            and not p.query and not p.fragment and '\\' not in raw and not re.search(r'\s',raw)
            and re.fullmatch(r'[A-Za-z0-9.-]+',p.hostname))
    except ValueError:
        ok=False
    if not ok:
        return ''
    # Prevent link delimiter injection, without double encoding existing percent escapes.
    href=urlunsplit(('https',p.netloc,quote(p.path,safe="/%:@!$&'+,;=-._~"),'',''))
    if len(href)>1200:
        return ''
    if style=='slack':
        return '<'+href.replace('&','&amp;')+'|'+literal(label,style)+'>'
    # The label is static and the URL has no parentheses, literal pipes or brackets.
    return '['+literal(label,style)+']('+href.replace('&','&amp;')+')'


def title(value, style):
    value=literal(value,style)
    return '*'+value+'*' if style=='slack' else ('**'+value+'**' if style=='discord' else '# '+value)


def heading(value, style):
    value=literal(value,style)
    return '*'+value+'*' if style=='slack' else ('**'+value+'**' if style=='discord' else '## '+value)


def field_blocks(label, value, style, hyperlink=False):
    if hyperlink:
        v=link(value,style,'Open link')
        if not v:
            v='No exportable public link recorded.'
        return [f'- {literal(label,style)}: {v}']
    text=plain(value)
    if style in CHAT_LIMITS:
        # Split the underlying text, never split encoded entities, links or emphasis.
        chunks=textwrap.wrap(text,width=230,break_long_words=True,break_on_hyphens=False) or ['']
        return [f'- {literal(label,style)}: {literal(chunks[0],style)}'] + [
            f'- {literal(label,style)} (continued): {literal(c,style)}' for c in chunks[1:]
        ]
    return [f'- {literal(label,style)}: {literal(text,style)}']


def audience_rows(p, internal):
    columns=PRIVATE_KEYS if internal else PUBLIC_KEYS
    rows=[{k:r.get(k,'') for k in columns} for r in report_rows(p)]
    return columns,rows


def table(columns, rows, style):
    require(style in TABLES,'Choose a table-capable export.')
    h=[literal(k,style) for k in columns]
    lines=['| '+' | '.join(h)+' |','| '+' | '.join('---' for k in columns)+' |']
    for r in rows:
        cells=[(link(r.get(k,''),style,'View channel') or 'Not recorded') if k=='Link'
               else literal(r.get(k,'') or ('0' if k=='Local files' else 'Not recorded'),style) for k in columns]
        lines.append('| '+' | '.join(cells)+' |')
    return '\n'.join(lines)


def status_blocks(p, style, internal=False):
    columns,rows=audience_rows(p,internal)
    name=p['meta']['name']+' '+p['meta']['version']
    sections=[title(name+' distribution status',style)]
    if internal:
        sections.append('Submission states are self-reported. Public checks are recorded separately.')
    else:
        sections.append('Public checks only. A missing public result does not prove rejection or non-submission.')
    if not rows:
        return sections+['No distribution channels have been recorded.']
    if style in TABLES:
        return sections+[table(columns,rows,style)]
    for row in rows:
        sections.append(heading(row['Channel'],style))
        for k in columns[1:]:
            if row[k] != '':
                sections.extend(field_blocks(k,row[k],style,k=='Link'))
    return sections


def metadata_blocks(p, style, internal=False):
    m=p['meta']
    sections=[title(m['name']+' '+m['version']+' listing metadata',style)]
    for key,label,_ in FIELDS:
        value=m.get(key,'')
        if not value and not internal:
            continue
        if value:
            sections.extend(field_blocks(label,value,style,key in LINK_FIELDS))
        else:
            sections.extend(field_blocks(label,'Not entered',style))
    return sections


def download_destination(key, channel, version):
    """Derive the exact public reference; never use a manually saved link."""
    ident=channel.get('id','')
    version=enc(version)
    if key=='github':
        return f'https://github.com/{pair(ident)}/releases/tag/{version}'
    if key=='ghcr':
        tag=token(version,r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}','Invalid OCI tag.')
        return f'ghcr.io/{pair(ident).lower()}:{tag}'
    if key in ('scoop','extras'):
        if key=='extras':
            repo,ref,name='ScoopInstaller/Extras','master',word(ident)
        else:
            repo=pair(ident)
            ref=relative(channel.get('ref') or 'main')
            name=word(channel.get('package') or repo.rsplit('/',1)[-1])
        return f'https://github.com/{repo}/blob/{ref}/bucket/{name}.json'
    if key=='npm':
        name=token(ident,r'(?:@[a-z0-9][a-z0-9_.-]*/)?[a-z0-9][a-z0-9_.-]{0,99}','Invalid npm package name.')
        return f'https://www.npmjs.com/package/{name}/v/{version}'
    names={'choco':'https://community.chocolatey.org/packages/{name}/{version}',
           'sf':'https://sourceforge.net/projects/{name}/files/{version}/',
           'pypi':'https://pypi.org/project/{name}/{version}/',
           'nuget':'https://www.nuget.org/packages/{name}/{version}'}
    return names[key].format(name=word(ident),version=version)


def download_blocks(p, style):
    """Render only download destinations evidenced by saved public checks."""
    m=p['meta']
    sections=[title(m['name']+' '+m['version']+' downloads available now',style),
              'Based on saved public checks. This export does not recheck availability, download files, or test installation.']
    for key in CHANNELS:
        if key not in DOWNLOAD_RESULTS:
            continue
        c=p['channels'].get(key) or {}
        check=c.get('check') or {}
        if check.get('status')!=DOWNLOAD_RESULTS[key] or not check.get('time'):
            continue
        if key=='github' and not re.match(r'The exact public (?:pre)?release lists [1-9][0-9]* uploaded asset\(s\)\.',check.get('detail','')):
            continue
        try:
            version=release(c.get('version') or m['version'])
            destination=download_destination(key,c,version)
        except ValueError:
            continue
        label=CHANNELS[key][0]+' '+version
        if key=='ghcr':
            # The checker stores no browser link for GHCR; show its verified OCI reference.
            entry=literal(label,style)+': `'+destination+'`'
        elif check.get('link')==destination:
            entry=link(destination,style,label)
        else:
            continue
        if entry:
            sections.append('- '+entry)
    if len(sections)==2:
        sections.append('No download destinations have verified public results. Run the public channel checks and export again.')
    return sections


def units(text):
    return len(text.encode('utf-16-le')) // 2


def split_chat(blocks, style, section):
    max_units=CHAT_LIMITS[style]
    # Reserve capacity for the part title on all continuations.
    budget=max_units-100
    chunks=[]
    current=[]
    for block in blocks:
        require(units(block)<=budget,'A field exceeds the message export limit. Shorten it or export a document.')
        if current and units('\n\n'.join(current+[block]))>budget:
            chunks.append('\n\n'.join(current))
            current=[]
        current.append(block)
    if current:chunks.append('\n\n'.join(current))
    if len(chunks)>1:
        chunks=[title(section+f' (part {i} of {len(chunks)})',style)+'\n\n'+c for i,c in enumerate(chunks,1)]
    require(all(units(x)<=max_units for x in chunks),'Could not split the message without cutting content.')
    return chunks


def export(p, styles, internal=False, *, downloads=False):
    require(styles and len(styles)<=len(FORMATS) and len(set(styles))==len(styles) and all(s in FORMATS for s in styles),
            'Choose one or more supported destinations.')
    # Render up front, so length errors do not leave partially exported reports.
    content={}
    for style in styles:
        sections=(
            [('Download-Availability', 'Downloads available now', download_blocks(p,style))]
            if downloads else [
                ('Distribution-Status', 'Distribution status', status_blocks(p,style,internal)),
                ('Listing-Metadata', 'Listing metadata', metadata_blocks(p,style,internal)),
            ]
        )
        content[style]=[
            (name,split_chat(blocks,style,label) if style in CHAT_LIMITS else ['\n\n'.join(blocks)])
            for name,label,blocks in sections
        ]
    dst=fresh()
    for style,parts in content.items():
        _,ext,instructions=FORMATS[style]
        out=dst/style
        out.mkdir()
        for name,chunks in parts:
            for i,text in enumerate(chunks,1):
                numbered=f'-{i:02d}' if len(chunks)>1 else ''
                text_file(out/(name+numbered+ext),text)
        text_file(out/'HOW-TO-USE.txt',instructions+'\n\nLocal export only. Review before sharing. Nothing has been posted.')
    if downloads:
        return dst
    columns,rows=audience_rows(p,internal)
    with (dst/'Distribution-Data.csv').open('x',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=columns)
        w.writeheader()
        w.writerows({k:spreadsheet_value(v) for k,v in r.items()} for r in rows)
    with (dst/'Metadata-Data.csv').open('x',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f); w.writerow(('Field','Value'))
        for k,label,_ in FIELDS:
            val=p['meta'].get(k,'')
            if val or internal:
                w.writerow((label,spreadsheet_value(val)))
    return dst


def menu(p):
    print('Export status data and listing metadata for a destination.')
    print('Files are saved locally and are not posted or sent.')
    style=choose([(k,v[0]) for k,v in FORMATS.items()]+[('all','All five formats')])
    if not style:
        return
    audience=choose([
        ('public','Public share copy (omit private review states and local file counts)'),
        ('internal','Internal review copy (include self-reported submission states and local counts)'),
        ('downloads','Downloads available now (verified public results only)'),
    ])
    if not audience:
        return
    dst=export(p,list(FORMATS) if style=='all' else [style],internal=(audience=='internal'),
               downloads=(audience=='downloads'))
    print('Export complete: '+str(dst))
    if audience=='downloads':
        print('Open the destination folder for the download availability copy.')
    else:
        print('Open the destination folder for formatted status and listing text, or use the two CSV files for a spreadsheet.')
    if style in CHAT_LIMITS or style=='all':
        print('For chat exports, paste each numbered part as a separate message.')
    print('Review before sharing. Nothing was posted.')
