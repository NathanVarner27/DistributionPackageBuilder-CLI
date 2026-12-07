"""Destination-aware, local-only exports for the Distribution Center."""
from __future__ import annotations

import csv
import re
import textwrap
from urllib.parse import quote, urlsplit, urlunsplit

from .distribution_center import (
    FIELDS, LINK_FIELDS, choose, fresh, report_rows, require,
    spreadsheet_value, text_file,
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


def export(p, styles, internal=False):
    require(styles and len(styles)<=len(FORMATS) and len(set(styles))==len(styles) and all(s in FORMATS for s in styles),
            'Choose one or more supported destinations.')
    # Render up front, so length errors do not leave partially exported reports.
    content={}
    for style in styles:
        a=status_blocks(p,style,internal)
        b=metadata_blocks(p,style,internal)
        content[style]=[split_chat(a,style,'Distribution status'),split_chat(b,style,'Listing metadata')] if style in CHAT_LIMITS else [['\n\n'.join(a)],['\n\n'.join(b)]]
    dst=fresh()
    for style,parts in content.items():
        _,ext,instructions=FORMATS[style]
        out=dst/style
        out.mkdir()
        for name,chunks in zip(('Distribution-Status','Listing-Metadata'),parts):
            for i,text in enumerate(chunks,1):
                numbered=f'-{i:02d}' if len(chunks)>1 else ''
                text_file(out/(name+numbered+ext),text)
        text_file(out/'HOW-TO-USE.txt',instructions+'\n\nLocal export only. Review before sharing. Nothing has been posted.')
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
    ])
    if not audience:
        return
    dst=export(p,list(FORMATS) if style=='all' else [style],internal=(audience=='internal'))
    print('Export complete: '+str(dst))
    print('Open the destination folder for formatted status and listing text, or use the two CSV files for a spreadsheet.')
    if style in CHAT_LIMITS or style=='all':
        print('For chat exports, paste each numbered part as a separate message.')
    print('Review before sharing. Nothing was posted.')
