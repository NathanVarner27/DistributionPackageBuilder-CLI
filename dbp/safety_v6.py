"""DU05-B/C first slice: review-bound metadata updates; publishing stays locked."""
import json,re,subprocess,difflib,tempfile,os
from pathlib import Path
from . import safety_v5 as p, safety_v3 as v, safety_v2 as v2
from .distribution_safety import SafetyError
REPO=p.b.REPO
STEPS={1:'Repository description / topics',2:'Existing draft release title / notes',3:'Documentation proposal (read-only diff)'}

def gh(args):
    env=dict(os.environ); env['GH_HOST']='github.com'; env['GH_PROMPT_DISABLED']='1'; env.pop('GH_REPO',None); env.pop('GH_FORCE_TTY',None); env['GH_PAGER']='cat'; env['NO_COLOR']='1'
    r=v.run('gh',args,timeout=90,env=env)
    if r.returncode: raise SafetyError('GitHub operation failed: '+args[0]+'; inspect remote state before retrying')
    return r.stdout.decode('utf-8', errors='strict')

def context(repo):
    if not Path(repo).is_absolute(): raise SafetyError('Absolute repository path required')
    a=v2.audit(v.root_path(repo),True)
    if a['repository'].lower()!=REPO.lower() or a['dirty'] or not a.get('head_matches_remote'): raise SafetyError('Clean synchronized ProjectShell repository required')
    return a['head']

def snapshot():
    d=json.loads(gh(['repo','view',REPO,'--json','nameWithOwner,description,repositoryTopics']))
    if d['nameWithOwner'].lower()!=REPO.lower(): raise SafetyError('Wrong repository')
    return {'description':d.get('description') or '', 'topics':sorted(x['name'] for x in d['repositoryTopics'])}

def draft(tag):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,100}',tag): raise SafetyError('Invalid tag')
    d=json.loads(gh(['release','view',tag,'--repo',REPO,'--json','tagName,name,body,isDraft,assets,url']))
    if d['tagName']!=tag or d['isDraft'] is not True: raise SafetyError('Only existing drafts may be edited')
    return d

def topics(value):
    a=sorted(set(x.strip() for x in value.split(',') if x.strip()))
    if len(a)>20 or any(not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,49}',x) for x in a): raise SafetyError('Invalid GitHub topics')
    return a

def text(value,limit):
    p.clean_text(value)
    if len(value)>limit or any(ord(c)<32 and c not in '\n\t' for c in value): raise SafetyError('Invalid metadata text')
    return value

def normalized_body(value):
    return value.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")

def apply(repo,plan,approval):
    if approval!='APPLY PROJECTSHELL METADATA': raise SafetyError('Explicit approval required')
    if context(repo)!=plan['head']: raise SafetyError('Source changed since review')
    # Validate every selected operation before any write.
    if 'metadata' in plan:
        before,after=plan['metadata']; text(after['description'],350)
        if topics(','.join(after['topics']))!=after['topics'] or snapshot()!=before: raise SafetyError('Metadata changed or invalid')
    if 'draft' in plan:
        before_d,after_d=plan['draft']; text(after_d['name'],200); text(after_d['body'],50000)
        if draft(before_d['tagName'])!=before_d: raise SafetyError('Draft changed since review')
    receipt={'repository':REPO,'head':plan['head'],'operations':[],'release_ready':False,'publication':False}
    for key in ('metadata','draft'):
        if key not in plan: continue
        old,new=plan[key]
        if key=='metadata':
            if snapshot()!=old: raise SafetyError('Metadata changed before execution')
            args=['repo','edit',REPO,'--description='+new['description']]
            for t in sorted(set(new['topics'])-set(old['topics'])): args+=['--add-topic',t]
            for t in sorted(set(old['topics'])-set(new['topics'])): args+=['--remove-topic',t]
        else:
            if draft(old['tagName'])!=old: raise SafetyError('Draft changed before execution')
            args=['release','edit',old['tagName'],'--repo',REPO,'--title='+new['name']]
        receipt['operations'].append({'kind':key,'status':'attempting'}); v.save('du05bc-metadata',receipt)
        if key=='draft':
            with tempfile.TemporaryDirectory(prefix='dbp-notes-') as td:
                notes=Path(td)/'notes.md'; notes.write_bytes(new['body'].encode('utf-8'))
                gh(args+['--notes-file',str(notes)])
        else: gh(args)
        actual=snapshot() if key=='metadata' else draft(old['tagName'])
        if key=='metadata':
            mismatches=[k for k in ('description','topics') if actual[k]!=new[k]]
        else:
            mismatches=[]
            if actual['name']!=new['name']: mismatches.append('title')
            if normalized_body(actual['body'])!=normalized_body(new['body']): mismatches.append('body')
            # Download counters can change without asset replacement.
            def asset_identity(rows):
                return sorted((str(a.get('id')),str(a.get('name')),str(a.get('digest')),str(a.get('size'))) for a in rows)
            if asset_identity(actual['assets'])!=asset_identity(old['assets']): mismatches.append('assets')
        if mismatches:
            receipt['operations'][-1].update(status='verification_mismatch',fields=mismatches)
            checkpoint=v.save('du05bc-metadata',receipt)
            raise SafetyError('Remote verification mismatch: '+', '.join(mismatches)+'; inspect before retry; receipt '+checkpoint)
        receipt['operations'][-1]['status']='verified'; receipt['checkpoint']=v.save('du05bc-metadata',receipt)
    return receipt

def docdiff(repo,name,proposed):
    if name not in ('README.md','CHANGELOG.md','SECURITY.md'): raise SafetyError('Unsupported documentation file')
    source=p.regular(Path(repo)/name); candidate=p.regular(proposed)
    if max(source.stat().st_size,candidate.stat().st_size)>100000: raise SafetyError('Document too large')
    old=source.read_text(encoding='utf-8-sig'); new=text(candidate.read_text(encoding='utf-8-sig'),50000)
    return ''.join(difflib.unified_diff(old.splitlines(True),new.splitlines(True),fromfile=name,tofile=name+' proposed'))

def notes_file(path):
    f=p.regular(path)
    if f.stat().st_size>200000: raise SafetyError('Notes file too large')
    return f.read_text(encoding='utf-8-sig')

def read_notes(previous):
    mode=input('Notes: 1 Keep, 2 Import UTF-8 file, 3 Direct multiline input: ').strip()
    if mode in ('','1'): return previous
    if mode=='2': return notes_file(input('Absolute notes file path: ').strip().strip('"'))
    if mode=='3':
        print('Enter notes; finish with a line containing only END NOTES.')
        lines=[]
        while True:
            line=input()
            if line=='END NOTES': break
            lines.append(line)
            if sum(map(len,lines))+len(lines)>50000: raise SafetyError('Notes exceed limit')
        return '\n'.join(lines)+'\n'
    raise SafetyError('Invalid notes input mode')

def menu():
    while True:
        print('\nDBP DU05-B/C1 — Repository metadata management | artifact publication locked\n1. Review / edit repository description and topics\n2. Review / edit existing draft release text\n3. Combined metadata and draft edit\n4. Preview documentation diff\n5. Existing distribution preparation\n6. Future distribution destinations\n0. Return')
        n=input('Number: ').strip()
        if n=='0': return
        try:
            if n=='5': p.menu(); continue
            if n=='6': print('\n'.join('Planned — '+x for x in p.FUTURE)); continue
            if n not in ('1','2','3','4'): continue
            repo=input('Repository folder: ').strip().strip('"'); head=context(repo)
            if n=='4': print(docdiff(repo,input('Documentation filename: ').strip(),input('Proposed file absolute path: ').strip().strip('"'))); print('Preview only; no source changes.'); continue
            plan={'head':head}
            if n in ('1','3'):
                old=snapshot(); print(json.dumps(old,indent=2)); desc=input('New description (blank keeps existing): '); ts=input('New comma-separated topics (blank keeps existing): ')
                plan['metadata']=[old,{'description':text(desc or old['description'],350),'topics':topics(ts) if ts else old['topics']}]
            if n in ('2','3'):
                print(gh(['release','list','--repo',REPO,'--limit','30'])); old=draft(input('Existing draft tag: ').strip()); print(json.dumps(old,indent=2)); title=input('New title (blank keeps existing): '); body=read_notes(old['body']); plan['draft']=[old,{'name':text(title or old['name'],200),'body':text(body.replace('\r\n','\n').replace('\r','\n'),50000)}]
            print(json.dumps(plan,indent=2)); print('Only repository metadata and existing draft text will change. No tags, assets, source or publication changes.')
            print(json.dumps(apply(repo,plan,input('Type APPLY PROJECTSHELL METADATA (blank cancels): ').strip()),indent=2))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e: print('Blocked:',e)
