"""DU05BC2: review-bound documentation commits and non-force source synchronization.
No artifact publication or tag writes. ProjectShell pilot only.
"""
import difflib, hashlib, json, os, re, subprocess, sys, tempfile
from pathlib import Path
from . import safety_v6 as m, safety_v5 as p, safety_v4 as b, safety_v3 as v, safety_v2 as v2
from .distribution_safety import SafetyError
DOCS=('README.md','CHANGELOG.md','SECURITY.md')

def git(root,*args, env=None, data=None):
    e=dict(os.environ if env is None else env)
    # Refuse inherited Git overrides that could redirect repository or configuration.
    if any(k.startswith('GIT_') for k in e if k not in ('GIT_TERMINAL_PROMPT','GIT_INDEX_FILE','GIT_OPTIONAL_LOCKS')):
        raise SafetyError('Clear inherited Git environment overrides first')
    e['GIT_TERMINAL_PROMPT']='0'
    r=subprocess.run([v.resolve('git'),'-C',str(root),*args],env=e,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
    if r.returncode: raise SafetyError('Git '+args[0]+' failed (exit '+str(r.returncode)+'); inspect repository before retrying')
    return r.stdout

def txt(root,*args,**kw): return git(root,*args,**kw).decode('utf-8',errors='strict').strip()
def root_check(root):
    root=v.root_path(root)
    if Path(txt(root,'rev-parse','--show-toplevel')).resolve()!=root.resolve(): raise SafetyError('Select exact repository root')
    if os.environ.get('GIT_INDEX_FILE'): raise SafetyError('Inherited alternate index refused')
    a=v2.audit(root,True)
    if a['repository'].lower()!=m.REPO.lower() or a.get('remote_default')!='refs/heads/main' or a['dirty'] or not a.get('head_matches_remote') or txt(root,'symbolic-ref','--short','HEAD')!='main': raise SafetyError('Clean synchronized ProjectShell main required')
    urls=txt(root,'remote','get-url','--push','--all','origin').splitlines()
    if len(urls)!=1 or not re.fullmatch(r'(?:https://github\.com/|git@github\.com:)NathanVarner27/ProjectShell(?:\.git)?',urls[0],re.I): raise SafetyError('Unexpected push destination')
    return root,a['head']

def proposal(root, replacements, message):
    root,head=root_check(root)
    if not replacements or not set(replacements)<=set(DOCS): raise SafetyError('Select supported documentation')
    message=m.text(message,200)
    if not message.strip() or '\n' in message or '\r' in message: raise SafetyError('Single-line commit message required')
    changes={}
    for name,content in replacements.items():
        old=b.raw(root,'show',head+':'+name).decode('utf-8-sig')
        new=m.text(content,50000).replace('\r\n','\n').replace('\r','\n')
        if not new.endswith('\n'): new+='\n'
        if new==old: continue
        changes[name]={'content':new,'before_sha256':hashlib.sha256(old.encode()).hexdigest(),'after_sha256':hashlib.sha256(new.encode()).hexdigest(),'diff':''.join(difflib.unified_diff(old.splitlines(True),new.splitlines(True),fromfile=name,tofile=name+' proposed'))}
    if not changes: raise SafetyError('No documentation changes')
    return {'head':head,'message':message,'changes':changes}

def branch_name(head): return 'dbp-docs-'+head[:10]+'-'+os.urandom(4).hex()

def commit(root,plan,approval):
    if approval!='COMMIT REVIEWED DOCUMENTATION': raise SafetyError('Explicit commit approval required')
    root,head=root_check(root)
    if head!=plan['head'] or proposal(root,{n:x['content'] for n,x in plan['changes'].items()},plan['message'])!=plan: raise SafetyError('Plan changed')
    # An alternate index makes the source working tree and real index untouched.
    with tempfile.TemporaryDirectory(prefix='dbp-doc-review-') as td:
        tmp=Path(td); stage=tmp/'source'; b.extract(root,head,stage)
        for name,x in plan['changes'].items(): (stage/name).write_bytes(x['content'].encode('utf-8'))
        before=v.inventory(stage); local=v.local_scan(stage); scans=v.scanners(stage)
        if local['findings'] or any(scans['tools'].get(n,{}).get('exit')!=0 for n in ('gitleaks','trivy','syft','MpCmdRun')) or v.inventory(stage)!=before: raise SafetyError('Source scans failed or source changed; no commit')
        if root_check(root)[1]!=head: raise SafetyError('Source changed during scanning')
        env=dict(os.environ); env['GIT_INDEX_FILE']=str(tmp/'index')
        git(root,'read-tree',head,env=env)
        for name in plan['changes']:
            data=(stage/name).read_bytes(); sha=git(root,'hash-object','-w','--stdin',data=data).decode('ascii').strip()
            mode=txt(root,'ls-tree',head,'--',name).split()[0]
            if mode not in ('100644','100755'): raise SafetyError('Unexpected file mode')
            git(root,'update-index','--cacheinfo',mode+','+sha+','+name,env=env)
        tree=txt(root,'write-tree',env=env)
        if root_check(root)[1]!=head: raise SafetyError('Source changed before commit')
        new=git(root,'-c','i18n.commitEncoding=UTF-8','commit-tree',tree,'-p',head,data=(plan['message']+'\n').encode('utf-8')).decode('ascii').strip()
        names=set(txt(root,'diff-tree','--no-commit-id','--name-only','-r',head,new).splitlines())
        if names!=set(plan['changes']): raise SafetyError('Unexpected commit contents; branch not created')
        for name,x in plan['changes'].items():
            if b.raw(root,'show',new+':'+name)!=x['content'].encode('utf-8'): raise SafetyError('Commit content mismatch')
        branch=branch_name(head); git(root,'update-ref','refs/heads/'+branch,new,'0'*len(new))
        receipt={'repository':m.REPO,'base':head,'commit':new,'branch':branch,'files':sorted(names),'source_scans':scans,'release_ready':False,'existing_distributions_stale_for_new_commit':True,'remote_mutations':False}
        receipt['record']=v.save('du05bc2-doc-commit',receipt)
        return receipt

def push_preview(root,branch):
    root,head=root_check(root)
    if not re.fullmatch(r'dbp-docs-[0-9a-f]{10}-[0-9a-f]{8}',branch): raise SafetyError('Select DBP documentation branch')
    ref='refs/heads/'+branch; sha=txt(root,'rev-parse','--verify',ref)
    if txt(root,'rev-list','--parents','-n','1',sha).split()!=[sha,head]: raise SafetyError('Expected single commit based on current main')
    names=txt(root,'diff-tree','--no-commit-id','--name-only','-r',head,sha).splitlines()
    if not names or not set(names)<=set(DOCS): raise SafetyError('Unexpected source changes')
    return {'branch':branch,'base':head,'commit':sha,'files':names,'diff':txt(root,'diff','--no-ext-diff','--no-textconv',head,sha,'--',*names),'workflow_paths':[x for x in v.tracked_tree(root,head) if x.startswith('.github/workflows/')],'destination':'new review branch only; main unchanged'}

def push(root,plan,approval):
    if approval!='PUSH REVIEW BRANCH': raise SafetyError('Explicit push approval required')
    root=v.root_path(root); current=push_preview(root,plan['branch'])
    if current!=plan: raise SafetyError('Source or plan changed')
    ref='refs/heads/'+plan['branch']
    if txt(root,'ls-remote','origin',ref): raise SafetyError('Remote branch already exists; inspect before retrying')
    with tempfile.TemporaryDirectory(prefix='dbp-push-review-') as td:
        stage=Path(td)/'source'; before=b.extract(root,plan['commit'],stage)
        local=v.local_scan(stage); scans=v.scanners(stage)
        if local['findings'] or any(scans['tools'].get(n,{}).get('exit')!=0 for n in ('gitleaks','trivy','syft','MpCmdRun')) or v.inventory(stage)!=before: raise SafetyError('Source scans failed; push withheld')
        if push_preview(root,plan['branch'])!=plan or txt(root,'ls-remote','origin',ref): raise SafetyError('Remote or source changed')
        rec={'repository':m.REPO,'commit':plan['commit'],'branch':plan['branch'],'status':'attempting','release_ready':False}; v.save('du05bc2-push',rec)
        git(root,'push','--no-follow-tags','--no-mirror','origin',plan['commit']+':'+ref)
        actual=txt(root,'ls-remote','origin',ref).split()
        if actual!=[plan['commit'],ref]: raise SafetyError('Remote branch verification mismatch; inspect before retry')
        rec['status']='verified'; rec['record']=v.save('du05bc2-push',rec); return rec

def inspect_tags(root):
    root,head=root_check(root)
    return {'head':head,'local_tags':txt(root,'tag','--list','v1.2.0'),'remote_tags':txt(root,'ls-remote','--tags','origin','refs/tags/v1.2.0','refs/tags/v1.2.0^{}'),'note':'Read-only; tag creation and main merge remain gated.'}

def menu():
    while True:
        print('\nDBP DU05-B/C2 — Reviewed source management | artifact publication locked\n1. Metadata / draft release management\n2. Review and commit selected documentation (local review branch)\n3. Review and push local documentation branch\n4. Inspect version tag (read-only)\n5. Existing distribution preparation\n6. Future distribution destinations\n7. Verify existing draft text (read-only)\n0. Return')
        n=input('Number: ').strip()
        if n=='0': return
        try:
            if n=='1': m.menu(); continue
            if n=='5': p.menu(); continue
            if n=='6': print('\n'.join('Planned — '+x for x in p.FUTURE)); continue
            if n not in ('2','3','4','7'): continue
            root=input('Repository folder: ').strip().strip('"')
            if n=='7':
                m.context(root); d=m.draft(input('Draft tag: ').strip()); title=input('Expected title: '); notes=m.notes_file(input('Absolute notes file: ').strip().strip('"')); print(json.dumps({'title_matches':d['name']==title,'notes_match':m.normalized_body(d['body'])==m.normalized_body(notes),'still_draft':d['isDraft'],'assets':len(d['assets'])},indent=2)); continue
            if n=='4': print(json.dumps(inspect_tags(root),indent=2)); continue
            if n=='2':
                selected=input('Documentation numbers (1 README, 2 CHANGELOG, 3 SECURITY; comma-separated): ').split(',')
                if any(x.strip() not in ('1','2','3') for x in selected): raise SafetyError('Invalid documentation selection')
                replacements={}
                for i in sorted(set(int(x) for x in selected)):
                    name=DOCS[i-1]; replacements[name]=m.read_notes((Path(root)/name).read_text(encoding='utf-8-sig'))
                plan=proposal(root,replacements,input('Commit message: ')); print('\n'.join(x['diff'] for x in plan['changes'].values())); print('Local review branch only. New source revision invalidates reuse for that revision; current build adapter remains pinned.')
                print(json.dumps(commit(root,plan,input('Type COMMIT REVIEWED DOCUMENTATION: ').strip()),indent=2))
            if n=='3':
                plan=push_preview(root,input('Local DBP review branch: ').strip()); print(json.dumps(plan,indent=2,ensure_ascii=False)); print('Remote branch push may trigger existing repository workflows. Review their triggers before approving. No main merge or tag.')
                print(json.dumps(push(root,plan,input('Type PUSH REVIEW BRANCH: ').strip()),indent=2))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e: print('Blocked:',e)
