"""INT9: draft-only metadata reconciliation and evidence-bound preparation.
No public destination is unlocked by this module. Local receipts are evidence,
not cryptographically authenticated independent approvals.
"""
import hashlib, json, re, subprocess, tempfile
from pathlib import Path
from . import safety_v27 as prior, safety_v26 as pub, safety_v3 as v
from .distribution_safety import SafetyError, digest
from .core import GPBError
p=pub.p
REVIEWED_SOURCE='6e3e296153019a5a1e55231275259e00451b68d4'
STALE_SOURCE='baa9829900737bf453ee5691638f0bf9b8d581cc'
APPROVAL='APPLY REVIEWED PROJECTSHELL RELEASE NOTES'
PREFIX='du05int9-notes-approved'


def sha_text(s):
    if not isinstance(s,str): raise SafetyError('Metadata must be text')
    return hashlib.sha256(s.encode('utf-8')).hexdigest()


def desired_notes(original,source_sha):
    """Preserve existing content and amend only verified pilot facts."""
    if source_sha!=REVIEWED_SOURCE: raise SafetyError('This notes proposal is for the reviewed ProjectShell pilot only')
    body=p.paths.clean_text(original).replace('\r\n','\n').replace('\r','\n')
    old='Built from main commit '+STALE_SOURCE+'.'
    if body.count(old)!=1 or body.count('## Downloads')!=1 or body.count('## Important release limitations')!=1:
        raise SafetyError('Expected original notes structure changed; do not guess at metadata')
    body=body.replace(old,'Built from main commit '+source_sha+'.')
    extra=("- Native unattended installation using `--silent` and `--silent-with-progress`.\n"
           "- Per-user uninstall registration and managed installation file verification.\n"
           "- Reinstallation and uninstallation preserve existing project profiles and unrelated files.\n\n")
    body=body.replace('## Downloads',extra+'## Downloads')
    ci=('Native Windows CI also passed companion and standalone installer argument validation, silent installation, silent-with-progress reinstallation, and registered uninstallation with managed-file and profile-preservation checks.\n\n')
    body=body.replace('## Important release limitations',ci+'## Important release limitations')
    return p.paths.clean_text(body)


def asset_identity(row):
    assets=row['assets']; names=[x['name'] for x in assets]
    if len(assets)!=3 or set(names)!=set(pub.stage.FILES): raise SafetyError('Exact cleaned canonical asset inventory required')
    if len({x['id'] for x in assets})!=3: raise SafetyError('Duplicate asset ID')
    return sorted(assets,key=lambda x:x['name'])


def binding(r,original,current,assembly,backup):
    if r['repository']!=pub.repo or original['id']!=current['id'] or original['title']!=current['title']:
        raise SafetyError('Original draft identity changed')
    body=desired_notes(original['body'],r['source_sha'])
    return {'repository':r['repository'],'source_sha':r['source_sha'],'draft_id':original['id'],'tag':pub.tag,
            'title_sha256':sha_text(original['title']),'before_notes_sha256':sha_text(original['body']),
            'after_notes_sha256':sha_text(body),'assets':asset_identity(current),
            'assembly_sha256':digest(p.paths.regular(assembly)),'backup_receipt_sha256':digest(p.paths.regular(backup))}


def authorized_metadata(r,original,current,assembly,backup):
    """Called only for a body change; never accepts changed title, ID or assets.
    The original snapshot remains untouched. Journal supports interrupted PATCH
    recovery, but subsequent callers still verify source, assets and cleanup.
    """
    expected=binding(r,original,current,assembly,backup)
    if current['body']!=desired_notes(original['body'],r['source_sha']): return False
    for f in v.state().glob(PREFIX+'-*.json'):
        try:
            rec=p.receipts.receipt(f,PREFIX)
            if rec.get('approval')==APPROVAL and rec.get('transition')==expected and rec.get('public_mutations') is False:
                return True
        except (SafetyError,OSError,ValueError,KeyError,TypeError): continue
    return False


def notes_plan(root,args,*,recovery=None):
    current_plan=pub.preview(root,*args,recovery=recovery) if recovery is not None else pub.preview(root,*args)
    r,_,original,current=pub.stage.context(root,args[0],args[1],recovery=recovery) if recovery is not None else pub.stage.context(root,args[0],args[1])
    change=binding(r,original,current,args[0],args[1])
    body=desired_notes(original['body'],r['source_sha'])
    if current['body'] not in (original['body'],body): raise SafetyError('Unrecognized draft metadata')
    if current_plan['notes_sha256']!=sha_text(current['body']): raise SafetyError('Notes changed during planning')
    for row in change['assets']:
        expected=current_plan['assets'][row['name']]
        if expected!={'id':row['id'],'sha256':row['digest'].removeprefix('sha256:'),'size':row['size']}: raise SafetyError('Canonical inventory changed during planning')
    return {'transition':change,'publication_plan':current_plan,'proposed_notes':body,'already_applied':current['body']==body}


def apply_notes(root,args,reviewed,approval):
    if approval!=APPROVAL: raise SafetyError('Explicit notes approval required')
    if notes_plan(root,args)!=reviewed: raise SafetyError('Notes plan changed; review again')
    if reviewed['already_applied']: return reconcile_notes(root,args)
    before=reviewed['publication_plan']; transition=reviewed['transition']
    from . import safety_v29 as repair
    observed=repair.exact_draft(before['draft_id'])
    repair.check_draft(observed,before)
    if observed['tag']!=pub.tag: raise SafetyError('Draft tag requires reviewed repair before notes update')
    journal={'transition':transition,'approval':APPROVAL,'before_plan_sha256':pub.fingerprint(before),'public_mutations':False,'status':'approved-before-draft-metadata-edit'}
    checkpoint=v.save(PREFIX,journal)
    if notes_plan(root,args)!=reviewed: raise SafetyError('Draft or source changed before metadata edit')
    if repair.exact_draft(before['draft_id'])!=observed: raise SafetyError('Draft changed before metadata edit')
    # Explicitly preserve tag, target, draft flag, title and prerelease; only body changes.
    repair.patch_draft(observed,observed['tag'],observed['target'],reviewed['proposed_notes'])
    after=repair.exact_draft(before['draft_id'])
    if after!=dict(observed,notes_sha256=transition['after_notes_sha256']):
        raise SafetyError('Draft metadata readback mismatch; inspect and reconcile without repeating PATCH')
    return reconcile_notes(root,args,checkpoint)


def matching_journal(current,checkpoint=None):
    if not current['already_applied']: raise SafetyError('Reviewed notes not present; no write attempted')
    transition=current['transition']; after=current['publication_plan']
    # Reconstruct the exact old publication plan; all non-notes fields must match.
    before=dict(after,notes_sha256=transition['before_notes_sha256'])
    old_hash=pub.fingerprint(before)
    journals=[Path(checkpoint)] if checkpoint else list(v.state().glob(PREFIX+'-*.json'))
    matches=[]
    for f in journals:
        try:
            j=p.receipts.receipt(f,PREFIX)
            if j.get('transition')==transition and j.get('approval')==APPROVAL and j.get('before_plan_sha256')==old_hash and j.get('public_mutations') is False: matches.append(f)
        except (SafetyError,OSError,ValueError,KeyError,TypeError): continue
    if not matches: raise SafetyError('No matching prior approval journal; inspect manually')
    return old_hash,matches[0]


def reconcile_notes(root,args,checkpoint=None):
    current=notes_plan(root,args)
    old_hash,journal=matching_journal(current,checkpoint)
    transition=current['transition']; after=current['publication_plan']
    result={'repository':pub.repo,'source_sha':after['source_sha'],'draft_id':after['draft_id'],'before_plan_sha256':old_hash,'after_plan_sha256':pub.fingerprint(after),'transition':transition,'approval_journal_sha256':digest(journal),'assets_verified':after['canonical_readback_verified'],'draft_only':True,'notes_reviewed':False,'formal_accepted':0,'public_mutations':False,'release_ready':False}
    result['record']=v.save('du05int9-notes-reconciled',result);return result


def regression_evidence(path):
    r=p.receipts.receipt(path,'du05int8r1-regression')
    log=p.paths.regular(r['log'])
    if log.parent.resolve()!=v.state().resolve() or not log.name.startswith('du05int8r1-full-regression-') or digest(log)!=r['log_sha256']: raise SafetyError('Regression diagnostic integrity mismatch')
    if r.get('passed') is not True or r.get('exit')!=0 or r.get('tests',0)<413 or any(r.get(x)!=0 for x in ('errors','failures','unexpected_successes','expected_failures')): raise SafetyError('Regression receipt is not a full pass')
    if r['successful_tests']+r['skipped']!=r['tests']: raise SafetyError('Regression totals inconsistent')
    return {k:r[k] for k in ('tests','successful_tests','skipped','log_sha256','scope')}


def evidence_report(root,args,consolidated,regression):
    plan=pub.preview(root,*args); old=p.receipts.receipt(consolidated,'du05int8-consolidated'); tests=regression_evidence(regression)
    if old.get('repository')!=plan['repository'] or old.get('source_sha')!=plan['source_sha']: raise SafetyError('Consolidated evidence source mismatch')
    current_hash=pub.fingerprint(plan)
    if old.get('plan_sha256')!=current_hash:
        # Metadata-only transition can preserve the artifact evidence, not the old notes approval.
        reconciled=reconcile_notes(root,args)
        if old.get('plan_sha256')!=reconciled['before_plan_sha256'] or current_hash!=reconciled['after_plan_sha256']: raise SafetyError('Evidence belongs to a different plan')
    checks=old['checks']
    source=checks['exact_source_and_fresh_scan']['evidence']; binary=checks['expanded_zip_and_native_binary_scan']['evidence']
    if not checks['exact_source_and_fresh_scan']['completed'] or not checks['expanded_zip_and_native_binary_scan']['completed'] or not p.scan_ok(source['scanners']) or not p.scan_ok(binary['scanners']): raise SafetyError('Mandatory scanner execution evidence incomplete')
    if binary['binary_hashes'].get(p.ci.EXE)!=plan['assets'][p.ci.EXE]['sha256'] or binary['archive']['sha256']!=plan['assets'][p.ci.ZIP]['sha256'] or binary['zip_source_equivalence'] is not True or set(binary['pe_exit'])!={p.ci.EXE,'Install-ProjectShell.exe'} or any(x!=0 for x in binary['pe_exit'].values()): raise SafetyError('Binary evidence not bound to current distribution')
    result={'repository':plan['repository'],'source_sha':plan['source_sha'],'plan_sha256':current_hash,'prior_regression':tests,'source_files':source['files'],'source_findings':source['local_findings'],'binary_findings':binary['local_findings'],'scanner_exit_evidence':True,'controls':{
        'S01':'Exact canonical inventory and readback verified','S02':'Current synchronized source reverified','S03':'Reviewed ProjectShell source lifecycle demonstrated; generic workflow pending','S04':'Scanner execution recorded; freshness and coverage not certified','S05':'Exact source and artifact identity reverified','S06':'Exact source staging recorded; receipt review required','S07':'ZIP and EXE attestation reverified; other formats separately scoped','S08':'Archive/source equivalence and PE checks recorded; independent binary review pending','S09':'Legacy remote locks preserved; new shared execution gate incomplete','S10':'Prior full regression pass recorded; live publication acceptance pending','S11':'Catalogue live missing-dependency handling incomplete','S12':'Local receipt privacy and history acceptance incomplete','S13':'Shared destination integration incomplete'},'formal_accepted':0,'release_ready':False,'public_mutations':False}
    result['record']=v.save('du05int9-evidence-index',result);return result


def generic_preview(root,repository,version,workflow,paths,approval):
    """Generic exact-source attestation preparation; never a distribution approval."""
    if approval!='REVIEW ATTESTED DISTRIBUTION': raise SafetyError('Explicit read-only review approval required')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repository) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,79}',version) or not re.fullmatch(r'[A-Za-z0-9_.-]+\.ya?ml',workflow): raise SafetyError('Invalid repository, version or workflow')
    if not 1<=len(paths)<=20: raise SafetyError('Select one to twenty artifacts')
    root=v.root_path(root); audit=v.v2.audit(root,True)
    if audit['repository'].casefold()!=repository.casefold() or audit['dirty'] or not audit.get('head_matches_remote'): raise SafetyError('Clean synchronized approved repository required')
    rows=[]; seen=set(); total=0
    from .windows_release import _verify_x64_exe
    for path in paths:
        f=p.paths.regular(path); n=f.name
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,150}',n) or n.casefold() in seen or f.suffix.lower() not in ('.zip','.exe','.msix'): raise SafetyError('Unsafe, duplicate or unsupported artifact name')
        if f.resolve().is_relative_to(root.resolve()): raise SafetyError('Artifact must be staged outside source repository')
        seen.add(n.casefold()); size=f.stat().st_size; total+=size
        if not 0<size<=1024**3 or total>1024**3: raise SafetyError('Bounded artifact size exceeded')
        h=digest(f); att=v.verify_attestation(f,root,repository,workflow)
        if att.get('attestation_verified') is not True or att.get('source_sha')!=audit['head'] or att.get('sha256')!=h: raise SafetyError('Exact source attestation required')
        if f.suffix.lower()=='.exe': _verify_x64_exe(f); inspection={'pe_x64_header':True,'independent_binary_review_completed':False}
        else: inspection=v.inspect_archive(f)
        if digest(f)!=h or f.stat().st_size!=size: raise SafetyError('Artifact changed during review')
        rows.append({'name':n,'format':f.suffix.lower()[1:],'sha256':h,'size':size,'attestation_verified':True,'inspection':inspection})
    if v.v2.audit(root,True)!=audit: raise SafetyError('Source changed during review')
    result={'repository':audit['repository'],'source_sha':audit['head'],'version':version,'workflow':workflow,'artifacts':rows,'destination_status':[prior.destination_gate(d,{}) for d in prior.DESTINATIONS],'formal_accepted':0,'release_ready':False,'public_mutations':False}
    result['record']=v.save('du05int9-generic-preview',result);return result


def catalogue_probe(folder,approval):
    if approval!='RUN CATALOGUE PREVIEW CONTRACT': raise SafetyError('Explicit preview approval required')
    from . import catalogue_bridge
    root=catalogue_bridge._validate_root(folder); request=v.catalogue_request(['git'])
    with tempfile.TemporaryDirectory(prefix='dbp-catalogue-contract-') as t:
        inp=Path(t)/'request.json'; out=Path(t)/'receipt.json'; inp.write_text(json.dumps(request),encoding='utf8')
        r=v.run('pwsh',['-NoProfile','-NonInteractive','-File',str(root/catalogue_bridge.BRIDGE_RELATIVE_PATH),'-CatalogueRoot',str(root),'-RequestPath',str(inp),'-JsonOut',str(out)],timeout=90)
        if r.returncode or not out.is_file() or out.stat().st_size>128*1024: raise SafetyError('Catalogue contract preview unavailable')
        result=v.validate_catalogue(json.loads(out.read_text(encoding='utf-8-sig')),request)
    result.update(synthetic_request=True,actual_missing_dependency_test=False,installation_authorized=False,formal_accepted=0)
    result['record']=v.save('du05int9-catalogue-probe',result);return result


def menu():
    while True:
        print('\nDBP INT9R1 | reviewed distribution preparation | public execution locked\n1. Preview corrected ProjectShell release notes\n2. Apply reviewed notes to existing draft and reconcile evidence\n3. Recover/verify approved notes transition (read-only remote)\n4. Index existing consolidated evidence and regression receipt\n5. Generic attested distribution preview\n6. Catalogue preview contract probe (no install)\n7. Existing acceptance and lifecycle menus\n8. Review destination policies and blockers\n9. Future distribution support\n10. Recover production draft identity / target (reviewed draft-only repair)\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0':return
            if n=='7':prior.menu();continue
            if n=='8':print(json.dumps({'policies':prior.POLICIES,'destinations':[prior.destination_gate(d,{}) for d in prior.DESTINATIONS]},indent=2));continue
            if n=='9':print('\n'.join(p.paths.FUTURE));continue
            if n=='5':
                root=input('Absolute source repository folder: ').strip().strip('"'); repo=input('Expected owner/repository: ').strip(); ver=input('Version: ').strip(); wf=input('Attestation workflow filename: ').strip(); paths=[]
                while len(paths)<20:
                    f=input('Absolute artifact path (blank finishes): ').strip().strip('"')
                    if not f:break
                    paths.append(f)
                out=generic_preview(root,repo,ver,wf,paths,input('Type REVIEW ATTESTED DISTRIBUTION: ').strip())
            elif n=='6':out=catalogue_probe(input('Catalogue folder: ').strip().strip('"'),input('Type RUN CATALOGUE PREVIEW CONTRACT: ').strip())
            elif n in ('1','2','3','4','10'):
                root=p.native.profile.load_profile(); args=prior.choose_args()
                if n in ('1','2'):
                    reviewed=notes_plan(root,args); print(json.dumps({k:val for k,val in reviewed.items() if k!='proposed_notes'},indent=2));print('\nPROPOSED NOTES:\n'+reviewed['proposed_notes'])
                    if n=='1':continue
                    out=apply_notes(root,args,reviewed,input('Type '+APPROVAL+': ').strip())
                elif n=='3':
                    from . import safety_v29 as repair
                    out=repair.recover(root,args)
                elif n=='10':
                    from . import safety_v29 as repair
                    reviewed=repair.repair_plan(root,args)
                    print(json.dumps(reviewed,indent=2))
                    if reviewed['repair_required']:
                        out=repair.repair(root,args,reviewed,input('Type '+repair.APPROVAL+': ').strip())
                    else:out=repair.recover(root,args)
                else:out=evidence_report(root,args,p.choose('du05int8-consolidated','Consolidated evidence'),p.choose('du05int8r1-regression','Successful full regression receipt'))
            else:continue
            print(json.dumps(out,indent=2))
        except (GPBError,SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:print('Blocked:',e,'; do not repeat remote edits before inspection')
