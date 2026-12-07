"""INT9R1: narrowly scoped ProjectShell draft identity recovery.

Recovery verifies the existing approved notes journal and the full historical
artifact/backup/promotion/cleanup chain. Only an explicit new approval can
repair tag and target metadata; no Git tag creation or public release action.
"""
import re
from . import safety_v28 as notes, safety_v26 as pub
from .distribution_safety import SafetyError, digest
p=pub.p
v=pub.v
DRAFT_ID=457723590
ACCEPTANCE_ID=457932800
PLACEHOLDER='untagged-2c9ed4e94f12ea1c211d'
APPROVAL='REPAIR REVIEWED PROJECTSHELL DRAFT IDENTITY'
RECOVERY=(DRAFT_ID,PLACEHOLDER)


def exact_draft(rid):
    if type(rid) is not int or rid<=0: raise SafetyError('Invalid release ID')
    raw=p.native.life.api('releases/'+str(rid))
    if raw.get('id')!=rid or raw.get('draft') is not True or type(raw.get('prerelease')) is not bool:
        raise SafetyError('Exact release is not the expected unpublished draft')
    title=raw['name']; body=raw['body']; tag=raw['tag_name']; target=raw['target_commitish']
    for value in (title,body,tag,target): p.paths.clean_text(value)
    if not isinstance(tag,str) or not tag or not isinstance(target,str) or not target or len(target)>200:
        raise SafetyError('Invalid draft tag or target')
    assets=[]
    for a in raw['assets']:
        item={k:a[k] for k in ('id','name','size','digest')}
        if type(item['id']) is not int or item['id']<=0 or type(item['size']) is not int or not 0<item['size']<=p.ci.MAX or not re.fullmatch(r'sha256:[0-9a-f]{64}',item['digest'] or '') or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,150}',item['name']):
            raise SafetyError('Invalid exact-ID asset metadata')
        assets.append(item)
    if len(assets)!=3 or len({a['id'] for a in assets})!=3 or len({a['name'].lower() for a in assets})!=3:
        raise SafetyError('Exact three-asset draft inventory required')
    return {'id':rid,'draft':True,'tag':tag,'target':target,'title':title,
            'prerelease':raw['prerelease'],'notes_sha256':notes.sha_text(body),
            'assets':sorted(assets,key=lambda a:a['name'])}


def check_draft(observed,plan):
    expected=[{'id':x['id'],'name':n,'size':x['size'],'digest':'sha256:'+x['sha256']} for n,x in plan['assets'].items()]
    if observed['id']!=plan['draft_id'] or observed['draft'] is not True or observed['title']!=plan['title'] or observed['notes_sha256']!=plan['notes_sha256'] or observed['assets']!=sorted(expected,key=lambda a:a['name']):
        raise SafetyError('Exact-ID draft differs from verified publication plan')


def patch_draft(observed,tag,target,body):
    # Explicit typed draft flag. Re-send only approved/preserved metadata.
    if observed['draft'] is not True or type(observed['prerelease']) is not bool: raise SafetyError('Draft-only operation required')
    pub.stage.meta.gh(['api','repos/'+pub.repo+'/releases/'+str(observed['id']),
        '--method','PATCH','-F','draft=true','-F','prerelease='+str(observed['prerelease']).lower(),
        '-f','tag_name='+tag,'-f','target_commitish='+target,'-f','name='+observed['title'],'-f','body='+body])


def acceptance_snapshot(backup):
    b=p.receipts.receipt(backup,'du05int6r1-draft-backup')
    snapshot=p.paths.readjson(p.paths.regular(v.root_path(b['folder'])/'draft-inventory.json'))
    old=snapshot['drafts']['dbp-v1.2.0-acceptance-01']
    other=exact_draft(ACCEPTANCE_ID)
    if old['id']!=ACCEPTANCE_ID or other['tag']!='dbp-v1.2.0-acceptance-01' or other['title']!=old['title'] or other['notes_sha256']!=notes.sha_text(old['body']) or other['assets']!=sorted(old['assets'],key=lambda a:a['name']):
        raise SafetyError('Separate acceptance draft changed')
    return other


def repair_plan(root,args):
    current=notes.notes_plan(root,args,recovery=RECOVERY)
    old_hash,journal=notes.matching_journal(current)
    plan=current['publication_plan']
    if plan['draft_id']!=DRAFT_ID or plan['source_sha']!=notes.REVIEWED_SOURCE or plan['repository']!=pub.repo or plan['tag_target'] is not None:
        raise SafetyError('Recovery requires exact reviewed pilot and absent version tag')
    observed=exact_draft(DRAFT_ID)
    check_draft(observed,plan)
    if observed['tag'] not in (PLACEHOLDER,pub.tag) or observed['target'] not in (notes.STALE_SOURCE,notes.REVIEWED_SOURCE):
        raise SafetyError('Unexpected draft tag or target; manual review required')
    desired=dict(observed,tag=pub.tag,target=notes.REVIEWED_SOURCE)
    other=acceptance_snapshot(args[1])
    return {'repository':pub.repo,'source_sha':notes.REVIEWED_SOURCE,'observed':observed,'desired':desired,
            'acceptance_draft':other,'old_plan_sha256':old_hash,'new_plan_sha256':pub.fingerprint(plan),
            'notes_approval_journal_sha256':digest(journal),'repair_required':observed!=desired,
            'canonical_readback_verified':plan['canonical_readback_verified'],'version_tag_exists':False,
            'draft_only':True,'public_mutations':False,'release_ready':False}


def recover(root,args):
    reviewed=repair_plan(root,args)
    if reviewed['repair_required']:
        # Never claim reconciliation on a placeholder or stale target.
        return dict(reviewed,status='Notes and assets verified; draft identity repair required (option 10)',metadata_reconciled=False)
    result=notes.reconcile_notes(root,args)
    if exact_draft(DRAFT_ID)!=reviewed['desired'] or acceptance_snapshot(args[1])!=reviewed['acceptance_draft'] or pub.tag_target(root) is not None:
        raise SafetyError('Draft or version tag changed during reconciliation')
    result.update(metadata_reconciled=True,draft_tag=pub.tag,draft_target=notes.REVIEWED_SOURCE,version_tag_exists=False)
    result['identity_record']=v.save('du05int9r1-identity-verified',result)
    return result


def repair(root,args,reviewed,approval):
    if approval!=APPROVAL: raise SafetyError('Explicit draft identity repair approval required')
    if repair_plan(root,args)!=reviewed: raise SafetyError('Draft repair plan changed; inspect again')
    if not reviewed['repair_required']: return recover(root,args)
    before=reviewed['observed']; after=reviewed['desired']
    journal=v.save('du05int9r1-identity-approved',{'plan':reviewed,'approval':APPROVAL,'status':'approved-before-draft-repair'})
    # Check the exact body against the original approved transition, not copied console text.
    current=notes.notes_plan(root,args,recovery=RECOVERY)
    notes.matching_journal(current)
    if pub.fingerprint(current['publication_plan'])!=reviewed['new_plan_sha256'] or notes.sha_text(current['proposed_notes'])!=before['notes_sha256']:
        raise SafetyError('Approved metadata changed before repair')
    if exact_draft(DRAFT_ID)!=before or acceptance_snapshot(args[1])!=reviewed['acceptance_draft'] or pub.tag_target(root) is not None:
        raise SafetyError('Draft or version tag changed before repair')
    patch_draft(before,after['tag'],after['target'],current['proposed_notes'])
    # Do not trust the PATCH response as proof: independent exact-ID GET.
    actual=exact_draft(DRAFT_ID)
    if actual!=after or acceptance_snapshot(args[1])!=reviewed['acceptance_draft'] or pub.tag_target(root) is not None:
        raise SafetyError('Draft repair readback mismatch; use read-only option 3, never repeat PATCH blindly')
    result=recover(root,args)
    if result.get('metadata_reconciled') is not True: raise SafetyError('Draft reconciliation incomplete')
    result.update(repair_approval_sha256=digest(journal),draft_metadata_repaired=True)
    result['repair_record']=v.save('du05int9r1-identity-repaired',result)
    return result
