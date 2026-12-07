"""INT10D2: scoped review with one explicit bulk confirmation; no publication authority."""
import json, subprocess
from . import safety_v33 as old
from .distribution_safety import SafetyError

CONTROLS=('S01','S02','S05','S06','S07')
BULK='ACCEPT ALL FIVE SCOPED CONTROLS'
SAVE='SAVE SCOPED CONTROL REVIEW'

def prepare(root):
    args=old.foundation(); plan=old.pub.preview(root,*args)
    dossier=old.reviewable(root,args,plan)
    if tuple(dossier['evidence'])!=CONTROLS:raise SafetyError('Unexpected control inventory')
    return args,plan,dossier

def commit(root,prepared,decisions):
    args,plan,dossier=prepared
    if set(decisions)!=set(CONTROLS) or any(type(x) is not bool for x in decisions.values()):raise SafetyError('Invalid decisions')
    if old.pub.preview(root,*args)!=plan or old.reviewable(root,args,plan)!=dossier:raise SafetyError('Evidence changed before saving')
    result=dict(dossier,scoped_owner_evidence_decisions=dict(decisions),scoped_evidence_accepted=sum(decisions.values()))
    old.v.root_path(old.v.state())
    result['record']=old.v.save('du05int10d-scoped-review',result)
    return result

def bulk(root,ask=input):
    prepared=prepare(root);print(json.dumps(prepared[2],indent=2),flush=True)
    print('Only this ProjectShell release; no publication or global acceptance.',flush=True)
    if ask('Type '+BULK+' (or CANCEL): ').strip()!=BULK:raise SafetyError('Review not saved')
    return commit(root,prepared,dict.fromkeys(CONTROLS,True))

def individual(root,ask=input):
    prepared=prepare(root);print(json.dumps(prepared[2],indent=2),flush=True)
    decisions={}
    for k in CONTROLS:
        while True:
            answer=ask('Review '+k+' [A/D/CANCEL]: ').strip().upper()
            if answer=='CANCEL':raise SafetyError('Review not saved')
            if answer in ('A','D'):break
            print('Invalid response; retry this control (A, D or CANCEL).',flush=True)
        decisions[k]=answer=='A'
    while True:
        answer=ask('Type '+SAVE+' (or CANCEL): ').strip()
        if answer=='CANCEL':raise SafetyError('Review not saved')
        if answer==SAVE:break
        print('Invalid confirmation; decisions retained in this session.',flush=True)
    return commit(root,prepared,decisions)

def status(root):
    args,plan,dossier=prepare(root); rows=[]
    for f,r in old.candidates('du05int10d-scoped-review'):
        if any(r.get(k)!=dossier[k] for k in ('repository','source_sha','plan_sha256','evidence')):continue
        d=r.get('scoped_owner_evidence_decisions',{})
        if not isinstance(d,dict) or set(d)!=set(CONTROLS) or any(type(x) is not bool for x in d.values()):continue
        if r.get('scoped_evidence_accepted')!=sum(d.values()) or r.get('formal_accepted')!=0 or r.get('release_ready') is not False or r.get('public_mutations') is not False:continue
        rows.append({'receipt':f.name,'decisions':d,'accepted':sum(d.values())})
    return {'repository':plan['repository'],'plan_sha256':dossier['plan_sha256'],'matching_reviews':rows,'formal_accepted':0,'release_ready':False,'public_mutations':False,'scope':'Current matching local review records only; ACL and authenticity not certified'}

def menu():
    while True:
        print('\nDBP INT10D2 | scoped review | publication locked\n1. Accept five displayed scoped controls in one confirmation\n2. Review controls individually (retry invalid input)\n3. Review matching saved decisions\n4. Previous INT10D1 lifecycle\n0. Return')
        try:
            n=input('Number: ').strip()
            if n=='0':return
            if n=='4':old.menu();continue
            if n not in ('1','2','3'):print('Invalid selection');continue
            root=old.p.native.profile.load_profile()
            out=bulk(root) if n=='1' else individual(root) if n=='2' else status(root)
            print(json.dumps(out,indent=2))
        except (EOFError,KeyboardInterrupt):print('\nReview cancelled; no publication performed');return
        except SafetyError as e:
            msg=str(e);print('Blocked: '+(msg if msg in ('Review not saved','Evidence changed before saving','Invalid decisions','Unexpected control inventory') else 'Existing evidence validation failed')+'; no publication performed')
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):print('Blocked: unreadable evidence or tool failure; no publication performed')
