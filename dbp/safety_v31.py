"""INT10B evidence-only tools; no execution or independent acceptance authority."""
import json, re, subprocess, tempfile, os
from datetime import datetime, timezone, timedelta
from pathlib import Path
from . import safety_v30 as old
from .distribution_safety import SafetyError, digest
v=old.v


def portable_evidence(paths):
    # Allowlist only fixed-schema hashes and counts; no arbitrary receipt values or keys.
    audit=old.receipt_privacy(paths)
    allowed={'personal-path','private-key','github-token','aws-key','assigned-secret','possible-ssn','sensitive-field','credential-url'}
    rows=[]
    for row in audit['receipts']:
        h=row['receipt_sha256']; findings=row['findings']
        if not re.fullmatch('[a-f0-9]{64}',h) or any(k not in allowed or type(n) is not int or n<1 for k,n in findings.items()):
            raise SafetyError('Unexpected audit schema')
        if any(k!='personal-path' for k in findings):
            raise SafetyError('Potential sensitive content detected; private remediation required before export')
        rows.append({'original_sha256':h,'personal_path_occurrences':findings.get('personal-path',0)})
    return {'schema':'dbp-portable-privacy-summary-v1','receipts':rows,'count':len(rows),'originals_modified':False,'scope':'Hash and finding counts only; no receipt content, provenance or ACL certification','formal_accepted':0,'release_ready':False}


def export_summary(paths,approval):
    if approval!='EXPORT PORTABLE SUMMARY':raise SafetyError('Explicit export approval required')
    data=portable_evidence(paths)
    folder=v.root_path(v.state())
    # Keep generated output local until user explicitly chooses to share it.
    with tempfile.NamedTemporaryFile(mode='w',encoding='utf8',dir=folder,prefix='du05int10b-portable-',suffix='.json',delete=False) as f:
        json.dump(data,f,indent=2); name=f.name
    return {'record':name,'sha256':digest(name),'count':data['count'],'formal_accepted':0,'release_ready':False}


def database_status(metadata,now):
    if not isinstance(metadata,dict):raise SafetyError('Invalid scanner metadata')
    def parse(key):
        x=metadata.get(key)
        if not isinstance(x,str):raise SafetyError('Missing scanner database timestamp')
        try:d=datetime.fromisoformat(x.replace('Z','+00:00'))
        except ValueError:raise SafetyError('Invalid scanner database timestamp') from None
        if d.tzinfo is None:raise SafetyError('Timezone required for scanner timestamp')
        return d.astimezone(timezone.utc)
    updated=parse('UpdatedAt'); downloaded=parse('DownloadedAt'); next_update=parse('NextUpdate')
    if now.tzinfo is None:raise SafetyError('Timezone required for review time')
    fresh=(updated<=now and downloaded<=now and downloaded>=updated and next_update>now and now-updated<=timedelta(hours=48))
    return {'updated_at':updated.isoformat(),'downloaded_at':downloaded.isoformat(),'next_update':next_update.isoformat(),'freshness_within_local_policy':fresh,'policy_max_age_hours':48}


def scanner_metadata(approval):
    if approval!='REVIEW SCANNER METADATA':raise SafetyError('Explicit scanner metadata approval required')
    r=v.run('trivy',['--version','--format','json'],timeout=30)
    if r.returncode or len(r.stdout)>65536:raise SafetyError('Trivy metadata unavailable')
    data=json.loads(r.stdout.decode('utf8')); now=datetime.now(timezone.utc)
    db=data.get('VulnerabilityDB')
    status=database_status(db,now)
    return {'scanner':'trivy','checked_at':now.isoformat(),'database':status,'java_database_reviewed':False,'coverage_verified':False,'publisher_verified':False,'scope':'Local vulnerability DB metadata only; 48-hour policy is provisional, not a vendor guarantee or independent freshness certification','formal_accepted':0,'release_ready':False}


def menu():
    while True:
        print('\nDBP INT10B | evidence review | publication locked\n1. Export sanitized portable receipt summary\n2. Inspect local Trivy database freshness metadata\n3. Previous INT10A lifecycle\n0. Return')
        n=input('Number: ').strip()
        try:
            if n=='0':return
            if n=='3':old.menu();continue
            if n=='1':
                paths=[]
                while len(paths)<100:
                    path=input('Absolute local JSON receipt (blank finishes): ').strip().strip('"')
                    if not path:break
                    paths.append(path)
                out=export_summary(paths,input('Type EXPORT PORTABLE SUMMARY: ').strip())
            elif n=='2':
                out=scanner_metadata(input('Type REVIEW SCANNER METADATA: ').strip());out['record']=v.save('du05int10b-scanner-metadata',out)
            else:continue
            print(json.dumps(out,indent=2))
        except (SafetyError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
            print('Blocked: evidence review failed or not authorized; no publication performed')
