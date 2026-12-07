"""Generate a review-only, source-pinned ProjectShell unattended-script proposal."""
import difflib, tempfile
from pathlib import Path
from . import safety_v9 as life, safety_v3 as v
from .distribution_safety import SafetyError, digest

FILE='Install-ProjectShell.ps1'
BASE='0c38bd843355a62f0832537156e7966ea6f0f0aa'
BLOB='a0ac6d8b37469ca7016e5e57b5096f26405fe6f5'

def edit(source):
    replacements=[
        ('    [switch]$Guided\n)', '    [switch]$Guided,\n    [switch]$Unattended\n)'),
        ("$ErrorActionPreference = 'Stop'\n", "$ErrorActionPreference = 'Stop'\nif ($Unattended -and $Guided) { throw 'Choose Guided or Unattended, not both.' }\nif ($Unattended -and [string]::IsNullOrWhiteSpace($InstallRoot)) {\n    $InstallRoot = Join-Path $env:LOCALAPPDATA 'Programs\\ProjectShell'\n}\n"),
        ("$choice = ''\ndo {\n    $choice = (Read-Host 'Number [1]').Trim()", "$choice = '0'\nif (-not $Unattended) {\n$choice = ''\ndo {\n    $choice = (Read-Host 'Number [1]').Trim()"),
        ("} while ($choice -notin @('0','1','2','3'))\n\n# These two launcher", "} while ($choice -notin @('0','1','2','3'))\n}\n\n# These two launcher"),
        ("    if ($profiles.Count -gt 0) {", "    if ($profiles.Count -gt 0 -and -not $Unattended) {")]
    for a,b in replacements:
        if source.count(a)!=1: raise SafetyError('Installer proposal anchor missing or ambiguous')
        source=source.replace(a,b,1)
    return source

def propose(root,parent,approval):
    if approval!='GENERATE REVIEWED INSTALLER PROPOSAL': raise SafetyError('Explicit proposal approval required')
    root,sha,_=life.source(root)
    if sha!=BASE: raise SafetyError('Proposal requires the reviewed original revision; update the proposal for a new source revision')
    git=v.run('git',['-C',root,'rev-parse',sha+':'+FILE],timeout=30)
    if git.returncode or git.stdout.decode('ascii').strip()!=BLOB: raise SafetyError('Unexpected installer blob')
    git=v.run('git',['-C',root,'show',sha+':'+FILE],timeout=30)
    if git.returncode: raise SafetyError('Cannot read exact committed installer')
    import hashlib
    if hashlib.sha1(b'blob '+str(len(git.stdout)).encode()+b'\0'+git.stdout).hexdigest()!=BLOB: raise SafetyError('Committed blob verification failed')
    raw=git.stdout; text=raw.decode('utf-8'); normalized=text.replace('\r\n','\n'); proposed=edit(normalized)
    parent=v.root_path(parent).resolve(); source=Path(root).resolve()
    if parent.is_relative_to(source) or source.is_relative_to(parent): raise SafetyError('Output parent must be outside repository')
    if life.source(root)[1]!=sha: raise SafetyError('Source changed')
    out=Path(tempfile.mkdtemp(prefix='DBP-Installer-PROPOSAL-',dir=parent))
    f=out/FILE; f.write_bytes(proposed.replace('\n','\r\n').encode('utf-8') if b'\r\n' in raw else proposed.encode('utf-8'))
    diff=out/'installer-review.diff'; diff.write_bytes(''.join(difflib.unified_diff(normalized.splitlines(True),proposed.splitlines(True),fromfile='a/'+FILE,tofile='b/'+FILE)).encode('utf-8'))
    result={'source_sha':sha,'original_blob':BLOB,'folder':str(out),'proposed_sha256':digest(f),'diff_sha256':digest(diff),'switch':'-Unattended','classification':'review-only source proposal; no native EXE support or runtime acceptance','remote_mutations':False,'release_ready':False}
    result['record']=v.save('du05int3-installer-proposal',result);return result
