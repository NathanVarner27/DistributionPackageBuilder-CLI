"""Development safety foundation. No remote mutation or build execution."""
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path
from datetime import datetime, timezone

MAX_FILES = 5000
MAX_BYTES = 1024**3
SKIP = {'.git', '.venv', 'venv', 'node_modules', '__pycache__', '.pytest_cache', 'dist', 'build'}
BLOCK = {'.env', '.npmrc', '.pypirc', 'credentials.json', 'secrets.json', 'id_rsa', 'id_ed25519'}
PATTERNS = {
    'private-key': rb'-----BEGIN [A-Z ]*PRIVATE KEY-----',
    'github-token': rb'(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})',
    'aws-key': rb'(?:AKIA|ASIA)[A-Z0-9]{16}',
    'assigned-secret': rb'''(?i)(?:password|api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*["'][^"'\r\n]{8,}["']''',
    'personal-path': rb'(?i)[A-Z]:\\Users\\[^\\\r\n]+\\',
    'possible-ssn': rb'\b\d{3}-\d{2}-\d{4}\b',
}

class SafetyError(RuntimeError): pass

def digest(p):
    h = hashlib.sha256()
    with Path(p).open('rb') as f:
        for b in iter(lambda: f.read(1024*1024), b''): h.update(b)
    return h.hexdigest()

def linked(p):
    s = p.lstat()
    return p.is_symlink() or bool(getattr(s, 'st_file_attributes', 0) & 0x400)

def files(root, skip=SKIP):
    root = Path(root).absolute()
    if not root.is_dir() or root == Path(root.anchor) or linked(root): raise SafetyError('Select a non-linked project folder, not a drive root.')
    if any(linked(p) for p in root.parents if p.exists()): raise SafetyError('Linked parent directory.')
    count = size = 0
    def error(e): raise SafetyError('Directory access failed.') from e
    for parent, dirs, names in os.walk(root, followlinks=False, onerror=error):
        dirs[:] = sorted(d for d in dirs if d.lower() not in skip)
        for d in dirs:
            if linked(Path(parent)/d): raise SafetyError('Linked directory encountered.')
        for n in sorted(names):
            p = Path(parent)/n
            if linked(p) or not stat.S_ISREG(p.lstat().st_mode): raise SafetyError('Linked or irregular file encountered.')
            count += 1; size += p.stat().st_size
            if count > MAX_FILES or size > MAX_BYTES: raise SafetyError('Scan limits exceeded; narrow search folder.')
            yield p

def discover(root):
    found=[]
    for p in files(root, SKIP-{'dist','build'}):
        if not p.name.endswith('.manifest.json'): continue
        try:
            if p.stat().st_size > 1024*1024: raise ValueError()
            d=json.loads(p.read_text(encoding='utf-8-sig'))
            a=Path(d['artifact'])
            if not a.is_absolute(): a=p.parent/a
            # Never read an artifact outside the explicitly selected search root.
            a=a.absolute(); base=Path(root).absolute()
            if not a.resolve().is_relative_to(base.resolve()) or linked(a) or any(linked(x) for x in a.parents if x.exists()): raise ValueError()
            if a.parent.resolve()!=p.parent.resolve(): raise ValueError()
            kind=a.suffix.lower().lstrip('.')
            if kind not in {'zip','exe','msix','tgz'}: raise ValueError()
            if a.stat().st_size>MAX_BYTES: raise ValueError()
            found.append({'manifest':str(p),'artifact':str(a),'kind':kind,'valid':digest(a)==d['sha256'].lower(),'provenance':'unverified','sha256':d['sha256']})
        except (OSError,ValueError,KeyError,TypeError,AttributeError):
            found.append({'manifest':str(p),'valid':False,'kind':'unknown','provenance':'unverified'})
    return found

def locate_interactive():
    while True:
        print('\n--- Locate Artifact Manifests ---\n1. Search custom folder\n2. Search current folder\n3. Enter three manifest paths manually\n0. Cancel')
        n=input('Number: ').strip()
        if n=='0': return None
        if n=='3': return [input(f'{k.upper()} manifest: ').strip().strip('"') for k in ('zip','exe','msix')]
        if n not in {'1','2'}: continue
        root=input('Search folder: ').strip().strip('"') if n=='1' else os.getcwd()
        if not root: continue
        try: rows=discover(root)
        except (SafetyError,OSError) as e: print('Search blocked:',e); continue
        for i,r in enumerate(rows,1): print(f"{i}. {r['kind']} | {'hash matches' if r['valid'] else 'INVALID'} | {r['manifest']} | provenance unverified")
        if not rows: print('No manifests found.'); continue
        selected=[]
        for kind in ('zip','exe','msix'):
            try:
                i=int(input(f'Select {kind.upper()} number (0 cancels): '))
                if i<=0 or i>len(rows) or rows[i-1]['kind']!=kind or not rows[i-1]['valid']: raise ValueError()
                selected.append(rows[i-1]['manifest'])
            except ValueError: print('Invalid selection; returning to locator.'); break
        if len(selected)==3: return selected

def git(root,*args):
    r=subprocess.run(['git','-C',str(root),*args],capture_output=True,text=True,timeout=60,check=False)
    if r.returncode: raise SafetyError('Git operation failed: '+args[0])
    return r.stdout.strip()

def repository_audit(root, fetch=False):
    root=Path(root).resolve(); top=Path(git(root,'rev-parse','--show-toplevel')).resolve()
    remote=git(top,'remote','get-url','origin')
    m=re.fullmatch(r'(?:https://github\.com/|git@github\.com:)([\w.-]+/[\w.-]+?)(?:\.git)?',remote)
    if not m: raise SafetyError('Origin must be a credential-free GitHub URL.')
    branch=git(top,'symbolic-ref','--short','HEAD')
    head=git(top,'rev-parse','HEAD')
    if fetch: git(top,'fetch','--no-tags','origin')
    upstream=git(top,'rev-parse','--abbrev-ref','--symbolic-full-name','@{upstream}')
    if not upstream.startswith('origin/'): raise SafetyError('Branch does not track origin.')
    ahead,behind=map(int,git(top,'rev-list','--left-right','--count','HEAD...@{upstream}').split())
    return {'repository':m.group(1),'branch':branch,'head':head,'upstream':upstream,'ahead':ahead,'behind':behind,'dirty':bool(git(top,'status','--porcelain','--untracked-files=all')),'remote_refreshed':fetch,'release_ready':False}

def scan(root):
    findings=[]; count=0
    for p in files(root):
        count+=1; rel=p.relative_to(Path(root).absolute()).as_posix(); name=p.name.lower()
        if name in BLOCK or name.startswith('.env.') or p.suffix.lower() in {'.pem','.key','.pfx','.p12','.kdbx'} or any(x in name for x in ('credential','private_key','secret')): findings.append({'path':rel,'rule':'sensitive-filename'})
        if p.suffix.lower() in {'.zip','.exe','.msix','.tgz','.bak','.old','.log','.tmp'}: findings.append({'path':rel,'rule':'existing-build-or-review-material'})
        if p.stat().st_size>16*1024**2: findings.append({'path':rel,'rule':'content-not-scanned-size-limit'}); continue
        data=p.read_bytes()
        if b'\x00' in data:
            findings.append({'path':rel,'rule':'binary-content-not-fully-inspected'})
            data=data.replace(b'\x00',b'')
        for rule,pattern in PATTERNS.items():
            if re.search(pattern,data): findings.append({'path':rel,'rule':rule})
    return {'files_examined':count,'findings':findings,'mandatory_external_checks':'not integrated','release_ready':False}

def require_release_gate(*args,**kwargs):
    # Fail closed until trusted build adapters, external scanners, and all publication routes are verified.
    from .core import GPBError
    raise GPBError('Safety expansion: remote publication suspended. Verified build provenance and mandatory security scanner integration are pending.')
