"""Build and review a local Windows x64 console EXE from reviewed Python source."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass

from .distribution_center import CenterError, ask, clean, fresh, prompt_path, require, text_file
from .distribution_discovery import build_metadata, native_verinfo, read_pe, version_tuple
from .static_tools import regular, sha

PYTHON_VERSION = (3, 14, 10)
BUILD_TOOLS = (
    'PyInstaller==6.22.1', 'pyinstaller-hooks-contrib==2026.10',
    'altgraph==0.17.5', 'packaging==26.4', 'pefile==2024.8.26',
    'pywin32-ctypes==0.2.3', 'setuptools==84.2.1',
)
RUNTIME_HELP = 'https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist'
SKIP_DIRS = {'venv','__pycache__','build','dist','node_modules','tests','test'}
MAX_FILES = 2500
MAX_BYTES = 96 * 1024 * 1024
RUNTIME_RE = r'(?:vcruntime|msvcp|msvcr|concrt|vcomp|mfc)\d[^\\/\r\n\x27]*\.dll'
DLL_IN_LIST = re.compile(r"'(" + RUNTIME_RE + r")'\s*$", re.I | re.M)
PYTHON_DLL = re.compile(r"'python314\.dll'\s*$", re.I | re.M)
RESERVED = re.compile(r'(?i)(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)')


@dataclass(frozen=True)
class Source:
    path: str
    size: int


def is_windows():
    return os.name=='nt'


def ordinary_dir(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and not getattr(info, 'st_file_attributes', 0) & 0x400,
            'Use a regular folder, not a shortcut or junction.')


def valid_relative(value):
    require(isinstance(value,str) and re.fullmatch(r'[\w.-]+(?:/[\w.-]+)*',value,flags=re.ASCII)
            and all(part not in ('.','..') and not part.endswith('.') and not RESERVED.match(part)
                    for part in value.split('/')),'Use a relative path such as app.py or app/main.py.')
    return value


def plan_files(root, entry):
    ordinary_dir(root)
    entry = valid_relative(entry)
    require(entry.lower().endswith('.py'),'Choose a Python .py launcher.')
    rows, seen = [], set()
    size = 0
    def failed(_err):
        raise CenterError('A project folder could not be read.')
    for current, dirs, names in os.walk(root, topdown=True, followlinks=False, onerror=failed):
        base = Path(current)
        dirs[:] = sorted(d for d in dirs if not d.startswith('.') and d.lower() not in SKIP_DIRS)
        for d in dirs:
            ordinary_dir(base/d)
        for name in sorted(names):
            if name.startswith('.') or not name.lower().endswith('.py'):
                continue
            path = base/name
            rel = valid_relative(path.relative_to(root).as_posix())
            require(rel.casefold() not in seen,'Two source paths would have the same Windows name.')
            info = regular(path)
            seen.add(rel.casefold())
            size += info.st_size
            rows.append(Source(rel,info.st_size))
            require(len(rows)<=MAX_FILES and size<=MAX_BYTES,
                    'The Python source is too large for this build. Choose a smaller reviewed source folder.')
    require(any(row.path==entry for row in rows),'The launcher was not found in the reviewed Python source.')
    return tuple(rows)


def snapshot(root, dest, planned):
    dest.mkdir()
    evidence = {}
    for row in planned:
        src = root/row.path
        path = dest/row.path
        for parent in src.parents:
            ordinary_dir(parent)
            if parent == root:
                break
        require(regular(src).st_size==row.size,'A source file changed size. Review it and retry.')
        with src.open('rb') as f:
            data = f.read(row.size+1)
        require(len(data)==row.size,'A source file changed while being copied.')
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('xb') as f:
            f.write(data)
        evidence[row.path] = hashlib.sha256(data).hexdigest()
    return evidence


def app_stem(name, version):
    base = re.sub(r'[^A-Za-z0-9]+','-',name).strip('-')[:65].rstrip('-')
    require(base and not RESERVED.match(base),'Use an application name with an ordinary Windows filename.')
    numbers=[str(int(n)) for n in version.split('.')]
    if len(numbers)==4 and numbers[-1]=='0':
        numbers.pop()
    return f'{base}-v{".".join(numbers)}-Windows-x64'


def version_text(fields, filename):
    version = version_tuple(fields['ProductVersion'])
    items = dict(fields,OriginalFilename=filename)
    strings = ', '.join(f'StringStruct({k!r}, {v!r})' for k,v in items.items())
    return ('VSVersionInfo(ffi=FixedFileInfo('
            f'filevers={version!r}, prodvers={version!r}, mask=63, flags=0, OS=0x40004, '
            'fileType=1, subtype=0, date=(0, 0)), kids=['
            f'StringFileInfo([StringTable("040904B0", [{strings}])]), '
            'VarFileInfo([VarStruct("Translation", [1033, 1200])])])')


def local_imports(planned, entry):
    paths = {r.path for r in planned}
    modules=set()
    for path in paths-{entry}:
        p=Path(path)
        if any(not v.isidentifier() for v in (*p.parts[:-1],p.stem)):
            continue
        parts = p.parts[:-1]
        if not all('/'.join(parts[:i])+'/__init__.py' in paths for i in range(1,len(parts)+1)):
            continue
        name='.'.join(parts if p.stem=='__init__' else (*parts,p.stem))
        if name:
            modules.add(name)
    # The DPB maintainer scan runs in retained build Python, not in the EXE.
    if entry == 'scripts/release_prep/dbp_launcher.py' and 'dbp/guided_checks.py' in paths:
        modules.discard('dbp.guided_privacy')
    return sorted(modules)


def spec_text(source, entry, stem, resource, hidden, release_notice_file=None):
    # The spec is generated here. No project-supplied spec or custom hook is run.
    datas = [(str(release_notice_file), '.')] if release_notice_file is not None else []
    return f'''from pathlib import Path
import re
a = Analysis([{str(source/entry)!r}], pathex=[{str(source)!r}], binaries=[],
             datas={datas!r}, hiddenimports={hidden!r}, hookspath=[], runtime_hooks=[], excludes=[],
             noarchive=False)
runtime = re.compile({RUNTIME_RE!r}, re.I)
a.binaries = [row for row in a.binaries if not runtime.fullmatch(Path(row[0]).name)]
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name={stem!r},
          console=True, upx=False, strip=False, version={str(resource)!r})
'''


def environment(isolated):
    env = {}
    for name in ('SystemRoot','SystemDrive','windir','ComSpec','PATHEXT','NUMBER_OF_PROCESSORS',
                 'PROCESSOR_ARCHITECTURE','ProgramFiles','ProgramFiles(x86)','ProgramData'):
        if os.environ.get(name):
            env[name.upper()]=os.environ[name]
    root=env.get('SYSTEMROOT')
    require(root,'Windows system tools could not be located.')
    env['PATH']=os.pathsep.join([str(Path(root)/'System32'),root])
    for name in ('HOME','USERPROFILE','LOCALAPPDATA','APPDATA','TEMP','TMP'):
        p=isolated/name
        p.mkdir(parents=True,exist_ok=True)
        env[name]=str(p)
    env['PYTHONUTF8']='1'
    env['PYTHONIOENCODING']='utf-8'
    return env


def step(args,cwd,env,log,label,timeout=120):
    try:
        with log.open('xb') as f:
            result=subprocess.run([str(a) for a in args],cwd=cwd,env=env,stdin=subprocess.DEVNULL,
                                  stdout=f,stderr=subprocess.STDOUT,timeout=timeout,check=False)
    except subprocess.TimeoutExpired:
        raise CenterError(label+' timed out. No release was created.') from None
    except OSError:
        raise CenterError(label+' could not start. Check the Windows tool or file you selected.') from None
    require(result.returncode==0,label+' did not pass. See the local check results in the output folder.')


def verify_inventory(path):
    require(regular(path).st_size<=16*1024*1024,'The executable inventory is too large to verify.')
    listing=path.read_text(encoding='utf-8',errors='replace')
    require(bool(PYTHON_DLL.search(listing)),'The bundled Python runtime was not found in the EXE.')
    require(not DLL_IN_LIST.search(listing),'A Microsoft Visual C++ runtime DLL is still bundled.')


def build(python,root,entry,dest,fields,planned, *, release_notice_file=None):
    require(is_windows(),'Building a portable Windows executable requires Windows.')
    require(not dest.is_relative_to(root),'Choose a project folder that does not contain the output folder.')
    logdir=dest/'Checks'
    logdir.mkdir()
    env=environment(dest/'BuildProfile')
    source=dest/'ReviewedPython'
    hashes=snapshot(root,source,planned)
    stem=app_stem(fields['ProductName'],fields['ProductVersion'])
    filename=stem+'.exe'
    check=("import platform,struct,sys; assert sys.implementation.name=='cpython'; "
           f"assert sys.version_info[:3]=={PYTHON_VERSION!r}; "
           "assert platform.machine().lower() in ('amd64','x86_64') and struct.calcsize('P')==8; print(sys.version)")
    print('Checking the selected Python installation...',flush=True)
    step([python,'-I','-S','-B','-c',check],dest,env,logdir/'Python.txt','Python 3.14.10 x64 check')
    venv=dest/'BuildTools'
    step([python,'-I','-B','-m','venv',venv],dest,env,logdir/'Environment.txt','Isolated environment setup')
    builder=venv/'Scripts'/'python.exe'
    regular(builder)
    print('Installing the approved build tools into the local build environment...',flush=True)
    step([builder,'-I','-B','-m','pip','--isolated','install','--index-url','https://pypi.org/simple',
          '--only-binary=:all:','--no-deps','--disable-pip-version-check',*BUILD_TOOLS],
         dest,env,logdir/'Install.txt','Build tool setup',360)
    step([builder,'-I','-B','-m','pip','--isolated','check'],dest,env,logdir/'Dependencies.txt','Build dependency check')
    resource=dest/'Windows-Version.txt'
    text_file(resource,version_text(fields,filename))
    spec=dest/'Build.spec'
    if release_notice_file is not None:
        require(release_notice_file.name == 'DPB-RELEASE-LICENSES.txt'
                and 0 < regular(release_notice_file).st_size <= 16 * 1024**2,
                'Unexpected reviewed release notice file.')
    text_file(spec,spec_text(source,entry,stem,resource,local_imports(planned,entry),
                             release_notice_file))
    candidate=dest/'Unverified'
    print('Building the local executable. This may take a few minutes...',flush=True)
    step([builder,'-I','-B','-m','PyInstaller','--clean','--log-level','WARN','--distpath',candidate,
          '--workpath',dest/'Work',spec],source,env,logdir/'Build.txt','Windows EXE build',600)
    target=candidate/filename
    _,pe=read_pe(target)
    require(pe.architecture=='x64' and pe.subsystem==3 and not pe.certificate,
            'The output was not an unsigned Windows x64 console application.')
    found,actual=native_verinfo(target)
    require(found and all(actual.get(k)==v for k,v in fields.items()),'Embedded product details did not match.')
    inventory=logdir/'EXE-Contents.txt'
    viewer=venv/'Scripts'/'pyi-archive_viewer.exe'
    step([viewer,'-l',target],dest,env,inventory,'Executable inventory check')
    verify_inventory(inventory)
    output=dest/'Deliverables'
    output.mkdir()
    exe=output/filename
    shutil.move(str(target),str(exe))
    digest=sha(exe)
    record={'schema':'dpb-portable-exe-review-v1','name':filename,'sha256':digest,'size':exe.stat().st_size,
            'architecture':'x64','product_details':fields,'source_files':hashes,
            'python':'3.14.10','build_tools':list(BUILD_TOOLS),'visual_cpp_runtime_bundled':False,
            'signed':False,'help_smoke':'Not run','clean_machine_tested':False,'published':False}
    text_file(output/'SHA256SUMS.txt',digest+'  '+filename)
    text_file(output/'WINDOWS-QUICK-START.txt','\n'.join([
        fields['ProductName']+' '+fields['ProductVersion']+' | Windows x64',
        '', 'Unsigned local candidate. This is not an installer.',
        'Verify the checksum before use. Microsoft Visual C++ v14 x64 Runtime is separate:',RUNTIME_HELP,
        'Open the executable, or use --help when supported by the application.',
        'Before sharing, review all dependency notices, scan the EXE, and test it on a clean Windows computer.',
        'The builder does not sign or publish, or certify redistribution rights.',
    ]))
    save_receipt(output,record)
    return output,exe,record


def save_receipt(output,record):
    (output/'Build-Review.json').write_text(json.dumps(record,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')


def smoke(exe,record):
    require(sha(exe)==record['sha256'],'The executable changed after the build.')
    location=exe.parent.parent/'HelpTest'
    location.mkdir()
    env=environment(location)
    step([exe,'--help'],location,env,location/'Help.txt','Help smoke test',90)
    log=location/'Help.txt'
    require(0<regular(log).st_size<=1024*1024,'The help output was empty or too large.')
    require(re.search(r'(?im)^\s*(?:usage|options|optional arguments|help)(?:\s*:|\s+)',log.read_text(encoding='utf-8',errors='replace')),
            'The executable exited, but recognizable help text was not found.')
    require(sha(exe)==record['sha256'],'The executable changed during the test.')
    record['help_smoke']='Passed with a temporary profile and restricted PATH'
    save_receipt(exe.parent,record)


def choose_source_folder(selected):
    root = None
    if selected and ask('Use the selected project folder? Type YES, or press Enter to choose another: ')=='YES':
        root=Path(selected).absolute()
    while True:
        try:
            if root is None:
                root=prompt_path('Reviewed Python source folder (use the full path)',directory=True)
            if root is None:return None
            require(root.is_absolute(),'Paste the full path to the source folder, or type B to browse.')
            ordinary_dir(root)
            return root
        except FileNotFoundError:
            print('Source folder not found. Check the full folder path or type B to browse.')
        except CenterError as err:
            print(err)
        except ValueError as err:
            # prompt_path rejects network locations before opening them.
            print(err)
        except OSError:
            print('Could not read that source folder. Check the path and permissions.')
        root=None


def choose_launcher(root):
    print(f'Source folder: {root}')
    while True:
        entry=ask('Launcher file inside that folder (e.g. app.py or app\\main.py; Enter to go back): ')
        if not entry:return None
        try:
            entry=valid_relative(entry.strip('"').replace(chr(92),'/'))
            require(entry.lower().endswith('.py'),'Enter a Python .py filename, not the folder path.')
            parts=entry.split('/')
            require(not any(part.startswith('.') or part.lower() in SKIP_DIRS for part in parts[:-1])
                    and not parts[-1].startswith('.'),'Choose a launcher in the reviewed Python source, not an excluded folder or file.')
            current=root
            for part in parts[:-1]:
                current=current/part
                ordinary_dir(current)
            regular(current/parts[-1])
            return entry
        except CenterError as err:
            print(err)
        except FileNotFoundError:
            print('Launcher file not found inside the selected source folder. Try again.')
        except (OSError,ValueError):
            print('Choose a regular, readable .py file inside the selected source folder.')


def menu(profile, selected=None):
    if not is_windows():
        print('Building a portable EXE requires Windows. You can still prepare or audit existing files.')
        return
    print('Build a portable Windows x64 EXE from a reviewed Python console app.')
    print('This build takes only .py files and local Python modules. Project dependencies and other assets are not installed or added.')
    root=choose_source_folder(selected)
    if root is None:return
    entry=choose_launcher(root)
    if entry is None:return
    planned=plan_files(root,entry)
    p=profile['meta']
    product=clean(ask(f"Product name (Enter uses {p['name']}): ") or p['name'])
    version=clean(ask(f"Windows file version (Enter uses {p['version']}): ") or p['version'],70)
    default=p.get('summary') or p['name']
    desc=clean(ask('Windows file description (Enter uses the short description or name): ') or default[:180],180)
    fields=build_metadata(product,version,desc,p.get('publisher',''))
    fields['ProductVersion']='.'.join(str(int(n)) for n in version.split('.'))
    default_python=(Path(sys.executable).absolute()
                    if not getattr(sys,'frozen',False) and sys.version_info[:3]==PYTHON_VERSION else None)
    if default_python and ask('Use the Python running this app? Type YES, or press Enter to choose Python 3.14.10 x64: ')=='YES':
        python=default_python
    else:
        chosen=prompt_path('Trusted Python 3.14.10 x64 executable')
        if chosen is None:return
        python=chosen.absolute()
    require(python.name.lower()=='python.exe','Choose the actual Python interpreter named python.exe.')
    regular(python)
    print(f'Will copy {len(planned)} Python file(s) to a new folder and build {app_stem(product,version)}.exe.')
    print('The build installs pinned build tools from PyPI into a new private environment. It does not install project dependencies.')
    print('Use only source and a Python interpreter you trust. This is not a security sandbox.')
    print('The unsigned EXE uses the separately installed Microsoft Visual C++ v14 x64 runtime.')
    if ask('Type BUILD EXE to approve the download and local build: ')!='BUILD EXE':
        print('Cancelled. No tools were installed and no executable was built.')
        return
    dest=fresh()
    print('Local output and check logs: '+str(dest),flush=True)
    output,exe,record=build(python,root,entry,dest,fields,planned)
    print('EXE, checksum and quick-start saved to: '+str(output))
    print('This is a local test candidate. Nothing has been signed, installed, or published.')
    if ask('Type TEST EXE to run the trusted executable with --help, or press Enter to skip: ')=='TEST EXE':
        smoke(exe,record)
        print('Help smoke test passed with a temporary profile and restricted PATH. Clean-machine testing is still separate.')
