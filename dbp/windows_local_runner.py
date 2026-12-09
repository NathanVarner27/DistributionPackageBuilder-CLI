"""Local Windows PowerShell runner for reviewed artwork and MSIX operations."""
import json, os, subprocess, sys, threading
from contextlib import contextmanager
from pathlib import Path

_DLL_DIRECTORY_LOCK = threading.Lock()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def powershell_env(system, args, env):
    child = dict(os.environ if env is None else env)
    # A caller such as PowerShell 7 may supply a different edition's module
    # search path. These reviewed operations only use inbox modules.
    for key in tuple(child):
        if key.casefold() == 'psmodulepath':
            del child[key]
    child['PSModulePath'] = str(system.parent / 'Modules')
    child['DBP_LOCAL_ARGS'] = json.dumps({'values': list(args)})
    return child


@contextmanager
def native_dll_search():
    # A PyInstaller-launched process inherits the bundle search directory.
    # Restore it immediately after creating the external Windows process.
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    get_dir = kernel.GetDllDirectoryW
    get_dir.argtypes = [wintypes.DWORD, wintypes.LPWSTR]
    get_dir.restype = wintypes.DWORD
    set_dir = kernel.SetDllDirectoryW
    set_dir.argtypes = [wintypes.LPCWSTR]
    set_dir.restype = wintypes.BOOL
    with _DLL_DIRECTORY_LOCK:
        ctypes.set_last_error(0)
        size = get_dir(0, None)
        if not size and ctypes.get_last_error():
            raise ctypes.WinError(ctypes.get_last_error())
        directory = ctypes.create_unicode_buffer(size) if size else None
        if directory is not None and not 0 < get_dir(size, directory) < size:
            raise OSError('Could not read the bundled Windows DLL directory.')
        if not set_dir(None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            yield
        finally:
            if not set_dir(directory.value if directory is not None else None):
                raise ctypes.WinError(ctypes.get_last_error())


def run_powershell(command, child, interactive):
    if not (os.name == 'nt' and getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS')):
        return subprocess.run(command, env=child, check=False, **({} if interactive else {
            'capture_output': True, 'text': True, 'errors': 'replace', 'timeout': 900,
        }))
    kwargs = {} if interactive else {
        'stdout': subprocess.PIPE, 'stderr': subprocess.PIPE, 'text': True, 'errors': 'replace',
    }
    with native_dll_search():
        process = subprocess.Popen(command, env=child, **kwargs)
    with process:
        try:
            out, err = process.communicate(timeout=None if interactive else 900)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise
        return subprocess.CompletedProcess(command, process.returncode, out, err)


def ps(script, args=(), env=None, interactive=False):
    system = Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
    child = powershell_env(system, args, env)
    prefix = '$ErrorActionPreference="Stop"; $payload=ConvertFrom-Json -InputObject $env:DBP_LOCAL_ARGS; [string[]]$a=$payload.values; '
    flags = [] if interactive else ['-NonInteractive']
    return run_powershell([str(system), '-NoProfile', *flags, '-Command', prefix+script],child,interactive)


def checked(script, args=(), env=None, interactive=False, operation=None):
    label = operation or script
    print('Running: '+label, flush=True)
    done=threading.Event()
    def heartbeat():
        while not done.wait(15): print('Still running: '+label+' (no percentage available)',flush=True)
    worker=threading.Thread(target=heartbeat,daemon=True)
    if not interactive: worker.start()
    try:
        p=ps(script,args,env,interactive)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError('Windows operation failed: '+label+' ('+type(exc).__name__+')') from exc
    finally:
        done.set()
        if not interactive: worker.join()
    if p.returncode != 0 and not interactive:
        print((p.stdout or '')[-4000:]); print((p.stderr or '')[-4000:])
    require(p.returncode == 0, 'Windows operation failed: '+label+' (exit '+str(p.returncode-2**32 if p.returncode>=2**31 else p.returncode)+'); stop and review local output.')
    print('Completed: '+label,flush=True)
    return '' if interactive else p.stdout.strip()
