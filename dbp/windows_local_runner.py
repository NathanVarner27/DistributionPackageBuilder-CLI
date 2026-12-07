"""Local Windows PowerShell runner for reviewed artwork and MSIX operations."""
import json, os, subprocess, threading
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def ps(script, args=(), env=None, interactive=False):
    system = Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
    child = dict(os.environ if env is None else env)
    child['DBP_LOCAL_ARGS'] = json.dumps({'values': list(args)})
    prefix = '$ErrorActionPreference="Stop"; $payload=ConvertFrom-Json -InputObject $env:DBP_LOCAL_ARGS; [string[]]$a=$payload.values; '
    flags = [] if interactive else ['-NonInteractive']
    return subprocess.run([str(system), '-NoProfile', *flags, '-Command', prefix+script], env=child,
                          check=False, **({} if interactive else {'capture_output':True,'text':True,'errors':'replace','timeout':900}))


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
