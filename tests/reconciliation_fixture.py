"""Test-only mock of the legacy lock; never imported by DBP application code."""
import functools
import os
import re
import socket
import subprocess
from unittest.mock import patch


def isolated_legacy_gate(fn):
    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        original = subprocess.Popen
        def guarded_popen(command, *a, **k):
            # The existing fixture supplies mock GitHub/ORAS transport. Refuse
            # unexpected real remote command execution even if a mock is missing.
            parts = [str(x) for x in command] if isinstance(command, (list,tuple)) else [str(command)]
            joined = ' '.join(parts).lower().replace('\\', '/')
            if k.get('shell') or re.search(r'(?<![\w-])(?:gh|oras|curl|wget|ssh|scp)(?:\.exe|\.cmd)?(?=[\s"\']|$)', joined):
                raise AssertionError('Unexpected external transport in isolated legacy test')
            executable = parts[0].replace(chr(92), '/').rsplit('/', 1)[-1].lower()

            if executable in ('git', 'git.exe'):
                if not isinstance(command, (list, tuple)):
                    raise AssertionError('Ambiguous Git command')

                git_args = parts[1:]

                while len(git_args) >= 2 and git_args[0] == '-C':
                    git_args = git_args[2:]

                if not git_args or git_args[0].startswith('-'):
                    raise AssertionError('Unexpected Git global options')

                subcommand = git_args[0].lower()

                local_commands = {
                    'status', 'rev-parse', 'diff', 'show',
                    'log', 'add', 'commit', 'branch',
                    'ls-files', 'check-ref-format',
                    'symbolic-ref', 'merge-base',
                    'cat-file', 'ls-tree', 'rev-list',
                    'diff-tree', 'write-tree'
                }

                permitted = subcommand in local_commands

                if subcommand == 'remote':
                    permitted = git_args[1:] in (
                        ['get-url', 'origin'],
                        [
                            'add', 'origin',
                            'https://github.com/sampleowner/sample-repo.git'
                        ]
                    )

                if subcommand == 'worktree':
                    permitted = (
                        len(git_args) >= 2
                        and git_args[1] in ('add', 'list')
                    )

                if not permitted:
                    raise AssertionError(
                        'Blocked Git subcommand: ' + subcommand
                    )
            if re.search(r'\bnpm(?:\.cmd|\.exe)?["\']?\s+(?:publish|login|adduser|install|view)\b', joined):
                raise AssertionError('Unexpected npm remote command in isolated legacy test')
            return original(command,*a,**k)
        def blocked(*a, **k):
            raise AssertionError('Unexpected socket connection in isolated legacy test')
        with patch('dbp.distribution_safety.require_release_gate', return_value=None), \
             patch.object(subprocess,'Popen', side_effect=guarded_popen), \
             patch.object(socket.socket,'connect', side_effect=blocked), \
             patch.object(socket.socket,'connect_ex', side_effect=blocked), \
             patch.dict(os.environ, {'npm_config_offline':'true','GIT_TERMINAL_PROMPT':'0'}):
            return fn(*args, **kwargs)
    return wrapped
