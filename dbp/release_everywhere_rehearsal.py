"""Persist the exact ordered release plan and simulate pausing. No provider adapter."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import tempfile

from .distribution_center import CHANNELS, ask, prompt_path, release, require

FILENAME = 'DPB-Everywhere-Rehearsal.json'
SCHEMA = 'dpb-everywhere-offline-rehearsal-1'
LIMIT = 128_000


def snapshot(profile, mode, rows, pins=None, build_pin=None):
    require(bool(rows), 'Add at least one destination before rehearsing.')
    data = {
        'application': profile['meta']['name'], 'version': release(profile['meta']['version']),
        'mode': mode,
        'rows': [{name: list(row[name]) if name == 'depends_on' else row[name]
                  for name in ('key', 'listing', 'version', 'step', 'depends_on')}
                 for row in rows],
    }
    if pins:
        data['source_pins'] = pins
    if build_pin:
        data['private_build_pin'] = build_pin
    return data


def checksum(data):
    blob = json.dumps(data, sort_keys=True, ensure_ascii=True, separators=(',', ':')).encode('ascii')
    return hashlib.sha256(blob).hexdigest()


def directory(path):
    parent = Path(path).resolve()
    require(parent.is_dir() and not str(parent).startswith(('\\\\', '//')), 'Choose an existing local folder.')
    return parent


@contextmanager
def locked(parent):
    lock = parent / (FILENAME + '.lock')
    try:
        with lock.open('x', encoding='ascii'):
            pass
    except FileExistsError:
        require(False, 'This rehearsal is already open or its prior session stopped unexpectedly. No changes made.')
    try:
        yield parent / FILENAME
    finally:
        lock.unlink(missing_ok=True)


def write(path, state):
    require(not path.is_symlink(), 'Checkpoint must not be a symbolic link.')
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         prefix='.dpb-everywhere-', delete=False) as fh:
            temp = Path(fh.name)
            json.dump(state, fh, indent=2, ensure_ascii=True)
            fh.write('\n')
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def read(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= LIMIT,
            'A readable offline rehearsal checkpoint was not found in that folder.')
    try:
        state = json.loads(path.read_text(encoding='utf-8'))
    except (UnicodeError, ValueError):
        require(False, 'The checkpoint could not be read; it was not replaced.')
    require(isinstance(state, dict) and state.get('schema') == SCHEMA and state.get('simulation') is True
            and isinstance(state.get('plan'), dict) and state.get('plan_hash') == checksum(state['plan']),
            'Checkpoint is not an intact offline rehearsal.')
    return state


def validate(state, profile, profiles, mode):
    from .release_everywhere import plan
    saved = state['plan']
    rows = saved.get('rows')
    require(isinstance(rows, list) and 0 < len(rows) <= len(CHANNELS)
            and all(isinstance(r, dict) and isinstance(r.get('key'), str) for r in rows),
            'Checkpoint has invalid queue rows.')
    keys = [row['key'] for row in rows]
    current_rows = plan(profile, profiles, mode, keys)
    pins = saved.get('source_pins', {})
    build_pin = saved.get('private_build_pin')
    require(snapshot(profile, mode, current_rows, pins, build_pin) == saved,
            'Saved listing, release, or review state changed. Review a new queue in another folder.')
    if pins:
        from .everywhere_variant_pins import validate as validate_pins
        validate_pins(profile, current_rows, pins)
        print(f'Pinned source files reverified: {len(pins)}.')
    if build_pin:
        from .everywhere_build_pins import validate as validate_build_pin
        validate_build_pin(profile, current_rows, build_pin)
        print(f"Private build files reverified: {len(build_pin['files'])}.")
    done = state.get('completed')
    require(isinstance(done, list) and len(done) <= len(keys) and done == keys[:len(done)],
            'Checkpoint has invalid progress; no steps were repeated.')
    waiting = state.get('waiting')
    require(waiting is None or (len(done) < len(keys) and waiting == keys[len(done)]),
            'Checkpoint does not match the paused destination.')


def advance(state, path, *, resolve_pause=False):
    rows = state['plan']['rows']
    previous = len(state['completed'])
    if resolve_pause:
        require(state['waiting'] is not None, 'No simulated pause to resolve.')
        state['completed'].append(state['waiting'])
        state['waiting'] = None
        write(path, state)
    if state['waiting'] is None:
        for row in rows[len(state['completed']):]:
            if row['step'].startswith('PAUSE:'):
                state['waiting'] = row['key']
                write(path, state)
                break
            state['completed'].append(row['key'])
            write(path, state)
    print(f'Simulated steps recorded this time: {len(state["completed"]) - previous}.')
    print(f'Steps already recorded and not repeated: {previous}.')
    if state['waiting']:
        print('SIMULATED PAUSE: ' + CHANNELS[state['waiting']][0])
    else:
        print('REHEARSAL COMPLETE. No provider contacted or public release made.')
    print('Saved to folder: ' + str(path.parent))
    print('Rehearsal file: ' + path.name)


def show_queue(profile, profiles, mode, rows, *, resume, pins=None, build_pin=None):
    folder = prompt_path('Rehearsal checkpoint folder', directory=True)
    if folder is None:
        return
    parent = directory(folder)
    with locked(parent) as path:
        if resume:
            state = read(path)
            validate(state, profile, profiles, mode)
            print('Saved order: ' + ' -> '.join(CHANNELS[r['key']][0] for r in state['plan']['rows']))
            if state['waiting']:
                print('Still paused at: ' + CHANNELS[state['waiting']][0] + ' (offline simulation only).')
                answer = ask('Type SIMULATE CLEAR to resolve this checkpoint in the rehearsal (Enter leaves it paused): ')
                if answer != 'SIMULATE CLEAR':
                    print('No queue progress changed.')
                    return
                advance(state, path, resolve_pause=True)
            else:
                advance(state, path)
        else:
            require(not path.exists() and not path.is_symlink(),
                    'A checkpoint already exists here. Resume it or use another folder.')
            plan = snapshot(profile, mode, rows, pins, build_pin)
            if ask('Type SAVE REHEARSAL to save and simulate this order (Enter cancels): ') != 'SAVE REHEARSAL':
                print('Cancelled. No checkpoint saved.')
                return
            if pins:
                from .everywhere_variant_pins import validate as validate_pins
                validate_pins(profile, rows, pins)
            if build_pin:
                from .everywhere_build_pins import validate as validate_build_pin
                validate_build_pin(profile, rows, build_pin)
            state = {'schema': SCHEMA, 'simulation': True, 'plan': plan, 'plan_hash': checksum(plan),
                     'completed': [], 'waiting': None}
            write(path, state)
            advance(state, path)
