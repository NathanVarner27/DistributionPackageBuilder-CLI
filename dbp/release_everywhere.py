"""Offline plans for ordered application releases. No provider execution."""
import re

from .distribution_center import CHANNELS, CenterError, ask, choose, release, require

DEFAULT_ORDER = ('github', 'ghcr', 'scoop', 'winget', 'choco', 'store',
                 'sf', 'pypi', 'npm', 'nuget', 'extras', 'file')
PUBLIC_EVIDENCE = frozenset({
    'Public listing confirmed', 'Listed in catalog source', 'Public artifact confirmed',
    'Public manifest confirmed',
})
PENDING_PRIVATE = frozenset({'Submitted', 'Awaiting approval', 'Action needed'})
DPB_GITHUB = 'nathanvarner27/distributionpackagebuilder-cli'
WAITS = {
    'github': 'check exact signed objects and release asset hashes',
    'ghcr': 'verify the public image digest',
    'scoop': 'review manifest and verify download hash',
    'winget': 'wait for catalog/moderator review and exact version readback',
    'choco': 'wait for package moderation and exact version readback',
    'store': 'review Partner Center certification and Store availability',
    'extras': 'wait for Extras review and exact manifest readback',
    'file': 'choose file host and verify delivery separately',
}
CONTROL = re.compile(r'[\x00-\x1f\x7f-\x9f]')


def field(value):
    return CONTROL.sub(' ', value).strip() if isinstance(value, str) else ''


def destination(key, channel):
    ident = field(channel.get('id'))
    if not ident:
        return ()
    if key == 'scoop':
        package = field(channel.get('package')) or ident.rsplit('/', 1)[-1]
        ref = field(channel.get('ref')) or 'main'
        return ident.casefold(), package.casefold(), ref
    return (ident.casefold(),)


def channel_version(profile, key, channel):
    value = field(channel.get('version'))
    if value:
        return release(value)
    base = release(profile['meta']['version'])
    if key == 'store':
        return ''
    if key == 'github' and not base.startswith(('v', 'V')):
        return 'v' + base
    return base


def evidence(profile, key, channel, expected):
    if not expected:
        return None
    record = channel.get('check') or {}
    state = record.get('status')
    when = field(record.get('time'))[:30]
    if state in PUBLIC_EVIDENCE and when:
        return 'public', when
    if key == 'store':
        mark = channel.get('store_live') or {}
        if (field(mark.get('product_id')).casefold() == field(channel.get('id')).casefold()
                and field(mark.get('version')) == expected and field(mark.get('checked_at'))):
            return 'owner-confirmed Store', field(mark.get('checked_at'))[:30]
    return None


def pending(channel):
    return ((channel.get('check') or {}).get('status') == 'Pending approval'
            or channel.get('private') in PENDING_PRIVATE)


def dependencies(profile, keys):
    # These are the documented hosted-asset dependencies for DPB's setup.
    # Other applications are not assumed to download their assets from GitHub.
    source = profile['channels'].get('github') or {}
    name = field(profile['meta']['name']).casefold()
    is_dpb = name == 'distribution package builder' and destination('github', source) == (DPB_GITHUB,)
    return {key: ('github',) for key in keys if is_dpb and key in ('ghcr', 'scoop', 'winget', 'choco')}


def plan(profile, saved_profiles, mode, order=None):
    require(mode in ('update', 'publish'), 'Choose Update or Publish.')
    channels = profile['channels']
    keys = [key for key in DEFAULT_ORDER if key in channels]
    if order is None:
        order = keys
    require(len(order) == len(keys) and set(order) == set(keys),
            'Enter each planned destination exactly once.')
    edges = dependencies(profile, order)
    for key, parents in edges.items():
        for parent in parents:
            require(order.index(parent) < order.index(key),
                    f'{CHANNELS[parent][0]} must precede {CHANNELS[key][0]}: DPB uses the hosted release files.')
    rows = []
    for key in order:
        c = channels[key]
        ident = destination(key, c)
        ver = channel_version(profile, key, c)
        recent = evidence(profile, key, c, ver)
        previous = []
        prior_pending = False
        for old in saved_profiles:
            if old is profile or field(old['meta']['name']).casefold() != field(profile['meta']['name']).casefold():
                continue
            prior = old['channels'].get(key) or {}
            if not ident or destination(key, prior) != ident:
                continue
            old_version = channel_version(old, key, prior)
            if old_version == ver:
                continue
            old_evidence = evidence(old, key, prior, old_version)
            if old_evidence:
                previous.append((old_evidence[1], old_version, old_evidence[0]))
            if pending(prior):
                prior_pending = True
        prior_evidence = max(previous, default=None)
        if key == 'file':
            step = 'MANUAL FILE HANDOFF'
        elif not ident or not ver:
            step = 'PAUSE: missing listing ID or exact version'
        elif recent and recent[0] == 'public':
            step = 'SKIP: target version already recorded public'
        elif recent:
            step = 'PAUSE: Store marked live by owner; verify live package'
        elif pending(c):
            step = 'PAUSE: target submission already pending; do not resubmit'
        elif mode == 'update' and prior_evidence:
            step = 'UPDATE candidate; recheck existing listing and exact artifact'
        elif mode == 'update' and prior_pending:
            step = 'PAUSE: earlier submission pending; existing public listing unconfirmed'
        elif mode == 'update':
            step = 'PAUSE: no saved public listing evidence; not an update candidate'
        elif prior_evidence:
            step = 'SKIP: existing listing; use Update Everywhere'
        elif prior_pending:
            step = 'PAUSE: earlier submission pending; do not submit again'
        else:
            step = 'FIRST RELEASE candidate; verify listing is new before submitting'
        rows.append({'key': key, 'listing': ' | '.join(ident), 'version': ver, 'step': step,
                     'prior': prior_evidence, 'depends_on': edges.get(key, ()),
                     'checkpoint': WAITS.get(key, 'provider review and exact version readback')})
    return rows


def display(profile, rows, mode):
    title = 'Update Everywhere' if mode == 'update' else 'Publish Everywhere'
    print(f"\n{title} | DRY RUN | {field(profile['meta']['name'])} {release(profile['meta']['version'])}")
    if not rows:
        print('No destinations linked. Add them under Distribution Center option 3.')
    for number, row in enumerate(rows, 1):
        print(f"{number}. {CHANNELS[row['key']][0]} | {row['listing'] or '(no ID)'} | {row['version'] or '(no version)'}")
        print('   ' + row['step'])
        if row['prior']:
            when, ver, source = row['prior']
            print(f'   Saved evidence only: {ver} ({source}, {when})')
        if row['depends_on']:
            print('   Needs: ' + ', '.join(CHANNELS[key][0] for key in row['depends_on']))
        print('   Checkpoint: ' + row['checkpoint'])
    print('No channel contacted. No files built, submitted or published.')


def menu(profile, saved_profiles, *, selected=None):
    mode = choose([('update', 'Update Everywhere (preview first; optional live coordination)'),
                   ('publish', 'Publish Everywhere (preview first; optional live coordination)')])
    if mode is None:
        return
    rows = plan(profile, saved_profiles, mode)
    pins = {}
    build_pin = None
    while True:
        display(profile, rows, mode)
        if not rows:
            return
        for key, pin in pins.items():
            print(f"Pinned source: {CHANNELS[key][0]} | SHA-256: {pin['source_sha256']}")
        if build_pin:
            print(f"Pinned private build files: {len(build_pin['files'])} | GitHub Releases {build_pin['tag']}")
        action = choose([('reorder', 'Change order for this preview'), ('reset', 'Restore default order'),
                         ('save', 'Save this order and start an offline rehearsal'),
                         ('resume', 'Resume a saved offline rehearsal'),
                         ('pin', 'Pin a reviewed DPB source variant to one channel'),
                         ('build_pin', 'Pin private Windows build files for GitHub Releases'),
                         ('github_handoff', 'Export GitHub draft handoff (offline)'),
                         ('market_readiness', 'Market Readiness: review exact local files'),
                         ('readme_updates', 'README layout and reviewed documentation update'),
                         ('live', 'Start or resume LIVE release coordination (real provider checks/actions)')])
        if action is None:
            return
        if action == 'live':
            from .everywhere_live import menu as live_menu
            try:
                live_menu(profile, saved_profiles, mode, rows)
            except (CenterError,OSError,ValueError) as exc:
                print('Live coordination stopped: '+str(exc))
            continue
        if action == 'readme_updates':
            from .readme_updates import menu as readme_menu
            readme_menu(profile, selected)
            continue
        if action == 'market_readiness':
            from .market_readiness import menu as readiness_menu
            readiness_menu(build_pin)
            continue
        if action == 'github_handoff':
            from .everywhere_github_handoff import menu as handoff_menu
            try:
                handoff_menu(profile, saved_profiles, mode)
            except (CenterError, OSError) as exc:
                print('GitHub handoff stopped: ' + (str(exc) if isinstance(exc, CenterError) else 'could not open or save a local file.'))
            continue
        if action == 'build_pin':
            from .everywhere_build_pins import menu as build_pin_menu
            if build_pin:
                print('This preview already has a private build pin. Open a new preview to choose a different build.')
                continue
            try:
                build_pin = build_pin_menu(profile, rows)
            except (CenterError, OSError) as exc:
                print('Private build not pinned: ' + (str(exc) if isinstance(exc, CenterError) else 'could not read the local build.'))
            continue
        if action == 'pin':
            from .everywhere_variant_pins import menu as pin_menu
            try:
                pin_menu(profile, rows, pins)
            except (CenterError, OSError) as exc:
                print('Variant not pinned: ' + (str(exc) if isinstance(exc, CenterError) else 'could not read the local variant.'))
            continue
        if action in ('save', 'resume'):
            from .release_everywhere_rehearsal import show_queue
            try:
                show_queue(profile, saved_profiles, mode, rows, resume=action == 'resume', pins=pins, build_pin=build_pin)
            except (CenterError, OSError) as exc:
                print('Rehearsal stopped: ' + (str(exc) if isinstance(exc, CenterError) else 'checkpoint could not be opened or written.'))
            continue
        if action == 'reset':
            rows = plan(profile, saved_profiles, mode)
            continue
        raw = ask('Enter all current row numbers once in the desired order, separated by spaces (Enter cancels): ')
        if not raw:
            continue
        fields = raw.split()
        if (len(fields) != len(rows) or any(not x.isascii() or not x.isdigit() or len(x) > 2 for x in fields)):
            print('Order not changed: enter each current row number once.')
            continue
        numbers = [int(x) for x in fields]
        if set(numbers) != set(range(1, len(rows) + 1)):
            print('Order not changed: enter each current row number once.')
            continue
        try:
            rows = plan(profile, saved_profiles, mode, [rows[n - 1]['key'] for n in numbers])
        except CenterError as exc:
            print('Order not changed: ' + str(exc))
