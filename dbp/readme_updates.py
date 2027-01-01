"""Explicit, local release documentation layout and copy-only proposals."""
from __future__ import annotations

import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from dataclasses import dataclass

from . import distribution_center as dc
from .distribution_center import CenterError, ask, clean, choose, release, require
from .distribution_safety import linked
from .static_tools import regular

SINGLE = 'single'
SEPARATE = 'separate'
LABELS = {SINGLE: 'Single README.md with version sections',
          SEPARATE: 'Separate Markdown release notes per version'}
MARK = '<!-- DPB RELEASE NOTES '
MARKER = re.compile(r'^<!-- DPB RELEASE NOTES ([A-Za-z0-9][A-Za-z0-9.+_-]{0,70}) (BEGIN|END) -->$')
MAX_README = 2 * 1024 * 1024
MAX_NOTES = 64 * 1024
MAX_PREFS = 64 * 1024


def safe_local(path):
    """Refuse linked/reparse-point and network paths, including ancestors."""
    path = Path(path).absolute()
    require(not str(path).startswith(('\\\\', '//')), 'Choose a local path, not a network share.')
    for part in (path, *path.parents):
        if (part.exists() or part.is_symlink()) and linked(part):
            raise CenterError('Linked documentation or settings path refused.')
    return path


def _read(path, size):
    path = safe_local(path)
    require(regular(path).st_size <= size, 'Local text file exceeds the review size limit.')
    with path.open('rb') as stream:
        raw = stream.read(size + 1)
    require(len(raw) <= size, 'Local text file exceeds the review size limit.')
    return raw


def _preferences_path():
    return dc.folder_base() / 'DocumentationLayout.json'


def _preferences():
    path = safe_local(_preferences_path())
    if not path.exists():
        return {}
    try:
        data = json.loads(_read(path, MAX_PREFS).decode('utf-8'))
        require(isinstance(data, dict) and data.get('schema') == 'dpb-documentation-layout-v1'
                and isinstance(data.get('applications'), dict), 'Invalid documentation preferences.')
        values = data['applications']
        require(len(values) <= 100 and all(isinstance(k, str) and len(k) <= 300 and isinstance(v, str) and v in LABELS
                                           for k, v in values.items()), 'Invalid documentation preferences.')
        return values
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise CenterError('Documentation preferences could not be read; not replacing them.') from exc


def _app_key(profile):
    return clean(profile['meta']['name']).casefold()


def style(profile):
    """The app-level setting carries forward to new version profiles; default is one README."""
    return _preferences().get(_app_key(profile), SINGLE)


def set_style(profile, value):
    require(value in LABELS, 'Choose a supported documentation layout.')
    path = safe_local(_preferences_path())
    data = _preferences()
    data[_app_key(profile)] = value
    require(len(data) <= 100, 'Documentation preferences are full.')
    body = (json.dumps({'schema':'dpb-documentation-layout-v1','applications':data},
                       ensure_ascii=False, indent=2) + '\n').encode('utf-8')
    require(len(body) <= MAX_PREFS, 'Documentation preferences are too large.')
    path.parent.mkdir(parents=True, exist_ok=True)
    safe_local(path)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(prefix='.DPB-layout-', dir=path.parent, delete=False) as stream:
            temp = Path(stream.name)
            stream.write(body)
        safe_local(path)
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def _tag(profile):
    version = release(profile['meta']['version'])
    return version if version[:1] in ('v', 'V') else 'v' + version


def _decode(raw):
    try:
        result = raw.decode('utf-8-sig')
    except UnicodeDecodeError as exc:
        raise CenterError('Choose a UTF-8 Markdown file.') from exc
    require(not re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]', result),
            'Control characters are not allowed in this documentation review.')
    return result


def _notes(text):
    require(isinstance(text, str), 'Enter release notes or choose a Markdown file.')
    text = _decode(text.encode('utf-8')).replace('\r\n', '\n').replace('\r', '\n').strip('\n')
    require(bool(text.strip()) and len(text.encode('utf-8')) <= MAX_NOTES,
            'Enter nonempty release notes no larger than 64 KiB.')
    require(MARK not in text, 'Release notes may not contain reserved DPB version markers.')
    return text


def _blocks(text):
    """Find exact line-delimited markers; reject duplicate, nested or malformed boundaries."""
    offset = 0
    current = None
    blocks = {}
    for line in text.splitlines(keepends=True):
        content = line.rstrip('\r\n')
        if MARK in content:
            match = MARKER.fullmatch(content)
            require(match is not None, 'Malformed DPB version marker; review README manually.')
            tag, action = match.groups()
            key = tag.casefold()
            if action == 'BEGIN':
                require(current is None and key not in blocks, 'Duplicate or nested DPB version sections.')
                current = key, offset, offset + len(line)
            else:
                require(current is not None and current[0] == key, 'Unmatched DPB version section.')
                blocks[key] = (current[1], offset + len(line), current[2], offset)
                current = None
        offset += len(line)
    require(current is None, 'Incomplete DPB version section.')
    return blocks


def _unmarked_heading(text, tag, blocks):
    # An existing human-authored heading for this version needs manual migration;
    # do not append a second section based solely on guessing a heading's meaning.
    token = re.escape(tag[1:] if tag[:1] in ('v', 'V') else tag)
    version = re.compile(r'(?<![\w.])v?' + token + r'(?![\w.+-])', re.I)
    def claims_version(title, level):
        if not version.search(title):
            return False
        # A document's H1 app title may include the current version without
        # being a release-note section. Standalone version or release H1s count.
        return (level > 1 or bool(version.fullmatch(title.strip(' #')))
                or bool(re.search(r'\b(?:release|changes?|changelog|what.s new|version)\b', title, re.I)))

    offset = 0
    previous = ''
    outside = False
    for line in text.splitlines(keepends=True):
        current_outside = not any(start <= offset < end for start, end, _, _ in blocks.values())
        if current_outside:
            heading = re.match(r'^ {0,3}(#{1,6})\s+(.+?)\s*$', line)
            if heading and claims_version(heading[2], len(heading[1])):
                return True
            # Markdown setext headings use a following line of '=' (H1) or '-'
            # (H2). Do not mistake a horizontal rule after a blank for a heading.
            underline = re.fullmatch(r' {0,3}(=+|-+)[ \t]*', line.rstrip('\r\n'))
            if outside and underline and previous.strip() and claims_version(previous.strip(), 1 if underline[1][0] == '=' else 2):
                return True
        previous, outside = line, current_outside
        offset += len(line)
    return False


@dataclass(frozen=True)
class Proposal:
    root: Path
    filename: str
    original: bytes | None
    candidate: bytes
    version: str
    layout: str
    message: str


def _existing(root, name, limit=MAX_README):
    # Avoid preparing a filename that would collide on Windows if a Linux
    # project has differently cased top-level documentation names.
    matches = []
    for i, child in enumerate(root.iterdir()):
        require(i < 10000, 'Project root contains too many files for a bounded notes review.')
        if child.name.casefold() == name.casefold():
            matches.append(child.name)
    require(not matches or matches == [name], 'Case-conflicting documentation name; review it manually.')
    path = safe_local(root / name)
    if not path.exists():
        return None
    return _read(path, limit)


def preview(root, profile, layout, notes):
    require(layout in LABELS, 'Choose a supported documentation layout.')
    root = safe_local(root)
    require(root.is_dir() and root != Path(root.anchor), 'Choose an existing project directory, not a drive root.')
    tag = _tag(profile)
    notes = _notes(notes)
    legacy = f'RELEASE_NOTES-{tag}.md'
    version_readme = f'README-{tag}.md'
    readme = _existing(root, 'README.md')
    text = _decode(readme) if readme is not None else ''
    blocks = _blocks(text)
    separate = [name for name in (legacy, version_readme) if _existing(root, name, MAX_NOTES) is not None]
    require(len(separate) <= 1, 'Two standalone notes files already claim this exact version; review them manually.')
    managed = blocks.get(tag.casefold())
    unmarked = _unmarked_heading(text, tag, blocks)
    if layout == SEPARATE:
        require(managed is None and not unmarked,
                'README already has a section for this version. Keep the single layout for this version or review a manual migration.')
        filename = separate[0] if separate else version_readme
        old = _existing(root, filename, MAX_NOTES)
        newline = '\r\n' if old is not None and b'\r\n' in old else '\n'
        body = notes.replace('\n', newline) + newline
        candidate = (b'\xef\xbb\xbf' if old is not None and old.startswith(b'\xef\xbb\xbf') else b'') + body.encode('utf-8')
        require(len(candidate) <= MAX_NOTES, 'Standalone release notes exceed 64 KiB.')
        return Proposal(root, filename, old, candidate, tag, layout,
                        'Review the separate version file; other documentation is unchanged.')
    require(not separate, 'A standalone notes file already exists for this exact version. Keep the separate layout for it or migrate manually; no historical file will be deleted.')
    require(not unmarked, 'An existing README heading names this version outside a DPB version section. Review it manually to avoid duplicating notes.')
    newline = '\r\n' if readme is not None and b'\r\n' in readme else '\n'
    content = notes.replace('\n', newline)
    # Keep the exact version in a visible Markdown heading, unless supplied by the notes author.
    first = content.splitlines()[0]
    if not re.match(r'^\s{0,3}#{1,6}\s+', first) or not re.search(re.escape(tag[1:] if tag[:1] in ('v','V') else tag), first, re.I):
        content = f'## Release {tag}' + newline + newline + content
    require(len(content.encode('utf-8')) <= MAX_NOTES, 'Release notes including heading exceed 64 KiB.')
    block = f'{MARK}{tag} BEGIN -->{newline}{content}{newline}{MARK}{tag} END -->{newline}'
    if managed is None:
        separator = '' if not text else (newline if text.endswith(('\r','\n')) else newline + newline)
        proposal = text + separator + block
    else:
        start, end, _, _ = managed
        proposal = text[:start] + block + text[end:]
    candidate = (b'\xef\xbb\xbf' if readme is not None and readme.startswith(b'\xef\xbb\xbf') else b'') + proposal.encode('utf-8')
    require(len(candidate) <= MAX_README, 'Candidate README exceeds 2 MiB; review manually.')
    return Proposal(root, 'README.md', readme, candidate, tag, layout,
                    'Append or replace only this explicitly marked version section; other content stays intact.')


def _sha(raw):
    return hashlib.sha256(raw).hexdigest() if raw is not None else None


def export(proposal, root, profile, layout, notes, parent):
    # Re-evaluate the entire decision, including alternate note files and version headings.
    current = preview(root, profile, layout, notes)
    require(current == proposal, 'Documentation changed after preview. Reopen and review again.')
    if proposal.candidate == proposal.original:
        return None
    parent = safe_local(parent)
    require(parent.is_dir() and parent != Path(parent.anchor), 'Choose an existing local output folder.')
    require(not parent.resolve().is_relative_to(proposal.root.resolve()), 'Choose an output folder outside the project.')
    output = Path(tempfile.mkdtemp(prefix='DPB-Documentation-', dir=parent))
    with (output / proposal.filename).open('xb') as stream:
        stream.write(proposal.candidate)
    receipt = {'schema':'dpb-documentation-review-v1','target':proposal.filename,
               'version':proposal.version,'layout':proposal.layout,
               'original_sha256':_sha(proposal.original),'candidate_sha256':_sha(proposal.candidate),
               'source_written':False,'publication_performed':False}
    with (output / 'Documentation-Review.json').open('x', encoding='utf-8') as stream:
        json.dump(receipt, stream, indent=2)
        stream.write('\n')
    return output


def _review(profile, selected):
    source = ask(f'Project folder [{selected or "enter a path"}] (Enter uses shown path or cancels): ')
    root = Path(source.strip('"')) if source else selected
    if not root:
        return
    notes_choice = choose([('profile', 'Use saved release notes from this version'),
                           ('file', 'Use a reviewed UTF-8 Markdown notes file')])
    if notes_choice is None:
        return
    if notes_choice == 'file':
        path = ask('Local notes file (Enter cancels): ')
        if not path:
            return
        notes = _decode(_read(Path(path.strip('"')), MAX_NOTES))
    else:
        notes = profile['meta'].get('notes', '')
    layout = style(profile)
    plan = preview(root, profile, layout, notes)
    print(f'Proposed documentation: {plan.filename} | {plan.version} | {LABELS[layout]}')
    print(plan.message)
    if plan.candidate == plan.original:
        print('No change: the exact documentation is already present.')
        return
    diff = list(difflib.unified_diff(_decode(plan.original or b'').splitlines(),
                                     _decode(plan.candidate).splitlines(),
                                     fromfile='existing/' + plan.filename, tofile='candidate/' + plan.filename,
                                     lineterm=''))
    shown = '\n'.join(diff[:200])
    print(shown[:32000])
    if len(diff) > 200 or len(shown) > 32000:
        print('Preview truncated; inspect the complete exported candidate before applying it.')
    print('Inspect for private paths, credentials and personal information before using these notes publicly.')
    print('This only exports a private review copy. The original project and old notes are not changed, deleted, committed or published.')
    folder = ask('Existing output folder outside the project (Enter cancels): ')
    if not folder or ask('Type EXPORT README to save the reviewed documentation copy: ') != 'EXPORT README':
        print('Cancelled. No documentation exported.')
        return
    result = export(plan, root, profile, layout, notes, Path(folder.strip('"')))
    if result is not None:
        print('Saved to folder: ' + str(result))
        print('Review exact hashes in Documentation-Review.json. Apply and commit separately if approved.')


def menu(profile, selected=None):
    while True:
        try:
            current = style(profile)
        except (OSError, ValueError, TypeError, KeyError):
            print('Documentation preference could not be read; no files were changed.')
            return
        try:
            print(f'\nRelease documentation | {profile["meta"]["name"]} | {profile["meta"]["version"]}')
            print('Current app preference: ' + LABELS[current])
            action = choose([('style', 'Change README layout for this application'),
                             ('review', 'Preview and export version documentation update')])
            if action is None:
                return
            if action == 'style':
                pick = choose([(key, value) for key, value in LABELS.items()])
                if pick is not None and pick != current:
                    if ask('Type SAVE LAYOUT to save this local preference (Enter cancels): ') == 'SAVE LAYOUT':
                        set_style(profile, pick)
                        print('Preference saved for this application, including future version profiles. Existing files are unchanged.')
            elif action == 'review':
                _review(profile, selected)
        except (EOFError, KeyboardInterrupt):
            return
        except (OSError, ValueError, TypeError, KeyError) as exc:
            print('Documentation review stopped: ' + (str(exc) if isinstance(exc, ValueError) else 'could not read or save a local file.'))
