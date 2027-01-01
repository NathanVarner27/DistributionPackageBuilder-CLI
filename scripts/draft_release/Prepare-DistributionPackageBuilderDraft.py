"""Preview a DPB release draft; when explicitly approved, create an unpublished draft."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import tomllib
import zipfile
from pathlib import Path

SLUG = 'NathanVarner27/DistributionPackageBuilder-CLI'
REPOSITORY_ID = 1486676457
REPO = 'github.com/' + SLUG
LIMIT = 125 * 1024**2
MANIFEST = 'SHA256SUMS.txt'
LICENSE = re.compile(r'licenses/[A-Za-z0-9][A-Za-z0-9_.-]*\.(?:txt|md)\Z')
ROOT = {'THIRD-PARTY-NOTICES.txt', 'WINDOWS-QUICK-START.txt'}
APACHE_SHA = 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30'
LEGACY_MIT_SHA = 'cadbc88648a656d32ff4a289fa1030086df79cabfe2dcfe7ef845adb5004881b'
VERSION = re.compile(r'(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}\Z')
SHA = re.compile(r'[0-9a-f]{40}\Z')


def filenames(version):
    if not VERSION.fullmatch(version):
        raise ValueError('Expected a three-part stable version')
    v = 'v' + version
    return (f'DistributionPackageBuilder-{v}-Source.zip',
            f'Distribution-Package-Builder-{v}-Windows-x64.exe',
            f'DistributionPackageBuilder-{v}-Windows-x64-Portable.zip')


def hashed(file):
    h = hashlib.sha256()
    while chunk := file.read(1024 * 1024):
        h.update(chunk)
    return h.hexdigest()


def digest(path):
    with path.open('rb') as f:
        return hashed(f)


def file_info(path, max_size):
    s = path.lstat()
    if (not stat.S_ISREG(s.st_mode) or getattr(s, 'st_file_attributes', 0) & 0x400
            or not 0 < s.st_size <= max_size):
        raise ValueError(f'Not an ordinary file of the expected size: {path.name}')
    return s


def snapshot(assets, review, names):
    if {p.name for p in assets.iterdir()} != {*names, MANIFEST}:
        raise ValueError('ReleaseAssets must contain exactly the three versioned files and SHA256SUMS.txt')
    for n in (*names, MANIFEST):
        path = assets/n
        file_info(path, 65536 if n == MANIFEST else LIMIT)
        shutil.copyfile(path, review/n)
        file_info(review/n, 65536 if n == MANIFEST else LIMIT)
    expected = {}
    for line in (review/MANIFEST).read_text(encoding='ascii').splitlines():
        row = re.fullmatch(r'([0-9a-fA-F]{64})  ([A-Za-z0-9_.-]+)', line)
        if row is None or row[2] in expected or row[2] not in names:
            raise ValueError('Invalid or duplicate checksum entry')
        expected[row[2]] = row[1].lower()
    if set(expected) != set(names) or any(digest(review/n) != h for n, h in expected.items()):
        raise ValueError('Release asset checksum mismatch')
    expected[MANIFEST] = digest(review/MANIFEST)
    return expected


def zip_rows(z, maximum):
    entries = z.infolist()
    if not 0 < len(entries) <= maximum or sum(x.file_size for x in entries) > 150 * 1024**2:
        raise ValueError('ZIP inventory exceeds limits')
    known, files = set(), {}
    for item in entries:
        name = item.filename.replace(chr(92), '/').rstrip('/')
        if (any(not p or p in ('.', '..') or p.endswith(('.', ' ')) or ':' in p
                for p in name.split('/')) or name.casefold() in known
                or stat.S_ISLNK(item.external_attr >> 16)
                or item.create_system == 0 and item.external_attr & 0x400):
            raise ValueError(f'Unsafe or duplicate ZIP entry: {name}')
        known.add(name.casefold())
        if not item.is_dir():
            files[name] = item
    return files


def reviewed_notes(z, entries, version):
    """Exact version only. Preserve legacy files; require unambiguous source."""
    tag = 'v' + version
    named = [name for name in (f'RELEASE_NOTES-{tag}.md', f'README-{tag}.md')
             if name in entries]
    if len(named) > 1:
        raise ValueError('Multiple standalone notes files claim this version')
    body = None
    # Marked sections are the explicit opt-in to a single README. An ordinary
    # legacy README with no markers is not interpreted or sent as release notes.
    if 'README.md' in entries:
        if entries['README.md'].file_size > 2 * 1024**2:
            raise ValueError('README exceeds the local notes review size limit')
        else:
            raw = z.read(entries['README.md'])
            if b'<!-- DPB RELEASE NOTES ' in raw:
                text = raw.decode('utf-8-sig')
                pattern = re.compile(r'^<!-- DPB RELEASE NOTES ([A-Za-z0-9][A-Za-z0-9.+_-]{0,70}) (BEGIN|END) -->$')
                offset = 0
                current = None
                seen = set()
                for line in text.splitlines(keepends=True):
                    label = line.rstrip('\r\n')
                    if '<!-- DPB RELEASE NOTES ' in label:
                        marker = pattern.fullmatch(label)
                        if not marker:
                            raise ValueError('Malformed README release-note marker')
                        key, action = marker.groups()
                        key = key.casefold()
                        if action == 'BEGIN':
                            if current is not None or key in seen:
                                raise ValueError('Duplicate or nested README version sections')
                            current = key, offset + len(line)
                            seen.add(key)
                        else:
                            if current is None or current[0] != key:
                                raise ValueError('Unmatched README version section')
                            if key == tag.casefold():
                                body = text[current[1]:offset].encode('utf-8')
                            current = None
                    offset += len(line)
                if current is not None:
                    raise ValueError('Incomplete README version section')
    if body is not None and named:
        raise ValueError('README and standalone notes both claim this version')
    if body is None and named:
        note = entries[named[0]]
        if not 0 < note.file_size <= 65536:
            raise ValueError('Missing or oversized reviewed release notes: ' + named[0])
        body = z.read(note)
    if body is None or not 0 < len(body) <= 65536 or not body.strip():
        raise ValueError('Missing or oversized reviewed release notes for ' + tag)
    text = body.decode('utf-8-sig')
    if re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]', text):
        raise ValueError('Control characters in reviewed release notes')
    return body


def source_checks(candidate, reference, version, commit):
    with zipfile.ZipFile(candidate) as z, zipfile.ZipFile(reference) as expected:
        a, b = zip_rows(z, 5000), zip_rows(expected, 5000)
        if z.comment != commit.encode('ascii') or expected.comment != z.comment or set(a) != set(b):
            raise ValueError('Source ZIP does not identify or contain the exact tested commit')
        for n in a:
            with z.open(a[n]) as x, expected.open(b[n]) as y:
                if hashed(x) != hashed(y):
                    raise ValueError(f'Source differs from the tested commit: {n}')
        if tomllib.loads(z.read(a['pyproject.toml']).decode('utf-8'))['project']['version'] != version:
            raise ValueError('Project version does not match the requested release')
        return reviewed_notes(z, a, version)


def portable_checks(portable, exe_name, exe_hash):
    with zipfile.ZipFile(portable) as z:
        rows = zip_rows(z, 100)
        names = set(rows)
        licenses = names - ROOT - {exe_name}
        if (not ROOT|{exe_name} <= names or not licenses
                or any(not LICENSE.fullmatch(n) for n in licenses)):
            raise ValueError('Portable ZIP lacks expected notices, licenses, or EXE')
        if any(not 0 < rows[n].file_size <= 1024**2 for n in ROOT | licenses):
            raise ValueError('Empty or oversized notice or license')
        with z.open(rows[exe_name]) as f:
            if f.read(2) != b'MZ':
                raise ValueError('Portable executable does not have a Windows EXE header')
        with z.open(rows[exe_name]) as f:
            if hashed(f) != exe_hash:
                raise ValueError('Portable EXE differs from the standalone EXE')
        if z.testzip() is not None:
            raise ValueError('Portable ZIP readback failed')


def current_package_text(source, portable, version):
    """Check release-facing text and match the packaged project license to source."""
    app_license = 'licenses/DistributionPackageBuilder-LICENSE.txt'
    with zipfile.ZipFile(source) as src, zipfile.ZipFile(portable) as z:
        if 'LICENSE' not in src.namelist() or app_license not in z.namelist():
            raise ValueError('Missing source or portable project license')
        if not 0 < src.getinfo('LICENSE').file_size <= 2**20:
            raise ValueError('Unexpected source project license size')
        def normalized(data):
            return data.replace(b'\r\n', b'\n').strip()
        if normalized(src.read('LICENSE')) != normalized(z.read(app_license)):
            raise ValueError('Portable project license differs from source LICENSE')
        if tuple(map(int, version.split('.'))) >= (0, 4, 4):
            required = {
                'NOTICE': 'licenses/DistributionPackageBuilder-NOTICE.txt',
            }
            if 'LICENSE-MIT.txt' in src.namelist():
                required['LICENSE-MIT.txt'] = 'licenses/DistributionPackageBuilder-LICENSE-MIT.txt'
            elif 'licenses/DistributionPackageBuilder-LICENSE-MIT.txt' in z.namelist():
                raise ValueError('Unexpected separate prior license companion; use the source NOTICE')
            project = tomllib.loads(src.read('pyproject.toml').decode('utf-8'))['project']
            if (project.get('license') != 'Apache-2.0'
                    or hashlib.sha256(src.read('LICENSE').replace(b'\r\n', b'\n')).hexdigest() != APACHE_SHA):
                raise ValueError('The reviewed source must include the exact Apache-2.0 license and metadata')
            for source_name, packaged_name in required.items():
                if (source_name not in src.namelist() or packaged_name not in z.namelist()
                        or not 0 < src.getinfo(source_name).file_size <= 2**20
                        or not 0 < z.getinfo(packaged_name).file_size <= 2**20
                        or src.read(source_name) != z.read(packaged_name)):
                    raise ValueError(f'Portable license companion missing or differs from source: {source_name}')
            if 'LICENSE-MIT.txt' in required:
                legacy = src.read('LICENSE-MIT.txt').replace(b'\r\n', b'\n')
            else:
                legacy = src.read('NOTICE').replace(b'\r\n', b'\n').partition(
                    b'Prior-release attribution (historical terms; DPB is now Apache-2.0)\n\n'
                )[2]
            if hashlib.sha256(legacy).hexdigest() != LEGACY_MIT_SHA:
                raise ValueError('Legacy MIT copyright and notice were not preserved')
        notices = z.read('THIRD-PARTY-NOTICES.txt').splitlines()
        quick = z.read('WINDOWS-QUICK-START.txt').splitlines()
        expected_notice = f'Third-party notices for Distribution Package Builder v{version} (Windows x64)'
        expected_quick = f'Distribution Package Builder {version} | Windows x64'
        if not notices or notices[0].decode('utf-8-sig') != expected_notice:
            raise ValueError('Packaged notices heading does not identify the candidate version')
        if not quick or quick[0].decode('utf-8-sig') != expected_quick:
            raise ValueError('Packaged quick-start does not identify the candidate version')


def command(args, cwd=None, timeout=120):
    result = subprocess.run([str(v) for v in args], cwd=cwd, capture_output=True,
                            timeout=timeout, encoding='utf-8', errors='replace')
    if result.returncode:
        raise ValueError(result.stderr.strip() or 'Git or GitHub command failed')
    return result.stdout


def git_archive(git, repo, commit, destination):
    actual = command([git, '-C', repo, 'rev-parse', '--verify', commit+'^{commit}']).strip()
    if actual != commit:
        raise ValueError('The exact commit is not available locally')
    command([git, '-C', repo, 'archive', '--format=zip', '--output='+str(destination), commit])


class GitHub:
    def __init__(self, gh, cwd):
        self.gh, self.cwd = gh, cwd

    def call(self, args, timeout=120):
        return command([self.gh, *args], cwd=self.cwd, timeout=timeout)

    def api(self, path, *flags):
        return json.loads(self.call(['api', '--hostname', 'github.com', *flags, path]))

    def verify_repo(self, *, expected_private):
        data = self.api(f'repos/{SLUG}')
        visibility = 'private' if expected_private else 'public'
        if (data.get('full_name', '').casefold() != SLUG.casefold()
                or data.get('id') != REPOSITORY_ID
                or data.get('private') is not expected_private):
            raise ValueError(f'The intended {visibility} repository could not be verified')

    def checks(self, commit):
        runs = json.loads(self.call(['run', 'list', '--repo', REPO, '--workflow', 'ci.yml',
                                    '--branch', 'main', '--event', 'push', '--commit', commit,
                                    '--limit', '1', '--json', 'headSha,status,conclusion,url']))
        if not runs or (runs[0].get('headSha'), runs[0].get('status'), runs[0].get('conclusion')) != (
                commit, 'completed', 'success'):
            raise ValueError('No successful main-branch CI run for this exact commit')
        return runs[0]['url']

    def releases(self, tag):
        pages = self.api(f'repos/{SLUG}/releases?per_page=100', '--paginate', '--slurp')
        if not isinstance(pages, list) or any(not isinstance(p, list) for p in pages):
            raise ValueError('Could not read existing releases and drafts')
        return [r for page in pages for r in page if r.get('tag_name', '').casefold() == tag.casefold()]

    def target_allowed(self, git, tag, commit):
        if self.releases(tag):
            return 'this version already has a release or draft'
        check = subprocess.run([git, 'ls-remote', '--exit-code', '--refs',
                                f'https://github.com/{SLUG}.git', f'refs/tags/{tag}'],
                               cwd=self.cwd, capture_output=True, timeout=90)
        if check.returncode == 0:
            return 'this tag already exists'
        if check.returncode != 2:
            raise ValueError('Could not establish whether this tag already exists')
        data = self.api(f'repos/{SLUG}/compare/{commit}...main')
        if data.get('merge_base_commit', {}).get('sha') != commit:
            raise ValueError('The requested commit is not an ancestor of main')
        return None

    def verified_objects(self, tag, commit, tag_object):
        def require_ref():
            ref = self.api(f'repos/{SLUG}/git/ref/tags/{tag}', '--method', 'GET')
            obj = ref.get('object') or {}
            if (ref.get('ref'), obj.get('type'), obj.get('sha')) != (
                    f'refs/tags/{tag}', 'tag', tag_object):
                raise ValueError('GitHub does not have the exact reviewed annotated tag')

        def signed(obj, kind):
            verification = obj.get('verification') or {}
            if verification.get('verified') is not True or verification.get('reason') != 'valid':
                raise ValueError(f'GitHub has not verified the exact {kind} signature')

        require_ref()
        annotated = self.api(f'repos/{SLUG}/git/tags/{tag_object}', '--method', 'GET')
        target = annotated.get('object') or {}
        if (annotated.get('sha'), annotated.get('tag'), target.get('type'), target.get('sha')) != (
                tag_object, tag, 'commit', commit):
            raise ValueError('Annotated tag does not point directly to the reviewed commit')
        signed(annotated, 'tag')
        source = self.api(f'repos/{SLUG}/git/commits/{commit}', '--method', 'GET')
        if source.get('sha') != commit:
            raise ValueError('GitHub returned a different source commit')
        signed(source, 'commit')
        require_ref()

    def signed_target_allowed(self, tag, commit, tag_object):
        if self.releases(tag):
            return 'this version already has a release or draft; inspect it instead of retrying'
        data = self.api(f'repos/{SLUG}/compare/{commit}...main')
        if data.get('merge_base_commit', {}).get('sha') != commit:
            raise ValueError('The requested commit is not an ancestor of main')
        self.verified_objects(tag, commit, tag_object)
        return None

    def create(self, tag, commit, title, notes, expected, *, tag_object=None):
        args = ['release', 'create', tag, *expected.keys(), '--draft', '--target', commit,
                '--title', title, '--notes-file', str(notes), '--repo', REPO]
        if tag_object:
            args.append('--verify-tag')
        print(self.call(args, timeout=600).strip())
        matches = self.releases(tag)
        if len(matches) != 1:
            raise ValueError('Could not verify a unique draft; inspect GitHub before retrying')
        release = matches[0]
        assets = release.get('assets', [])
        if (release.get('draft') is not True or (not tag_object and release.get('target_commitish') != commit)
                or len(assets) != len(expected)
                or {a.get('name'): (a.get('digest'), a.get('size'), a.get('state')) for a in assets}
                != {n: ('sha256:'+h, (self.cwd/n).stat().st_size, 'uploaded') for n,h in expected.items()}):
            raise ValueError('Draft or hosted digests did not match; inspect GitHub before retrying')
        if tag_object:
            self.verified_objects(tag, commit, tag_object)
        print('PASS: Exact commit and all four hosted asset digests verified. Release is still a draft.')
        print(release['html_url'])


def run(args):
    names = filenames(args.version)
    if not SHA.fullmatch(args.commit):
        raise ValueError('Use the full lowercase commit SHA')
    tag = 'v'+args.version
    local = getattr(args, 'local_review', False)
    public = getattr(args, 'public_destination', False)
    signed_tag_object = getattr(args, 'require_verified_tag_object', None)
    if signed_tag_object is not None and (not SHA.fullmatch(signed_tag_object) or local):
        raise ValueError('Strict GitHub signing needs a full tag object SHA and a hosted preview or draft')
    if local and args.create_draft:
        raise ValueError('Local review cannot create a draft')
    if local and public:
        raise ValueError('Local review cannot select a hosted destination')
    git = shutil.which('git')
    gh = None if local else shutil.which('gh')
    if not git or (not local and not gh):
        raise ValueError('Git must be available; hosted draft operations also require authenticated GitHub CLI')
    repo, assets = args.repo.resolve(strict=True), args.assets.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='DPB-Draft-') as temp:
        stage = Path(temp)
        expected = snapshot(assets, stage, names)
        ref = stage/'Verified-Git-Archive.zip'
        git_archive(git, repo, args.commit, ref)
        notes = stage/'Reviewed-Release-Notes.md'
        notes.write_bytes(source_checks(stage/names[0], ref, args.version, args.commit))
        portable_checks(stage/names[2], names[1], expected[names[1]])
        current_package_text(stage/names[0], stage/names[2], args.version)
        print('PASS: Four files verified; exact source commit and matching portable EXE confirmed.')
        if local:
            print(f'Local release review: {tag} | source commit {args.commit}')
            for n,h in expected.items():
                print(f'{h}  {n}')
            print('PASS: Packaged project license matches source; notices and quick-start name this version.')
            print('Local integrity only. CI, signing, redistribution rights and provider approval are separate.')
            print('No network request, upload, publication, or installation was performed.')
            return
        remote = GitHub(gh, stage)
        remote.verify_repo(expected_private=not public)
        ci = remote.checks(args.commit)
        def check_target():
            if signed_tag_object:
                return remote.signed_target_allowed(tag, args.commit, signed_tag_object)
            return remote.target_allowed(git, tag, args.commit)

        blocked = check_target()
        visibility = 'Public' if public else 'Private'
        print(f'{visibility} destination: {SLUG}\nTag: {tag}\nCommit: {args.commit}\nCI: {ci}')
        for n, h in expected.items():
            print(f'{h}  {n}')
        print(f'Release notes: exact {tag} section or standalone Markdown file from tested commit')
        if not blocked:
            print('GitHub verified both exact signatures.' if signed_tag_object else
                  'WARNING: GitHub signatures are not required or checked in this draft mode.')
        if blocked:
            if args.create_draft:
                raise ValueError(f'Upload blocked: {blocked}')
            print(f'PASS: Upload blocked because {blocked}. Preview only; no changes made.')
            return
        if not args.create_draft:
            print('PASS: Preview only; no changes made.')
            return
        print('Confirm only after reviewing release notes and scanning the staged candidates.')
        approval = f'CREATE PUBLIC REPO DRAFT {tag}' if public else f'CREATE DRAFT {tag}'
        if input(f'Type {approval} to upload four files to an unpublished draft: ') != approval:
            print('Cancelled. Nothing uploaded.')
            return
        remote.verify_repo(expected_private=not public)
        if check_target():
            raise ValueError('The destination changed during review. Nothing was uploaded')
        if any(digest(stage/n) != h for n,h in expected.items()):
            raise ValueError('Staged files changed during review. Nothing was uploaded')
        if signed_tag_object:
            remote.create(tag, args.commit, f'Distribution Package Builder {tag}', notes, expected,
                          tag_object=signed_tag_object)
        else:
            remote.create(tag, args.commit, f'Distribution Package Builder {tag}', notes, expected)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', required=True, type=Path, help='Local Git repository with the tested commit')
    p.add_argument('--assets', required=True, type=Path, help='ReleaseAssets folder containing four files')
    p.add_argument('--version', required=True)
    p.add_argument('--commit', required=True)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--local-review', action='store_true', help='Verify local files without GitHub or uploads')
    mode.add_argument('--create-draft', action='store_true', help='Offer explicit approval to create an unpublished draft')
    p.add_argument('--public-destination', action='store_true',
                   help='Require the approved repository to be public; drafts remain unpublished')
    p.add_argument('--require-verified-tag-object', metavar='SHA',
                   help='Require GitHub to verify an existing annotated tag and the exact source commit')
    try:
        run(p.parse_args())
    except (OSError, ValueError, KeyError, TypeError, EOFError, subprocess.SubprocessError, zipfile.BadZipFile) as e:
        raise SystemExit(f'Stopped: {e}. If you approved an upload, inspect GitHub before retrying.') from None


if __name__ == '__main__':
    main()
