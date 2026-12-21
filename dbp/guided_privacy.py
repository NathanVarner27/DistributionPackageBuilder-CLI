"""Inspect reviewed release ZIPs and PyInstaller payloads without running them."""
import getpass
import io
import os
from pathlib import Path
import sys
import zipfile


MAX_ENTRY = 125 * 1024**2
MAX_TOTAL = 1024 * 1024**2


def scan(assets, markers, reader):
    needles = [s.encode(enc) for s in markers if s
               for enc in ('utf-8', 'utf-16-le', 'utf-16-be')]
    count = modules = total = 0

    def check(data):
        nonlocal count, total
        count += 1
        total += len(data)
        if len(data) > MAX_ENTRY or total > MAX_TOTAL:
            raise ValueError('Privacy scan exceeds its local inspection limit.')
        lowered = data.lower().replace(b'\\', b'/')
        for duplicate, single in ((b'//', b'/'), (b'/\0/\0', b'/\0'), (b'\0/\0/', b'\0/')):
            while duplicate in lowered:
                lowered = lowered.replace(duplicate, single)
        if any(marker in lowered for marker in needles):
            raise ValueError(f'Selected private marker found in scan item {count}.')

    def check_zip(archive):
        with zipfile.ZipFile(archive) as z:
            check(z.comment)
            for item in z.infolist():
                if item.file_size > MAX_ENTRY or total + item.file_size > MAX_TOTAL:
                    raise ValueError('Privacy scan ZIP limit exceeded.')
                check(item.filename.encode('utf-8'))
                check(z.read(item))

    for path in sorted(assets.iterdir()):
        check(path.name.encode('utf-8'))
        check(path.read_bytes())
        if path.suffix.lower() == '.zip':
            check_zip(path)
        elif path.suffix.lower() == '.exe':
            archive = reader(str(path))
            for name, entry in archive.toc.items():
                check(name.encode('utf-8'))
                if entry[2] > MAX_ENTRY or total + entry[2] > MAX_TOTAL:
                    raise ValueError('Privacy scan executable inspection limit exceeded.')
                payload = archive.extract(name)
                check(payload)
                if name.lower() == 'base_library.zip':
                    check_zip(io.BytesIO(payload))
                if entry[-1] == 'z':
                    pyz = archive.open_embedded_archive(name)
                    for module in pyz.toc:
                        check(module.encode('utf-8'))
                        raw = pyz.extract(module, raw=True)
                        if raw is not None:
                            check(raw)
                            modules += 1
    if not modules:
        raise ValueError('No embedded Python modules were inspected.')
    return count, modules


def main():
    from PyInstaller.archive.readers import CArchiveReader

    assets, source, run = (Path(arg) for arg in sys.argv[1:])
    user = getpass.getuser().lower()
    markers = tuple(text.lower().replace('\\', '/') for text in (
        str(Path.home()) + '/', str(source) + '/', f'c:/users/{user}/', f'/home/{user}/',
        run.name, assets.parent.name,
    ))
    extra_marker = os.environ.get('DPB_PRIVATE_REVIEW_MARKER', '').strip()
    if extra_marker:
        markers += (extra_marker.lower().replace(chr(92), '/'),)
    count, modules = scan(assets, markers, CArchiveReader)
    print(f'PASS: No selected private markers in {count} checks ({modules} embedded Python modules).')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, ImportError, zipfile.BadZipFile) as problem:
        print(f'Privacy review stopped ({type(problem).__name__}). Do not upload.', file=sys.stderr)
        sys.exit(1)
