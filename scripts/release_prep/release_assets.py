"""Local DPB release asset assembly. The caller approves dependency notices."""
from __future__ import annotations

import hashlib
import re
import shutil
import tempfile
import zipfile
from pathlib import Path

LIMIT = 125 * 1024 * 1024
LICENSE = re.compile(r"licenses/[A-Za-z0-9][A-Za-z0-9_.-]*\.(?:txt|md)\Z")
NOTICES = "THIRD-PARTY-NOTICES.txt"
QUICKSTART = "WINDOWS-QUICK-START.txt"
APP_LICENSE = "licenses/DistributionPackageBuilder-LICENSE.txt"
APP_NOTICE = "licenses/DistributionPackageBuilder-NOTICE.txt"
LEGACY_LICENSE = "licenses/DistributionPackageBuilder-LICENSE-MIT.txt"
APACHE_SHA = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
LEGACY_MIT_SHA = "cadbc88648a656d32ff4a289fa1030086df79cabfe2dcfe7ef845adb5004881b"
ATTRIBUTION_MARKER = b'Prior-release attribution (historical terms; DPB is now Apache-2.0)\n\n'
NOTICE_BUNDLE = "DPB-RELEASE-LICENSES.txt"


def names(version: str) -> tuple[str, str, str]:
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}", version):
        raise ValueError("Expected an ordinary three-part release version.")
    return (
        f"DistributionPackageBuilder-v{version}-Source.zip",
        f"Distribution-Package-Builder-v{version}-Windows-x64.exe",
        f"DistributionPackageBuilder-v{version}-Windows-x64-Portable.zip",
    )


def digest(file) -> str:
    h = hashlib.sha256()
    while chunk := file.read(1024 * 1024):
        h.update(chunk)
    return h.hexdigest()


def sha(path: Path) -> str:
    with path.open("rb") as f:
        return digest(f)


def verified_notice_files(baseline: Path, expected_sha: str) -> dict[str, bytes]:
    # Do not unpack or run the previous release. Read only its approved text.
    with baseline.open("rb") as f:
        if digest(f) != expected_sha.lower():
            raise ValueError("Reviewed portable ZIP SHA-256 does not match.")
        f.seek(0)
        with zipfile.ZipFile(f) as z:
            output = {}
            seen = set()
            for item in z.infolist():
                name = item.filename.replace("\\", "/")
                if name != NOTICES and not LICENSE.fullmatch(name):
                    continue
                if (name.casefold() in seen or not 0 < item.file_size <= 2**20
                        or len(seen) >= 64):
                    raise ValueError("Duplicate or oversized notice or license.")
                seen.add(name.casefold())
                output[name] = z.read(item)
    if NOTICES not in output or len(output) < 2:
        raise ValueError("Missing signed-off notices or licenses in the baseline.")
    return output


def versioned_notice_files(reviewed: dict[str, bytes], version: str) -> dict[str, bytes]:
    """Change only the DPB document heading; keep upstream texts byte-for-byte."""
    names(version)
    notice = reviewed.get(NOTICES, b"")
    heading, newline, body = notice.partition(b"\n")
    match = re.fullmatch(
        rb"Third-party notices for Distribution Package Builder v([0-9]+\.[0-9]+\.[0-9]+) \(Windows x64\)(\r?)",
        heading,
    )
    if not newline or not match or not body.strip():
        raise ValueError("The baseline notice heading is unexpected. Review it before reuse.")
    previous, cr = match.groups()
    version_bytes = version.encode("ascii")
    prior_ref = rb"(?<![A-Za-z0-9.])v?" + re.escape(previous) + rb"(?![A-Za-z0-9]|\.[0-9])"
    if previous != version_bytes and re.search(prior_ref, body, re.I):
        raise ValueError("The notice body names the prior app version. Review it before reuse.")
    updated = (b"Third-party notices for Distribution Package Builder v" + version_bytes
               + b" (Windows x64)" + cr + newline + body)
    return {**reviewed, NOTICES: updated}


def notice_attribution(notice: bytes) -> bytes:
    _, separator, prior = notice.replace(b"\r\n", b"\n").partition(ATTRIBUTION_MARKER)
    if not separator or hashlib.sha256(prior).hexdigest() != LEGACY_MIT_SHA:
        raise ValueError("Reviewed application license or notice differs: prior attribution")
    return prior


def apache_baseline_notice_files(reviewed: dict[str, bytes], version: str,
                                 source: Path, project_license) -> dict[str, bytes]:
    """Keep all published upstream notices and confirm the already-Apache application texts."""
    if project_license != "Apache-2.0":
        raise ValueError("The reviewed baseline requires Apache-2.0.")
    texts = {
        APP_LICENSE: (source / "LICENSE").read_bytes(),
        APP_NOTICE: (source / "NOTICE").read_bytes(),
    }
    canonical = lambda b: b.replace(b"\r\n", b"\n")
    legacy = notice_attribution(texts[APP_NOTICE])
    baseline_notice = texts[APP_NOTICE]
    if LEGACY_LICENSE in reviewed:
        # Older published packages stored this identical text as a companion.
        if canonical(reviewed[LEGACY_LICENSE]) != legacy:
            raise ValueError("Reviewed application license or notice differs: prior attribution")
        intro = canonical(baseline_notice).split(b"\n" + ATTRIBUTION_MARKER, 1)[0]
        baseline_notice = intro.replace(b'Prior-release terms and attribution are reproduced below. Earlier releases\nretain their original terms. The separately licensed npm demonstration\nretains its own MIT license.', b'Prior MIT license and attribution are preserved in LICENSE-MIT.txt. Earlier\nMIT releases retain their original terms. The separately\nlicensed npm demonstration retains its own MIT license.').replace(
            b"THIRD_PARTY_NOTICES.txt", b"THIRD-PARTY-NOTICES.txt")
    for name, data in {**texts, APP_NOTICE: baseline_notice}.items():
        if not data or name not in reviewed or canonical(reviewed[name]) != canonical(data):
            raise ValueError(f"Reviewed application license or notice differs: {name}")
    if hashlib.sha256(canonical(texts[APP_LICENSE])).hexdigest() != APACHE_SHA:
        raise ValueError("The exact approved Apache text is required.")
    output = versioned_notice_files(reviewed, version)
    old = b"Third-party components are not relicensed by the app's MIT license."
    if output[NOTICES].count(old) != 1:
        raise ValueError("Review the prior notice license wording before reuse.")
    output[NOTICES] = output[NOTICES].replace(
        old, b"Third-party components retain their own licenses.", 1)
    output.pop(LEGACY_LICENSE, None)
    return {**output, **texts}


def package_notice_files(reviewed: dict[str, bytes], version: str, source: Path,
                         project_license) -> dict[str, bytes]:
    # Never change the approved upstream files. The transition is only from the
    # application text already in the pinned baseline to the reviewed Apache text.
    matches = [n for n in reviewed if n.casefold() == APP_LICENSE.casefold()]
    if len(matches) != 1:
        raise ValueError("Expected exactly one application license in the baseline.")
    normalize = lambda b: b.replace(b"\r\n", b"\n").strip()
    app = (source / "LICENSE").read_bytes()
    baseline_name = matches[0]
    output = versioned_notice_files(reviewed, version)
    if tuple(map(int, version.split("."))) < (0, 4, 4):
        if normalize(reviewed[baseline_name]) != normalize(app):
            raise ValueError("The project license differs from the approved portable package.")
        return output
    notice = (source / "NOTICE").read_bytes()
    try:
        legacy = notice_attribution(notice)
    except ValueError as exc:
        raise ValueError("Apache transition requires the exact prior attribution in NOTICE.") from exc
    if (project_license != "Apache-2.0"
            or hashlib.sha256(app.replace(b"\r\n", b"\n")).hexdigest() != APACHE_SHA
            or normalize(legacy) != normalize(reviewed[baseline_name])
            or not notice.strip() or len(notice) > 2**20):
        raise ValueError("Apache transition requires the approved Apache text, NOTICE and baseline MIT attribution.")
    if {APP_NOTICE.casefold(), LEGACY_LICENSE.casefold()} & {n.casefold() for n in reviewed}:
        raise ValueError("Baseline contains a reserved application notice path.")
    del output[baseline_name]
    output.update({APP_LICENSE: app, APP_NOTICE: notice})
    heading, sep, body = output[NOTICES].partition(b"\n")
    output[NOTICES] = (heading + sep + b"\nDPB application: Apache License 2.0. See the DPB LICENSE and NOTICE"
                       b" in licenses/. Prior-release attribution is preserved in NOTICE."
                       b" Bundled components retain their own licenses.\n" + body)
    return output


# Exact versioned upstream text, reviewed for the pinned CPython/PyInstaller build.
SUPPLEMENTAL_DIR = Path("scripts/release_prep/supplemental_notices")
SUPPLEMENTAL_SHA256 = {
    "Expat-COPYING.txt": "31b15de82aa19a845156169a17a5488bf597e561b2c318d159ed583139b25e87",
    "mpdecimal-4.0.0-COPYRIGHT.txt": "2713324211652ce4a60e6e21e54f9dc3004299e591b0933a352f1a89c5fb53c2",
    "OpenSSL-3.5.9-AUTHORS.md": "b9f638dfc06b59c2d3b808186c3b30f713805a5db390f5b77b1703ac58acb83e",
    "XZ-5.2.5-COPYING.txt": "bcb02973ef6e87ea73d331b3a80df7748407f17efdb784b61b47e0e610d3bb5c",
    "zlib-1.3.2-LICENSE.txt": "e32ff4e00d9d94930537635291da39e7e612703334bf6fde8c7f1686fe8a45a2",
    "zlib-ng-2.2.4-LICENSE.md": "6c9f0d975b41afaa34d22f55bb8986ce69e5cb7ad327cb2b28820cd425edf5ee",
}


def add_reviewed_runtime_notices(reviewed: dict[str, bytes], source: Path) -> dict[str, bytes]:
    """Merge the six pinned notice files without replacing the historical package texts."""
    folder = source / SUPPLEMENTAL_DIR
    if folder.is_symlink() or not folder.is_dir() or {p.name for p in folder.iterdir()} != set(SUPPLEMENTAL_SHA256):
        raise ValueError("The exact six reviewed supplemental notices are required.")
    keys = {name.casefold() for name in reviewed}
    if keys & {"licenses/" + n.casefold() for n in SUPPLEMENTAL_SHA256}:
        raise ValueError("Supplemental notice would replace a previously reviewed file.")
    added = {}
    for name, digest_text in SUPPLEMENTAL_SHA256.items():
        path = folder / name
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 2**20:
            raise ValueError(f"Invalid supplemental notice: {name}")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest_text:
            raise ValueError(f"Supplemental notice SHA-256 differs: {name}")
        added["licenses/" + name] = data
    result = {**reviewed, **added}
    if sum(name.startswith("licenses/") for name in result) != 17:
        raise ValueError("The approved Windows package must carry 17 license and notice files.")
    result[NOTICES] = (reviewed[NOTICES].rstrip(b"\r\n") + b"\n\n"
                       b"Supplemental notices cover Expat, mpdecimal, OpenSSL contributors, XZ,\n"
                       b"and both separate zlib and zlib-ng components. See licenses/.\n")
    return result


def verify_notice_display(displayed: bytes, embedded: bytes) -> None:
    """Require the complete UTF-8 display. Only platform line endings are normalized."""
    normalize = lambda text: text.replace("\r\n", "\n").replace("\r", "\n")
    if normalize(displayed.decode("utf-8")) != normalize(embedded.decode("utf-8-sig")):
        raise ValueError("The executable did not display the complete reviewed notice text.")


def embedded_notices(notices: dict[str, bytes]) -> bytes:
    return b"".join(b"\n=== " + n.encode("ascii") + b" ===\n" + data + b"\n"
                    for n, data in sorted(notices.items()))


def release_quickstart(version: str) -> str:
    names(version)
    license_hint = ("Run the EXE with --licenses to display the bundled licenses and notices.\n"
                    if tuple(map(int, version.split("."))) >= (0, 4, 4) else "")
    return (
        f"Distribution Package Builder {version} | Windows x64\n\n"
        "Portable app. No installer is included. The executable is unsigned.\n"
        "Verify the ZIP against SHA256SUMS.txt, then extract it before running the EXE.\n"
        "The Microsoft Visual C++ v14 x64 Runtime is required separately:\n"
        "https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist\n"
        "Open the EXE for the menu, or pass --help for command-line options.\n"
        "Keep the bundled notices and licenses with the application.\n"
        + license_hint
    )


def assemble(version: str, source: Path, exe: Path, exe_sha: str, quickstart: Path,
             reviewed_notices: dict[str, bytes], destination: Path) -> dict[str, str]:
    source_name, exe_name, portable_name = names(version)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    if (NOTICES not in reviewed_notices or len(reviewed_notices) < 2
            or len(reviewed_notices) > 64
            or len({n.casefold() for n in reviewed_notices}) != len(reviewed_notices)
            or any(n != NOTICES and not LICENSE.fullmatch(n) for n in reviewed_notices)):
        raise ValueError("Expected approved root notices and flat license files.")
    if quickstart.stat().st_size > 1024**2 or exe.stat().st_size > LIMIT:
        raise ValueError("Quick-start guide or EXE exceeds size limit.")
    quick = quickstart.read_bytes()
    with tempfile.TemporaryDirectory(prefix=".dpb-assets-", dir=destination.parent) as tmp:
        stage = Path(tmp) / "verified"
        stage.mkdir()
        shutil.copyfile(source, stage / source_name)
        shutil.copyfile(exe, stage / exe_name)
        with zipfile.ZipFile(stage / source_name) as z:
            if not z.infolist() or z.testzip() is not None:
                raise ValueError("Source ZIP readback failed.")
        if sha(stage / exe_name) != exe_sha.lower():
            raise ValueError("EXE SHA-256 differs from the reviewed build.")
        with zipfile.ZipFile(stage / portable_name, "x", zipfile.ZIP_DEFLATED) as z:
            z.write(stage / exe_name, exe_name)
            z.writestr(QUICKSTART, quick)
            for name, content in sorted(reviewed_notices.items()):
                z.writestr(name, content)
        if (stage / portable_name).stat().st_size > LIMIT:
            raise ValueError("Portable ZIP exceeds the updater size limit.")
        with zipfile.ZipFile(stage / portable_name) as z:
            if set(z.namelist()) != {exe_name, QUICKSTART, *reviewed_notices}:
                raise ValueError("Portable ZIP members did not match the approved files.")
            with z.open(exe_name) as embedded:
                if digest(embedded) != exe_sha.lower():
                    raise ValueError("Embedded EXE differs from the standalone EXE.")
            for name, content in {QUICKSTART: quick, **reviewed_notices}.items():
                if z.read(name) != content:
                    raise ValueError(f"Portable ZIP readback differs: {name}")
        hashes = {name: sha(stage / name) for name in sorted((source_name, exe_name, portable_name))}
        sums = "".join(f"{h}  {name}\n" for name, h in hashes.items()).encode("ascii")
        (stage / "SHA256SUMS.txt").write_bytes(sums)
        if (stage / "SHA256SUMS.txt").read_bytes() != sums:
            raise ValueError("Checksum manifest readback failed.")
        stage.rename(destination)
    return hashes
