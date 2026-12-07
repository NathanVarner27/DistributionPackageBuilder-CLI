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
    legacy = (source / "LICENSE-MIT.txt").read_bytes()
    notice = (source / "NOTICE").read_bytes()
    if (project_license != "Apache-2.0"
            or hashlib.sha256(app.replace(b"\r\n", b"\n")).hexdigest() != APACHE_SHA
            or normalize(legacy) != normalize(reviewed[baseline_name])
            or not notice.strip() or len(notice) > 2**20):
        raise ValueError("Apache transition requires the approved Apache text, NOTICE and baseline MIT attribution.")
    if {APP_NOTICE.casefold(), LEGACY_LICENSE.casefold()} & {n.casefold() for n in reviewed}:
        raise ValueError("Baseline contains a reserved application notice path.")
    del output[baseline_name]
    output.update({APP_LICENSE: app, APP_NOTICE: notice, LEGACY_LICENSE: legacy})
    heading, sep, body = output[NOTICES].partition(b"\n")
    output[NOTICES] = (heading + sep + b"\nDPB application: Apache License 2.0. See the DPB LICENSE and NOTICE"
                       b" in licenses/. The previous MIT attribution is preserved alongside them."
                       b" Bundled components retain their own licenses.\n" + body)
    return output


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
