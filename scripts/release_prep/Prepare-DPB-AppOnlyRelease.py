"""Build a deterministic, Python-required DPB release from one exact Git commit.

Uses the reviewed v0.5.0 app-only Windows launchers, not a bundled Python or
standalone EXE. No installation, downloads, signing, or publication.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tomllib
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

BASELINE = "76c31bd8f8ea860ae25e19fed9b4014791e83b557921290435f798b40623c768"
LAUNCHER_SOURCE = "d62271a71ee0809c575ede053c19d4d42469071b5ba2550aab81761bf1df3805"
LAUNCHER = "85fe7aea1211da0a6c686d6f7b93b050211a8190ee80da8c01c6e6b3098212ec"
OLD_COMMIT = "3a3c03f0b5f44fd3c3d64081c28537149bd7a222"
ROOT_FILES = ("DPB-Start.py", "Open-Review-Tools.cmd", "READ-ME.txt",
              "Review Tools/review_tools.py", "Start-DPB.cmd", "dpb.exe")
LIMIT = 1024 * 1024

def sha(data):
    return hashlib.sha256(data).hexdigest()

def require(condition, message):
    if not condition:
        raise ValueError(message)

def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], timeout=120)

def read_pinned(path, digest):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 10*LIMIT,
            "Choose a bounded regular reviewed input ZIP.")
    data = path.read_bytes()
    require(sha(data) == digest, "Reviewed input ZIP hash mismatch.")
    return data

def safe_name(name):
    parts = PurePosixPath(name).parts
    require(parts and not name.startswith("/") and "\\" not in name and
            all(p not in ("", ".", "..") and not p.endswith((" ", ".")) and
                not re.search(r'[<>:"|?*\x00-\x1f]', p) and
                not re.match(r"(?i)^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)", p)
                for p in parts), "Unsafe Windows archive name.")

def archive_source(repo, commit, version):
    require(re.fullmatch(r"[0-9a-f]{40}", commit), "Exact lowercase Git SHA required.")
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "Three-part version required.")
    require(git(repo, "rev-parse", commit).decode().strip() == commit, "Source commit mismatch.")
    tree = git(repo, "ls-tree", "-rz", commit).split(b"\0")
    expected = {}
    for item in filter(None, tree):
        meta, name = item.split(b"\t", 1)
        mode, kind, oid = meta.decode().split()
        name = name.decode("utf-8")
        safe_name(name)
        require(mode in ("100644", "100755") and kind == "blob", "Linked or non-file source refused.")
        require(name.casefold() not in {n.casefold() for n in expected}, "Case-colliding source paths.")
        expected[name] = oid
    require(1 <= len(expected) <= 4000, "Unexpected source count.")
    paths = {}
    for name, oid in expected.items():
        # Git archive may rewrite CRLF according to .gitattributes; use exact blobs.
        require(int(git(repo, "cat-file", "-s", oid)) <= LIMIT, "Oversized source file.")
        body = git(repo, "cat-file", "blob", oid)
        git_hash = hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body).hexdigest()
        require(git_hash == oid, "Source bytes differ from Git blob.")
        paths[name] = body
    require(paths.keys() == expected.keys(), "Source archive differs from exact Git tree.")
    require(tomllib.loads(paths["pyproject.toml"].decode())["project"]["version"] == version,
            "pyproject.toml version mismatch.")
    require(re.search(rb'(?m)^VERSION = "'+version.encode()+rb'"\r?$', paths["dbp/core.py"]),
            "CLI version mismatch.")
    for name in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt", "PRIVACY.md", "README.md"):
        require(name in paths, "Missing release notices or README.")
    require(sum(map(len, paths.values())) <= 50*LIMIT, "Source release exceeds bound.")
    return paths

def once(data, old, new):
    require(data.count(old) == 1, "Reviewed wrapper anchor mismatch.")
    return data.replace(old, new)

def write_zip(path, entries):
    require(not path.exists(), "Archive already exists.")
    with ZipFile(path, "x", compression=ZIP_DEFLATED, compresslevel=9) as z:
        for name, body in sorted(entries.items()):
            safe_name(name)
            info = ZipInfo(name, (2026,1,1,0,0,0))
            info.compress_type = ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            z.writestr(info, body, compress_type=ZIP_DEFLATED, compresslevel=9)
    with ZipFile(path) as z:
        require(len(z.infolist()) == len(entries) and set(z.namelist()) == entries.keys()
                and all(z.read(name) == body for name, body in entries.items()),
                "Archive readback mismatch.")
    return sha(path.read_bytes())

def build(repo, commit, version, baseline, launcher_source, parent):
    repo, parent = repo.resolve(strict=True), parent.resolve(strict=True)
    require(parent.is_dir() and not parent.is_relative_to(repo), "Output parent must be outside the source checkout.")
    paths = archive_source(repo, commit, version)
    with ZipFile(io.BytesIO(read_pinned(baseline, BASELINE))) as old:
        root = {name: old.read(name) for name in ROOT_FILES}
    require(sha(root["dpb.exe"]) == LAUNCHER, "Portable launcher hash mismatch.")
    root["DPB-Start.py"] = once(root["DPB-Start.py"], b"len(manifest) != 267",
                                 f"len(manifest) != {len(paths)}".encode())
    root["DPB-Start.py"] = once(root["DPB-Start.py"], b"267 signed-source files",
                                 f"{len(paths)} source files".encode())
    root["READ-ME.txt"] = once(root["READ-ME.txt"], b"Builder 0.5.0 | Windows", f"Builder {version} | Windows".encode())
    root["READ-ME.txt"] = once(root["READ-ME.txt"], OLD_COMMIT.encode(), commit.encode())
    root["READ-ME.txt"] = once(root["READ-ME.txt"],
       b"No standalone EXE, installer, Python runtime, or external scanner is",
       b"No standalone EXE, installer, bundled Python runtime, or external scanner is")
    root["Source-Manifest.json"] = (json.dumps({name:sha(body) for name,body in sorted(paths.items())},indent=2)+"\n").encode()
    root.update({"Source/"+name:body for name,body in paths.items()})
    with ZipFile(io.BytesIO(read_pinned(launcher_source, LAUNCHER_SOURCE))) as z:
        require(set(z.namelist()) == {"DPB-Launcher.cs","LICENSE","README.txt"}, "Launcher source archive mismatch.")
        src = {n:z.read(n) for n in z.namelist()}
    src["README.txt"] = once(src["README.txt"], b"Builder 0.5.0 - app-only", f"Builder {version} - app-only".encode())
    src["README.txt"] += f"\nThe reviewed, unchanged original v0.5.0 launcher binary has SHA-256 {LAUNCHER}.\n".encode()
    target = parent / f"DPB-{version}-AppOnly-{commit[:12]}"
    target.mkdir()
    assets = target / "ReleaseAssets"; assets.mkdir()
    prefix = f"DPB-{version}"
    zipname = prefix+"-Windows-Python.zip"
    ziphash = write_zip(assets/zipname, {n:b for n,b in root.items() if n != "dpb.exe"})
    wgname = prefix+"-Windows-Python-WinGet.zip"
    wghash = write_zip(assets/wgname, root)
    srcname = prefix+"-WinGet-Launcher-Source.zip"
    srchash = write_zip(assets/srcname, src)
    sumname = prefix+"-Windows-Python.sha256.txt"
    (assets/sumname).write_bytes(f"{ziphash}  {zipname}\n".encode("ascii"))
    receipt = {"source_commit":commit, "version":version, "source_files":len(paths),
               "launcher_reused_sha256":LAUNCHER, "assets":{zipname:ziphash,wgname:wghash,srcname:srchash,
                  sumname:sha((assets/sumname).read_bytes())},
               "native_windows_execution_verified":False, "published":False}
    (target/"build-review.json").write_text(json.dumps(receipt,indent=2)+"\n",encoding="utf-8")
    return target

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for flag in ("repo","baseline","launcher-source","output"):
        parser.add_argument("--"+flag,type=Path,required=True)
    parser.add_argument("--commit",required=True)
    parser.add_argument("--version",required=True)
    a=parser.parse_args()
    folder=build(a.repo,a.commit,a.version,a.baseline,a.launcher_source,a.output)
    print("Saved to folder:",folder)
    print("PASS: exact Git source, reviewed launcher, ZIP readback. Native Windows acceptance and publication are separate.")

if __name__=="__main__":
    main()
