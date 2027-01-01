"""Prepare only the exact public v0.6.0 Chocolatey recipe; no publication."""
from pathlib import Path
from zipfile import ZipFile
import argparse
import hashlib
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from dbp import dpb_chocolatey as baseline

VERSION = "0.6.0"
ASSET = "DPB-0.6.0-Windows-Python.zip"
SHA256 = "b9eb0c9bc07063d4a2fecbd4e78ce6de13e8f8285c8972983f7514e4a7fbb7ba"
SOURCE = "98af478fc4d3463c779bd81b11015a2612093a64"

def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("Exact reviewed recipe anchor changed: " + old)
    return text.replace(old, new)

def prepare(archive, output, commit):
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("Exact recipe source commit is required.")
    head = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
    if head != commit:
        raise ValueError("Recipe source commit mismatch.")
    relative = "scripts/chocolatey/Prepare-DPB-v060.py"
    subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", commit + ":" + relative], check=True)
    subprocess.run(["git", "-C", str(ROOT), "diff", "--quiet", commit, "--", relative, "dbp/dpb_chocolatey.py"], check=True)
    if archive.name != ASSET or not archive.is_file() or archive.is_symlink() or hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256:
        raise ValueError("Use the exact public v0.6.0 ZIP.")
    with ZipFile(archive) as z:
        if not {"Start-DPB.cmd", "Source-Manifest.json"}.issubset(z.namelist()):
            raise ValueError("Reviewed ZIP payload missing.")
    nuspec = baseline.NUSPEC
    nuspec = once(nuspec, "<version>0.5.0</version>", "<version>0.6.0</version>")
    nuspec = once(nuspec, "/releases/tag/v0.5.0</releaseNotes>", "/releases/tag/v0.6.0</releaseNotes>")
    nuspec = once(nuspec, f"/blob/{baseline.SOURCE}/LICENSE", f"/blob/{SOURCE}/LICENSE")
    nuspec = once(nuspec, f"/tree/{baseline.SOURCE}</projectSourceUrl>", f"/tree/{SOURCE}</projectSourceUrl>")
    nuspec = once(nuspec, f"/blob/{baseline.RECIPE_SOURCE}/dbp/dpb_chocolatey.py", f"/blob/{commit}/scripts/chocolatey/Prepare-DPB-v060.py")
    install = once(baseline.INSTALL, "portable-0.5.0", "portable-0.6.0")
    install = once(install, baseline.URL, baseline.REPO + "/releases/download/v0.6.0/" + ASSET)
    install = once(install, baseline.CHECKSUM, SHA256)
    target = output / ("DPB-Chocolatey-" + VERSION)
    target.mkdir()
    (target / "tools").mkdir()
    for relative, contents in {"dpb.portable.nuspec": nuspec, "tools/chocolateyInstall.ps1": install, "tools/chocolateyUninstall.ps1": baseline.UNINSTALL}.items():
        (target / relative).write_text(contents, encoding="utf-8", newline="\n")
    return target

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--recipe-commit", required=True)
    args = parser.parse_args()
    print("Saved to folder: " + str(prepare(args.archive, args.output, args.recipe_commit)))
