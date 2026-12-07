"""Windows-only GPB -> ProjectShell source-package acceptance.

Build and verify a local source ZIP; extract and run Windows PowerShell tests.
Never publish, install into the user's profile, or execute an installer EXE.
The separately compiled Windows installer package requires another acceptance gate.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from gpb.builders import build_zip, verify_artifact

PINNED = "447fddfca8c69ab6dacf38d91f5a01762c719019"
REQUIRED = {
    "Install-ProjectShell.ps1",
    "ProjectShell.ps1",
    "ProjectShell.Workspaces.ps1",
    "Diagnose-Launch.ps1",
    "README.md",
    "LICENSE",
    "tests/Test-Source.ps1",
    "tests/Test-Workspaces.ps1",
    "native/InstallLauncher.c",
    "native/kernel32.def",
    "native/user32.def",
    "scripts/build-native-installer.sh",
    "scripts/check-installer-pe.py",
}

def run(argv: list[str], *, cwd: Path | None = None, timeout: int = 180, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(argv, cwd=cwd, text=True, capture_output=True, timeout=timeout, env=env)
    if result.returncode:
        raise RuntimeError(
            f"{argv[0]} failed ({result.returncode}): "
            + (result.stdout or "")[-1200:] + (result.stderr or "")[-1200:]
        )
    return result.stdout

def inspect_extract(archive: Path, target: Path) -> Path:
    with zipfile.ZipFile(archive) as z:
        bad = z.testzip()
        if bad:
            raise RuntimeError(f"ZIP CRC failed: {bad}")
        items = z.infolist()
        names = [x.filename for x in items]
        if len(names) != len(set(names)):
            raise RuntimeError("Duplicate ZIP members")
        for member in items:
            item = member.filename
            rel = PurePosixPath(item)
            if (item.startswith(("/", "\\")) or "\\" in item or len(rel.parts) < 2
                or rel.parts[0] != "ProjectShell" or any(p in (".", "..") for p in rel.parts)
                or (member.external_attr >> 16) & 0o170000 == 0o120000):
                raise RuntimeError("Unsafe package member: " + item)
        files = {"/".join(PurePosixPath(n).parts[1:]) for n in names}
        if not REQUIRED.issubset(files):
            raise RuntimeError("Package missing: " + ", ".join(sorted(REQUIRED - files)))
        if any(x.startswith((".git/", ".github/")) or x.lower().endswith((".exe", ".dll", ".pfx")) for x in files):
            raise RuntimeError("Source ZIP improperly contains GitHub metadata or executable")
        z.extractall(target)
    return target / "ProjectShell"

def main() -> int:
    if sys.platform != "win32":
        raise RuntimeError("Windows-only integration test; unsupported on other operating systems")
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--expected-commit", default=PINNED)
    args = parser.parse_args()
    repo = args.repo.resolve(strict=True)
    out = args.out.resolve()
    if repo.name.lower() != "projectshell" or not (repo / ".git").exists():
        raise RuntimeError("Expected a ProjectShell Git checkout named ProjectShell")
    if out.is_relative_to(repo) or out.exists():
        raise RuntimeError("Choose a NEW output directory outside ProjectShell checkout")
    sha = run(["git", "-C", str(repo), "rev-parse", "HEAD"]).strip()
    if sha != args.expected_commit:
        raise RuntimeError(f"ProjectShell Git commit differs: {sha} != {args.expected_commit}")
    if run(["git", "-C", str(repo), "status", "--porcelain"]).strip():
        raise RuntimeError("Refusing to package modified ProjectShell checkout")
    out.mkdir(parents=True)
    record = build_zip(repo, out)
    archive = Path(record["artifact"])
    result = verify_artifact(out / (archive.name + ".manifest.json"))
    if result["status"] != "VERIFIED" or result["sha256"] != record["sha256"]:
        raise RuntimeError("GPB SHA-256 manifest validation failed")
    with tempfile.TemporaryDirectory(prefix="GPB-ProjectShell-Windows-") as temp:
        extracted = inspect_extract(archive, Path(temp))
        ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        if not ps.is_file():
            raise RuntimeError("Windows PowerShell 5.1 not available")
        engines = [("Windows PowerShell 5.1", str(ps))]
        ps7 = shutil.which("pwsh.exe")
        if ps7:
            engines.append(("PowerShell 7", ps7))
        child_env = os.environ.copy()
        # A pwsh parent can export a PS7-only PSModulePath, hiding Windows PowerShell 5.1's
        # standard modules (including Microsoft.PowerShell.Utility/Get-FileHash).
        child_env.pop("PSModulePath", None)
        for label, engine in engines:
            for test in ("tests/Test-Source.ps1", "tests/Test-Workspaces.ps1"):
                print(f"RUN: {label} - {test}", flush=True)
                run([engine, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                     "-File", str(extracted / test)], cwd=extracted, env=child_env)
            print("PASS: " + label + " ProjectShell ZIP tests", flush=True)
    if run(["git", "-C", str(repo), "status", "--porcelain"]).strip():
        raise RuntimeError("ProjectShell checkout changed during packaging")
    print(json.dumps({
        "status": "GPB_PROJECTSHELL_SOURCE_PACKAGE_VERIFIED",
        "source_commit": sha,
        "artifact": str(archive),
        "manifest": str(out / (archive.name + ".manifest.json")),
        "sha256": record["sha256"],
        "windows_test_engines": [name for name, _ in engines],
        "installable_exe_included": False,
        "published": False,
        "note": "Windows installer EXE, desktop shortcuts and UAC are NOT validated by source ZIP tests",
    }, indent=2))
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("GPB_PROJECTSHELL_PACKAGE_FAILED: " + str(exc), file=sys.stderr)
        sys.exit(1)
