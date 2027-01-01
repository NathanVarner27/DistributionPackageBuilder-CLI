"""Prepare the exact reviewed Python-required DPB 0.5.0 Chocolatey recipe."""
from pathlib import Path
from zipfile import ZipFile
import sys
from .static_tools import regular, sha
from .distribution_center import require, ask, prompt_path

VERSION = "0.5.0"
PACKAGE = "dpb.portable"
ASSET = "DPB-0.5.0-Windows-Python.zip"
REPO = "https://github.com/NathanVarner27/DistributionPackageBuilder-CLI"
URL = f"{REPO}/releases/download/v{VERSION}/{ASSET}"
CHECKSUM = "bbe161575bc397f72258128c7f24db0bc2cb644d6117008531e07947fe515dd2"
SOURCE = "3a3c03f0b5f44fd3c3d64081c28537149bd7a222"
# This recipe was added after the application release. Link the reviewed recipe
# source, not the application source tree that predates it.
RECIPE_SOURCE = "694e449466ca4ded829e12ec26021961ee932921"

NUSPEC = f"""<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>{PACKAGE}</id>
    <version>{VERSION}</version>
    <title>Distribution Package Builder</title>
    <authors>Nathan Varner</authors>
    <owners>NathanVarner27</owners>
    <requireLicenseAcceptance>false</requireLicenseAcceptance>
    <licenseUrl>{REPO}/blob/{SOURCE}/LICENSE</licenseUrl>
    <projectUrl>{REPO}</projectUrl>
    <description>Prepare, review, and verify software release artifacts from the command line.

Installs the reviewed Windows x64 Python-required ZIP and adds the dpb command.
Requires an existing Python 3.12, 3.13, or 3.14 in a supported location; this package does not install Python or bundle a runtime.
All source licenses and notices are retained in the downloaded ZIP.</description>
    <releaseNotes>{REPO}/releases/tag/v{VERSION}</releaseNotes>
    <tags>dpb cli packaging release windows portable</tags>
    <projectSourceUrl>{REPO}/tree/{SOURCE}</projectSourceUrl>
    <packageSourceUrl>{REPO}/blob/{RECIPE_SOURCE}/dbp/dpb_chocolatey.py</packageSourceUrl>
    <docsUrl>{REPO}/blob/main/README.md</docsUrl>
    <bugTrackerUrl>{REPO}/issues</bugTrackerUrl>
  </metadata>
  <files>
    <file src="tools\\**" target="tools" />
  </files>
</package>
"""
INSTALL = f"""$ErrorActionPreference = 'Stop'
$nativeArch = $env:PROCESSOR_ARCHITEW6432
if (-not $nativeArch) {{ $nativeArch = $env:PROCESSOR_ARCHITECTURE }}
if ($nativeArch -ne 'AMD64') {{ throw 'This DPB package requires Windows x64.' }}
$destination = Join-Path $PSScriptRoot 'portable-{VERSION}'
Install-ChocolateyZipPackage -PackageName '{PACKAGE}' `
    -Url '{URL}' `
    -Checksum '{CHECKSUM}' -ChecksumType 'sha256' `
    -UnzipLocation $destination
$launcher = Join-Path $destination 'Start-DPB.cmd'
if (-not (Test-Path -LiteralPath $launcher -PathType Leaf)) {{
    throw 'The extracted DPB launcher is missing.'
}}
Install-BinFile -Name 'dpb' -Path $launcher
Write-Host 'DPB requires existing Python 3.12, 3.13 or 3.14. No runtime has been installed by DPB.'
"""
UNINSTALL = """$ErrorActionPreference = 'Stop'
Uninstall-BinFile -Name 'dpb'
# Chocolatey owns the extracted package directory; no shared tools or settings are removed.
"""

def prepare_recipe(archive: Path, output_parent: Path) -> Path:
    regular(archive)
    require(archive.name == ASSET and sha(archive) == CHECKSUM,
            "Choose the exact published DPB 0.5.0 Windows Python ZIP.")
    with ZipFile(archive) as z:
        require("Start-DPB.cmd" in z.namelist() and "Source-Manifest.json" in z.namelist(),
                "Missing reviewed ZIP files.")
    require(output_parent.is_dir(), "Choose an existing local output folder.")
    target = output_parent / f"DPB-Chocolatey-{VERSION}"
    target.mkdir()  # never overwrite existing files
    (target / "tools").mkdir()
    for name, payload in {
        f"{PACKAGE}.nuspec": NUSPEC,
        "tools/chocolateyInstall.ps1": INSTALL,
        "tools/chocolateyUninstall.ps1": UNINSTALL,
    }.items():
        (target / name).write_text(payload, encoding="utf-8", newline="\n")
    return target

def menu(version):
    require(version == VERSION, "Chocolatey preparation is available for the reviewed DPB 0.5.0 only.")
    archive = prompt_path("Exact downloaded DPB Windows Python ZIP")
    if archive is None:
        return
    output = prompt_path("Chocolatey recipe output folder", directory=True)
    if output is None:
        return
    print("Prepares a local Chocolatey recipe, not an install or upload. Uses the public ZIP with existing Python.")
    if ask("Type PREPARE DPB CHOCOLATEY (Enter cancels): ") != "PREPARE DPB CHOCOLATEY":
        return
    target = prepare_recipe(archive, output)
    print("Saved to folder: " + str(target))
    print("Recipe: dpb.portable.nuspec. Pack and test locally before any submission.")

if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: python -m dbp.dpb_chocolatey ARCHIVE OUTPUT_FOLDER")
    print("Saved to folder: " + str(prepare_recipe(Path(sys.argv[1]), Path(sys.argv[2]))))
