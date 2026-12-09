"""Exercise the actual, unsigned MSIX menu build on the Windows CI runner."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

from dbp.msix_store import default_sdk, inspect

MANIFEST = r"""<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
 xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
 xmlns:uap5="http://schemas.microsoft.com/appx/manifest/uap/windows10/5"
 xmlns:desktop4="http://schemas.microsoft.com/appx/manifest/desktop/windows10/4"
 xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
 IgnorableNamespaces="uap uap5 desktop4 rescap">
 <Identity Name="DPB.UnsignedPackagingFixture" Publisher="CN=DPB Test Fixture" Version="0.4.6.0" ProcessorArchitecture="x64" />
 <Properties>
  <DisplayName>DPB MSIX test</DisplayName>
  <PublisherDisplayName>DPB test</PublisherDisplayName>
  <Description>Local unsigned packaging test fixture.</Description>
  <Logo>Assets\StoreLogo.png</Logo>
 </Properties>
 <Resources><Resource Language="en-US" /></Resources>
 <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0" MaxVersionTested="10.0.19041.0" /></Dependencies>
 <Applications>
  <Application Id="App" Executable="Fixture.exe" EntryPoint="Windows.FullTrustApplication" desktop4:SupportsMultipleInstances="true">
   <uap:VisualElements DisplayName="DPB MSIX test" Description="Local unsigned packaging test fixture." BackgroundColor="transparent"
    Square44x44Logo="Assets\Square44x44Logo.png" Square150x150Logo="Assets\Square150x150Logo.png" />
   <Extensions>
    <uap5:Extension Category="windows.appExecutionAlias" Executable="Fixture.exe" EntryPoint="Windows.FullTrustApplication">
     <uap5:AppExecutionAlias desktop4:Subsystem="console">
      <uap5:ExecutionAlias Alias="dpb-msix-test.exe" />
     </uap5:AppExecutionAlias>
    </uap5:Extension>
   </Extensions>
  </Application>
 </Applications>
 <Capabilities><rescap:Capability Name="runFullTrust" /></Capabilities>
</Package>
"""


def write_logo(path, size):
    def chunk(name, payload):
        return (struct.pack(">I", len(payload)) + name + payload
                + struct.pack(">I", zlib.crc32(name + payload)))
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    pixels = (b"\0" + bytes((22, 46, 80, 255)) * size) * size
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
                     + chunk(b"IDAT", zlib.compress(pixels)) + chunk(b"IEND", b""))


@unittest.skipUnless(os.name == "nt" and os.environ.get("GITHUB_ACTIONS") == "true",
                     "native SDK smoke runs in Windows Actions")
class WindowsMSIXEntrypoint(unittest.TestCase):
    def test_menu_packs_console_alias_with_signed_sdk_and_verifies_all_files(self):
        self.assertIsNotNone(default_sdk(), "Windows runner needs the Microsoft SDK MakeAppx")
        with tempfile.TemporaryDirectory(prefix="DPB MSIX smoke ") as td:
            root = Path(td)
            stage = root / "Review stage"
            assets = stage / "Assets"
            out = root / "Durable output"
            assets.mkdir(parents=True)
            out.mkdir()
            (stage / "AppxManifest.xml").write_text(MANIFEST, encoding="utf-8")
            # The fixture uses an existing Windows binary and never executes it.
            shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "where.exe",
                            stage / "Fixture.exe")
            for name, size in (("StoreLogo.png", 50), ("Square44x44Logo.png", 44),
                               ("Square150x150Logo.png", 150)):
                write_logo(assets / name, size)
            # Use the real CLI and native SDK, not a fake packer.
            commands = "\n".join(("24", "3", str(stage), "", str(out),
                                  "BUILD UNSIGNED MSIX", "0", "0", ""))
            completed = subprocess.run([sys.executable, "-m", "dbp"], input=commands,
                                       env={**os.environ, "LOCALAPPDATA": str(root / "AppData"),
                                            "PSModulePath": str(root / "MissingModules")},
                                       capture_output=True, text=True, errors="replace", timeout=120)
            details = completed.stdout + "\n" + completed.stderr
            self.assertEqual(completed.returncode, 0, details)
            packages = list(out.glob("DPB-MSIX-*/*.msix"))
            self.assertEqual(len(packages), 1, details)
            pkg = packages[0]
            digest = hashlib.sha256(pkg.read_bytes()).hexdigest()
            receipt = json.loads((pkg.parent / "MSIX-Verification.json").read_text(encoding="utf-8"))
            self.assertEqual(receipt["staged_members_verified"], 5)
            self.assertEqual(receipt["package_sha256"], digest)
            result = inspect(pkg, digest)
            self.assertEqual(result["expected_hash_status"], "MATCH")
            self.assertTrue(result["package_format_entries_present"])
            self.assertFalse(result["signature_entry_present"])
            self.assertIn("SHA-256: " + digest, completed.stdout)
            print("DPB native Windows MSIX: signed SDK verified; unsigned package and 5 staged files matched.")
