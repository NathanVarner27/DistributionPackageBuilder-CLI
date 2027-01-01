import tempfile
from pathlib import Path
from unittest import TestCase, mock
from zipfile import ZipFile
from xml.etree import ElementTree
from dbp import dpb_chocolatey as choco

class ChocolateyRecipeTests(TestCase):
    def test_exact_recipe_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            archive = root / choco.ASSET
            with ZipFile(archive, "w") as z:
                z.writestr("Start-DPB.cmd", "fixture")
                z.writestr("Source-Manifest.json", "{}")
            with mock.patch.object(choco, "sha", return_value=choco.CHECKSUM):
                out = choco.prepare_recipe(archive, root)
                with self.assertRaises(FileExistsError):
                    choco.prepare_recipe(archive, root)
            ns = {"n": "http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"}
            metadata = ElementTree.parse(out / "dpb.portable.nuspec")
            self.assertEqual(metadata.findtext("n:metadata/n:id", namespaces=ns), "dpb.portable")
            self.assertEqual(metadata.findtext("n:metadata/n:version", namespaces=ns), "0.5.0")
            self.assertIsNone(metadata.find("n:metadata/n:dependencies", ns))
            self.assertEqual(metadata.findtext("n:metadata/n:packageSourceUrl", namespaces=ns),
                             f"{choco.REPO}/blob/{choco.RECIPE_SOURCE}/dbp/dpb_chocolatey.py")
            self.assertNotEqual(choco.RECIPE_SOURCE, choco.SOURCE)
            self.assertIn(choco.URL, (out / "tools/chocolateyInstall.ps1").read_text())
            self.assertIn(choco.CHECKSUM, (out / "tools/chocolateyInstall.ps1").read_text())
            self.assertIn("Install-BinFile -Name 'dpb'", (out / "tools/chocolateyInstall.ps1").read_text())
            self.assertIn("Uninstall-BinFile -Name 'dpb'", (out / "tools/chocolateyUninstall.ps1").read_text())
            self.assertEqual(len(list(out.rglob("*.exe"))), 0)

    def test_wrong_zip_refused_without_writing(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            archive = root / choco.ASSET
            archive.write_bytes(b"not reviewed")
            with self.assertRaises(ValueError):
                choco.prepare_recipe(archive, root)
            self.assertFalse((root / "DPB-Chocolatey-0.5.0").exists())
