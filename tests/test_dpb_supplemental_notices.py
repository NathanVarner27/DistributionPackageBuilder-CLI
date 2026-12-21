"""Check exactly which notice bytes reach the EXE and portable ZIP."""
import shutil
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile
from test_release_prep import assets

ROOT = Path(__file__).resolve().parents[1]


class SupplementalNoticeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.folder = self.root / assets.SUPPLEMENTAL_DIR
        shutil.copytree(ROOT / assets.SUPPLEMENTAL_DIR, self.folder)
        self.baseline = {assets.NOTICES: b"Reviewed baseline index\r\n",
                         **{f"licenses/Fixture-{i}.txt": f"original {i}\r\n".encode() for i in range(11)}}

    def test_keeps_original_11_and_packages_all_six(self):
        merged = assets.add_reviewed_runtime_notices(self.baseline, self.root)
        self.assertEqual(len(merged), 18)  # 17 license files plus the root index
        for n, v in self.baseline.items():
            if n != assets.NOTICES:
                self.assertEqual(merged[n], v)
        exe = self.root / "fixture.exe"
        src = self.root / "source.zip"
        guide = self.root / "guide.txt"
        exe.write_bytes(b"test binary; never executed")
        guide.write_bytes(b"guide")
        with ZipFile(src, "w") as z:
            z.writestr("file.txt", b"source")
        target = self.root / "out"
        assets.assemble("0.5.0", src, exe, assets.sha(exe), guide, merged, target)
        with ZipFile(target / assets.names("0.5.0")[2]) as z:
            console = assets.embedded_notices(merged)
            for n in assets.SUPPLEMENTAL_SHA256:
                data = (self.folder/n).read_bytes()
                self.assertEqual(z.read("licenses/" + n), data)
                self.assertIn(data, console)
            assets.verify_notice_display(console.decode("utf-8").replace("\r\n","\n").replace("\n","\r\n").encode(),console)

    def test_modified_notice_rejected(self):
        name = next(iter(assets.SUPPLEMENTAL_SHA256))
        (self.folder / name).write_bytes(b"not the reviewed terms")
        with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            assets.add_reviewed_runtime_notices(self.baseline, self.root)

    def test_missing_or_extra_text_rejected(self):
        name = next(iter(assets.SUPPLEMENTAL_SHA256))
        old = self.folder / name
        old.rename(self.folder / "unreviewed.txt")
        with self.assertRaisesRegex(ValueError, "exact six"):
            assets.add_reviewed_runtime_notices(self.baseline, self.root)

    def test_cannot_overwrite_baseline_notice_even_by_case(self):
        self.baseline["licenses/" + next(iter(assets.SUPPLEMENTAL_SHA256)).upper()] = b"prior"
        with self.assertRaisesRegex(ValueError, "replace a previously reviewed file"):
            assets.add_reviewed_runtime_notices(self.baseline, self.root)

    def test_partial_or_damaged_console_output_rejected(self):
        exact = "Author name: Дмитрий\n".encode("utf-8")
        for output in (exact[:-8], b"Author name: ???????\n"):
            with self.subTest(output=output), self.assertRaises(ValueError):
                assets.verify_notice_display(output, exact)


if __name__ == "__main__":
    unittest.main()
