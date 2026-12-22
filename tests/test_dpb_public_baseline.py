"""Private 0.5.0 baseline proposal regressions. No build or provider access."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from test_release_prep import assets, load, probe

release = load("Prepare-DistributionPackageBuilderRelease")


def evidence():
    return dict(count=181, candidate_count=181, changes={}, baseline_module_count=294,
                candidate_module_count=306, modules_removed=[], modules_added=release.ADDED_MODULES_050.copy())


class PublicBaselineTests(unittest.TestCase):
    def test_pinned_inventory_contract(self):
        release.verify_runtime_comparison(evidence())
        for k, bad in (("count", 180), ("candidate_count", 182), ("changes", {"python314.dll": ["a", "b"]}),
                       ("baseline_module_count", 293), ("candidate_module_count", 307),
                       ("modules_added", release.ADDED_MODULES_050 + ["extra"]),
                       ("modules_removed", ["dbp.cli"])):
            with self.subTest(field=k), self.assertRaises(ValueError):
                release.verify_runtime_comparison({**evidence(), k: bad})

    def test_exact_zip_and_exe_independently_required(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            old = root / "baseline.zip"
            name = assets.names("0.4.7")[1]
            with zipfile.ZipFile(old, "x") as z:
                z.writestr(name, b"fixture")
            with self.assertRaisesRegex(ValueError, "approved SHA-256"):
                release.copy_baseline_exe(old, root / "rejected.exe")
            with patch.object(release, "BASELINE", assets.sha(old)):
                with self.assertRaisesRegex(ValueError, "embedded baseline EXE"):
                    release.copy_baseline_exe(old, root / "bad-inner.exe")
                with patch.object(release, "BASE_EXE", hashlib.sha256(b"fixture").hexdigest()):
                    release.copy_baseline_exe(old, root / "exact.exe")
            self.assertEqual((root / "exact.exe").read_bytes(), b"fixture")

    def test_no_fallback_to_the_archived_zip(self):
        self.assertEqual(release.BASELINE_VERSION, "0.4.7")
        self.assertNotEqual(release.BASELINE, "1cc05ab9192d79f9d46f9b6d68e3e62ef019f1726e0524812fbe25fbfa98ea46")

    def test_frozen_archive_names_only(self):
        from types import SimpleNamespace
        ar = SimpleNamespace(toc={"PYZ.pyz": (0, 10, 10, 0, "z")},
                             open_embedded_archive=lambda name: SimpleNamespace(toc={"ok.mod": (0, 0, 0)}))
        with patch.object(probe, "CArchiveReader", return_value=ar):
            self.assertEqual(probe.module_names("fixture"), {"ok.mod"})
            ar.open_embedded_archive = lambda name: SimpleNamespace(toc={"../bad": (0, 0, 0)})
            with self.assertRaisesRegex(ValueError, "Invalid embedded"):
                probe.module_names("fixture")
            ar.toc["second.pyz"] = ar.toc["PYZ.pyz"]
            with self.assertRaisesRegex(ValueError, "one bounded embedded"):
                probe.module_names("fixture")

    def test_bad_reference_embedded_notice_stops_before_inventory(self):
        from types import SimpleNamespace
        with patch.object(probe, "CArchiveReader", return_value=SimpleNamespace(extract=lambda _: b"wrong")), \
             patch.object(probe, "inventory") as inventory:
            with self.assertRaisesRegex(ValueError, "reference embedded notice"):
                probe.compare("before", "after", b"approved")
            inventory.assert_not_called()

    def test_already_apache_notices_preserve_upstream_and_reject_changes(self):
        root = Path(__file__).resolve().parents[1]
        names = {assets.APP_LICENSE: "LICENSE", assets.APP_NOTICE: "NOTICE"}
        reviewed = {key: (root / val).read_bytes() for key, val in names.items()}
        reviewed[assets.LEGACY_LICENSE] = assets.notice_attribution(reviewed[assets.APP_NOTICE])
        canonical_notice = reviewed[assets.APP_NOTICE].replace(b"\r\n", b"\n")
        reviewed[assets.APP_NOTICE] = canonical_notice.split(b"\n" + assets.ATTRIBUTION_MARKER, 1)[0].replace(
            b'Prior-release terms and attribution are reproduced below. Earlier releases\nretain their original terms. The separately licensed npm demonstration\nretains its own MIT license.', b'Prior MIT license and attribution are preserved in LICENSE-MIT.txt. Earlier\nMIT releases retain their original terms. The separately\nlicensed npm demonstration retains its own MIT license.'
        ).replace(b"THIRD_PARTY_NOTICES.txt", b"THIRD-PARTY-NOTICES.txt")
        reviewed[assets.NOTICES] = (b"Third-party notices for Distribution Package Builder v0.4.7 (Windows x64)\n"
                                    b"Third-party components are not relicensed by the app's MIT license.\n")
        reviewed["licenses/Upstream.txt"] = b"exact upstream text\r\n"
        out = assets.apache_baseline_notice_files(reviewed, "0.5.0", root, "Apache-2.0")
        self.assertEqual(out["licenses/Upstream.txt"], reviewed["licenses/Upstream.txt"])
        self.assertIn(b"v0.5.0", out[assets.NOTICES])
        self.assertNotIn(b"app's MIT license", out[assets.NOTICES])
        self.assertNotIn(assets.LEGACY_LICENSE, out)
        windows_reviewed = {key: reviewed[key].replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
                            for key in (*names, assets.LEGACY_LICENSE)}
        self.assertEqual(assets.apache_baseline_notice_files(
            {**reviewed, **windows_reviewed}, "0.5.0", root, "Apache-2.0"), out)
        self.assertEqual(out[assets.APP_NOTICE], (root / "NOTICE").read_bytes())
        for key in (*names, assets.LEGACY_LICENSE):
            with self.subTest(name=key), self.assertRaisesRegex(ValueError, "license or notice differs"):
                assets.apache_baseline_notice_files({**reviewed, key: b"changed"}, "0.5.0", root, "Apache-2.0")


if __name__ == "__main__":
    unittest.main()
