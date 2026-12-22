"""Offline release-preparation regressions; no build tools or GitHub needed."""
import importlib.util
import io
import json
import sys
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts" / "release_prep"


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


assets = load("release_assets")


class BuildRepositoryTests(unittest.TestCase):
    def test_release_entry_supports_current_and_historical_layouts(self):
        release = load("Prepare-DistributionPackageBuilderRelease")
        current = SCRIPTS.parents[1]
        self.assertEqual(release.source_entry(current), "scripts/release_prep/dbp_launcher.py")
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            with self.assertRaisesRegex(ValueError, "entry point is missing"):
                release.source_entry(root)
            (root / "dbp_launcher.py").touch()
            self.assertEqual(release.source_entry(root), "dbp_launcher.py")

    def test_build_ci_is_bound_to_the_new_repo_and_exact_commit(self):
        release = load("Prepare-DistributionPackageBuilderRelease")
        repo = {"id": release.REPOSITORY_ID, "full_name": release.SLUG}
        commit = "d" * 40
        url = "https://github.com/" + release.SLUG + "/actions/runs/42"
        run = {"headSha": commit, "status": "completed", "conclusion": "success", "url": url}
        with patch.object(release, "command",
                          side_effect=[json.dumps(repo), json.dumps([run])]) as command:
            self.assertEqual(release.check_ci("gh", commit, SCRIPTS), url)
            self.assertIn(release.SLUG, command.call_args.args[0])
        with patch.object(release, "command", return_value=json.dumps({**repo, "id": 1})) as command:
            with self.assertRaisesRegex(ValueError, "repository could not be verified"):
                release.check_ci("gh", commit, SCRIPTS)
            command.assert_called_once()
        with patch.object(release, "command",
                          side_effect=[json.dumps(repo), json.dumps([{**run, "headSha": "e" * 40}])]):
            with self.assertRaisesRegex(ValueError, "exact commit"):
                release.check_ci("gh", commit, SCRIPTS)


def load_probe():
    # Fake only the optional archive reader import, without leaving a stub in sys.modules.
    names = ("PyInstaller", "PyInstaller.archive", "PyInstaller.archive.readers")
    modules = {name: types.ModuleType(name) for name in names}
    modules[names[-1]].CArchiveReader = None
    with patch.dict(sys.modules, modules):
        return load("inventory_probe")


probe = load_probe()


def base_library(entries, year=2024):
    result = io.BytesIO()
    with zipfile.ZipFile(result, "w") as archive:
        for name, data in entries:
            archive.writestr(zipfile.ZipInfo(name, (year, 1, 1, 0, 0, 0)), data)
    return result.getvalue()


class InventoryTests(unittest.TestCase):
    def inventory(self, inner, runtime=b"runtime"):
        entries = {"base_library.zip": inner, "python314.dll": runtime, "app": b"app"}
        fake = types.SimpleNamespace(
            toc={name: (0, 0, len(data), 0, "s" if name == "app" else "b")
                 for name, data in entries.items()},
            extract=entries.__getitem__,
        )
        with patch.object(probe, "CArchiveReader", return_value=fake):
            return probe.inventory("test-fixture.exe")

    def setUp(self):
        magic = importlib.util.MAGIC_NUMBER
        self.entries = [("alpha.pyc", magic + b"a" * 20), ("beta.pyc", magic + b"b" * 20)]

    def test_inventory_ignores_only_inner_zip_order_and_metadata(self):
        first = base_library(self.entries)
        second = base_library(reversed(self.entries), year=2025)
        self.assertNotEqual(first, second)
        self.assertEqual(self.inventory(first), self.inventory(second))
        self.assertNotIn("app", self.inventory(first))

    def test_inventory_exposes_changed_bytecode_and_runtime(self):
        first = self.inventory(base_library(self.entries))
        changed = [self.entries[0], ("beta.pyc", self.entries[1][1] + b"x")]
        second = self.inventory(base_library(changed), runtime=b"new runtime")
        self.assertEqual({k for k in first if first[k] != second[k]},
                         {"base_library.zip::beta.pyc", "python314.dll"})

    def test_inventory_separately_requires_exact_embedded_license_bytes(self):
        contents = {'python314.dll': b'runtime', assets.NOTICE_BUNDLE.lower(): b'reviewed'}
        fake = types.SimpleNamespace(
            toc={name: (0, 0, len(data), 0, 'b' if name.endswith('.dll') else 'x')
                 for name, data in contents.items()},
            extract=contents.__getitem__,
        )
        with patch.object(probe, "CArchiveReader", return_value=fake):
            notice = assets.NOTICE_BUNDLE.lower()
            for kind in ('b', 'x'):
                with self.subTest(kind=kind):
                    fake.toc[notice] = (0, 0, len(b'reviewed'), 0, kind)
                    self.assertEqual(set(probe.inventory('example.exe', b'reviewed')), {'python314.dll'})
                    self.assertIn(notice, probe.inventory('example.exe'))
                    with self.assertRaisesRegex(ValueError, 'do not match'):
                        probe.inventory('example.exe', b'changed!')
            for size, kind in ((len(b'reviewed'), 's'), (1, 'b'), (1, 'x')):
                with self.subTest(size=size, kind=kind), self.assertRaisesRegex(ValueError, 'do not match'):
                    fake.toc[notice] = (0, 0, size, 0, kind)
                    probe.inventory('example.exe', b'reviewed')
            del fake.toc[notice]
            with self.assertRaisesRegex(ValueError, 'not found'):
                probe.inventory('example.exe', b'reviewed')

    def test_inventory_rejects_missing_runtime(self):
        empty = types.SimpleNamespace(toc={})
        with patch.object(probe, "CArchiveReader", return_value=empty):
            with self.assertRaisesRegex(ValueError, "runtime was not found"):
                probe.inventory("test-fixture.exe")

    def test_inner_library_rejects_unexpected_members(self):
        payload = self.entries[0][1]
        for entries in (
            [("../alpha.pyc", payload)],
            [("alpha.pyc", payload), ("ALPHA.pyc", payload)],
            [("alpha.pyc", b"not bytecode")],
        ):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                probe.base_members(base_library(entries))


class ReleaseAssetsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "source.zip"
        with zipfile.ZipFile(self.source, "w") as z:
            z.writestr("README.md", "Fixture")
        self.exe = self.root / "fixture.exe"
        self.exe.write_bytes(b"MZ fixture only")
        self.quick = self.root / "quick.txt"
        self.quick.write_bytes(b"Fixture quick start")
        self.notices = {assets.NOTICES: b"Reviewed notices", "licenses/Fixture.txt": b"License"}
        self.destination = self.root / "ReleaseAssets"

    def assemble(self, digest=None):
        return assets.assemble("0.4.1", self.source, self.exe, digest or assets.sha(self.exe),
                               self.quick, self.notices, self.destination)

    def test_release_zip_and_manifest_match_disk(self):
        hashes = self.assemble()
        src, exe, portable = assets.names("0.4.1")
        self.assertEqual(set(hashes), {src, exe, portable})
        self.assertEqual(set(p.name for p in self.destination.iterdir()),
                         {src, exe, portable, "SHA256SUMS.txt"})
        self.assertEqual(hashes, {name: assets.sha(self.destination / name) for name in hashes})
        sums = (self.destination / "SHA256SUMS.txt").read_bytes()
        self.assertEqual(sums, "".join(f"{hashes[n]}  {n}\n" for n in sorted(hashes)).encode("ascii"))
        with zipfile.ZipFile(self.destination / portable) as z:
            self.assertEqual(z.read(exe), self.exe.read_bytes())
            for name, expected in self.notices.items():
                self.assertEqual(z.read(name), expected)

    def apache_fixture(self):
        root = SCRIPTS.parent.parent
        source = self.root / 'source'
        source.mkdir()
        for name in ('LICENSE', 'NOTICE'):
            (source / name).write_bytes((root / name).read_bytes())
        reviewed = {
            assets.NOTICES: b'Third-party notices for Distribution Package Builder v0.4.1 (Windows x64)\nUpstream notice.',
            assets.APP_LICENSE: assets.notice_attribution((source / 'NOTICE').read_bytes()),
            'licenses/Example.txt': b'Example upstream bytes\r\n',
        }
        return source, reviewed

    def test_apache_transition_keeps_upstream_and_mit_bytes(self):
        source, reviewed = self.apache_fixture()
        output = assets.package_notice_files(reviewed, '0.4.4', source, 'Apache-2.0')
        self.assertEqual(output[assets.APP_LICENSE], (source / 'LICENSE').read_bytes())
        self.assertEqual(output[assets.APP_NOTICE], (source / 'NOTICE').read_bytes())
        self.assertNotIn(assets.LEGACY_LICENSE, output)
        self.assertEqual(assets.notice_attribution(output[assets.APP_NOTICE]), reviewed[assets.APP_LICENSE])
        self.assertEqual(output['licenses/Example.txt'], reviewed['licenses/Example.txt'])
        self.assertTrue(output[assets.NOTICES].endswith(b'Upstream notice.'))
        self.assertIn(reviewed['licenses/Example.txt'], assets.embedded_notices(output))
        self.assertNotIn(assets.APP_NOTICE, reviewed)

    def test_apache_transition_blocks_wrong_metadata_text_or_legacy_notice(self):
        source, reviewed = self.apache_fixture()
        for name, license_id in ((None, 'MIT'), ('LICENSE', 'Apache-2.0'),
                                 ('NOTICE', 'Apache-2.0')):
            before = (source / name).read_bytes() if name else None
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'Apache transition'):
                if name:
                    (source / name).write_bytes(b'')
                assets.package_notice_files(reviewed, '0.4.4', source, license_id)
            if name:
                (source / name).write_bytes(before)
        with self.assertRaisesRegex(ValueError, 'project license differs'):
            assets.package_notice_files(reviewed, '0.4.3', source, {'text': 'MIT'})

    def test_checksum_failure_leaves_no_release_outputs(self):
        with self.assertRaisesRegex(ValueError, "EXE SHA-256 differs"):
            self.assemble("0" * 64)
        self.assertFalse(self.destination.exists())
        self.assertEqual(list(self.root.glob(".dpb-assets-*")), [])

    def test_existing_destination_is_not_replaced(self):
        self.destination.mkdir()
        sentinel = self.destination / "keep.txt"
        sentinel.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            self.assemble()
        self.assertEqual(list(self.destination.iterdir()), [sentinel])
        self.assertEqual(sentinel.read_bytes(), b"keep")

    def test_baseline_notices_require_hash_and_reject_duplicate_names(self):
        baseline = self.root / "baseline.zip"
        with zipfile.ZipFile(baseline, "w") as z:
            for name, content in self.notices.items():
                z.writestr(name, content)
        self.assertEqual(assets.verified_notice_files(baseline, assets.sha(baseline)), self.notices)
        with self.assertRaisesRegex(ValueError, "SHA-256 does not match"):
            assets.verified_notice_files(baseline, "0" * 64)
        with zipfile.ZipFile(baseline, "a") as z:
            z.writestr("licenses/FIXTURE.txt", "duplicate")
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            assets.verified_notice_files(baseline, assets.sha(baseline))

    def test_notice_heading_updates_without_changing_upstream_licenses(self):
        heading = b"Third-party notices for Distribution Package Builder v0.4.1 (Windows x64)"
        body = b"\r\n\r\nKeep the original PyInstaller and Python terms.\r\n"
        reviewed = {assets.NOTICES: heading + body, "licenses/Fixture.txt": b"license\r\n"}
        output = assets.versioned_notice_files(reviewed, "0.4.3")
        self.assertEqual(output[assets.NOTICES], heading.replace(b"0.4.1", b"0.4.3") + body)
        self.assertEqual(output["licenses/Fixture.txt"], reviewed["licenses/Fixture.txt"])
        self.assertEqual(reviewed[assets.NOTICES], heading + body)

    def test_notice_update_rejects_unexpected_or_stale_notice_body(self):
        with self.assertRaisesRegex(ValueError, "heading"):
            assets.versioned_notice_files({assets.NOTICES: b"Unexpected\nNotice"}, "0.4.3")
        raw = (b"Third-party notices for Distribution Package Builder v0.4.1 (Windows x64)\n"
               b"These terms are specific to DPB v0.4.1.")
        with self.assertRaisesRegex(ValueError, "notice body"):
            assets.versioned_notice_files({assets.NOTICES: raw}, "0.4.3")

    def test_release_quickstart_has_version_and_unsigned_runtime_requirements(self):
        quick = assets.release_quickstart("0.4.3")
        self.assertIn("Distribution Package Builder 0.4.3", quick)
        self.assertIn("unsigned", quick)
        self.assertIn("Visual C++ v14 x64 Runtime", quick)
        self.assertNotIn("local candidate", quick)
        with self.assertRaises(ValueError):
            assets.release_quickstart("not-a-version")
