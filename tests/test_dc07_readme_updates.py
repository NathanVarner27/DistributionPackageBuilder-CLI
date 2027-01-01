from contextlib import redirect_stdout
import importlib.util
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from dbp import distribution_center as dc, readme_updates as r, release_everywhere as rw


def profile(name='Example', version='1.3.0', notes='- New feature'):
    return {'meta': {'name': name, 'version': version, 'notes': notes},
            'channels': {'github': {'id':'example/project','version':'v'+version}}, 'artifacts':[]}


class ReadmeUpdatesTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(TemporaryDirectory()))
        self.project = self.temp/'project'
        self.output = self.temp/'outputs'
        self.preferences = self.temp/'preferences'
        for folder in (self.project, self.output, self.preferences):
            folder.mkdir()
        self.enterContext(patch.object(dc, 'folder_base', return_value=self.preferences))
        self.profile = profile()
        self.readme = self.project/'README.md'
        self.old = b'\xef\xbb\xbf# Example\r\n\r\nKeep all this.\r\n'
        self.readme.write_bytes(self.old)

    def test_preference_persists_by_application_and_not_version(self):
        self.assertEqual(r.style(self.profile), r.SINGLE)
        r.set_style(self.profile, r.SEPARATE)
        self.assertEqual(r.style(profile('EXAMPLE','1.4.0')), r.SEPARATE)
        self.assertEqual(r.style(profile('Other')), r.SINGLE)
        self.assertEqual(self.readme.read_bytes(), self.old)

    def test_invalid_saved_preference_cannot_overwrite_and_menu_exits(self):
        r._preferences_path().write_bytes(b'not JSON')
        with self.assertRaises(dc.CenterError):
            r.set_style(self.profile, r.SEPARATE)
        with redirect_stdout(StringIO()) as out:
            r.menu(self.profile)
        self.assertIn('could not be read', out.getvalue())
        self.assertEqual(r._preferences_path().read_bytes(), b'not JSON')

    def test_single_preserves_original_bytes_and_deduplicates(self):
        old_note = self.project/'RELEASE_NOTES-v1.2.0.md'
        old_note.write_bytes(b'Older release notes\n')
        first = r.preview(self.project,self.profile,r.SINGLE,'- New feature')
        self.assertTrue(first.candidate.startswith(self.old))
        self.assertIn(b'<!-- DPB RELEASE NOTES v1.3.0 BEGIN -->\r\n', first.candidate)
        copy = r.export(first,self.project,self.profile,r.SINGLE,'- New feature',self.output)
        self.assertEqual(self.readme.read_bytes(), self.old)
        self.assertEqual((copy/'README.md').read_bytes(),first.candidate)
        self.assertEqual(old_note.read_bytes(),b'Older release notes\n')
        self.readme.write_bytes(first.candidate)
        same = r.preview(self.project,self.profile,r.SINGLE,'- New feature')
        self.assertEqual(same.candidate, first.candidate)
        self.assertIsNone(r.export(same,self.project,self.profile,r.SINGLE,'- New feature',self.output))
        updated = r.preview(self.project,self.profile,r.SINGLE,'- Revised feature')
        self.assertEqual(updated.candidate.count(b'BEGIN -->'),1)
        self.assertNotIn(b'- New feature',updated.candidate)
        self.assertIn(b'- Revised feature',updated.candidate)
        self.assertTrue(updated.candidate.startswith(self.old))

    def test_older_managed_section_preserved_when_adding_new(self):
        first = r.preview(self.project,profile(version='1.2.0'),r.SINGLE,'Old')
        self.readme.write_bytes(first.candidate)
        second = r.preview(self.project,self.profile,r.SINGLE,'New')
        self.assertTrue(second.candidate.startswith(first.candidate))
        self.assertEqual(second.candidate.count(b'BEGIN -->'),2)

    def test_separate_mode_preserves_existing_filenames(self):
        proposal = r.preview(self.project,self.profile,r.SEPARATE,'New')
        self.assertEqual(proposal.filename,'README-v1.3.0.md')
        old = self.project/'RELEASE_NOTES-v1.3.0.md'
        old.write_bytes(b'Legacy\n')
        proposal = r.preview(self.project,self.profile,r.SEPARATE,'New')
        self.assertEqual(proposal.filename,old.name)
        copy = r.export(proposal,self.project,self.profile,r.SEPARATE,'New',self.output)
        self.assertEqual(old.read_bytes(),b'Legacy\n')
        self.assertEqual((copy/old.name).read_bytes(),b'New\n')
        self.assertEqual(self.readme.read_bytes(),self.old)
        with self.assertRaisesRegex(dc.CenterError,'standalone'):
            r.preview(self.project,self.profile,r.SINGLE,'New')

    def test_unmarked_heading_duplicate_and_malformed_sections_refused(self):
        self.readme.write_text('# Example\n## v1.3.0\nOld notes\n',encoding='utf-8')
        for mode in (r.SINGLE,r.SEPARATE):
            with self.assertRaisesRegex(dc.CenterError,'heading|section'):
                r.preview(self.project,self.profile,mode,'New')
        self.readme.write_text('<!-- DPB RELEASE NOTES v1.3.0 BEGIN -->\nOld',encoding='utf-8')
        with self.assertRaisesRegex(dc.CenterError,'Incomplete'):
            r.preview(self.project,self.profile,r.SINGLE,'New')
        self.readme.write_bytes(self.old)
        with self.assertRaisesRegex(dc.CenterError,'reserved'):
            r.preview(self.project,self.profile,r.SINGLE,'<!-- DPB RELEASE NOTES v1.4.0 BEGIN -->')

    def test_document_title_allowed_but_setext_version_heading_and_case_conflicts_blocked(self):
        self.readme.write_text('# Example v1.3.0\nIntro\n',encoding='utf-8')
        self.assertIn(b'BEGIN -->',r.preview(self.project,self.profile,r.SINGLE,'New').candidate)
        self.readme.write_text('# Example\n\nRelease v1.3.0\n---\nOld notes\n',encoding='utf-8')
        with self.assertRaisesRegex(dc.CenterError,'heading'):
            r.preview(self.project,self.profile,r.SINGLE,'New')
        self.readme.unlink()
        (self.project/'readme.md').write_text('# Case conflict')
        with self.assertRaisesRegex(dc.CenterError,'Case-conflicting'):
            r.preview(self.project,self.profile,r.SINGLE,'New')

    def test_stale_approved_preview_and_inside_output_refused(self):
        proposal=r.preview(self.project,self.profile,r.SINGLE,'New')
        with self.assertRaisesRegex(dc.CenterError,'outside'):
            r.export(proposal,self.project,self.profile,r.SINGLE,'New',self.project)
        self.readme.write_bytes(self.old+b'New concurrent text')
        with self.assertRaisesRegex(dc.CenterError,'changed'):
            r.export(proposal,self.project,self.profile,r.SINGLE,'New',self.output)
        self.assertEqual(list(self.output.iterdir()),[])

    def test_linked_source_refused(self):
        path=self.temp/'elsewhere.md'; path.write_text('Secret')
        self.readme.unlink()
        try:
            self.readme.symlink_to(path)
        except OSError:
            self.skipTest('symlinks unavailable')
        with self.assertRaisesRegex(dc.CenterError,'Linked'):
            r.preview(self.project,self.profile,r.SINGLE,'New')

    def test_actual_distribution_center_menu_switch_and_export(self):
        data={'ex':self.profile}
        dc.save(data)
        with patch.object(dc,'pick_application',return_value='ex'), \
                patch.object(dc,'save',side_effect=AssertionError('Profile write not needed')), \
                patch.object(dc,'verify',side_effect=AssertionError('Network forbidden')), \
                patch('builtins.input', side_effect=['28','1','2','SAVE LAYOUT','2','', '1',str(self.output),'EXPORT README','0','0']), \
                redirect_stdout(StringIO()) as result:
            dc.menu(selected=self.project)
        self.assertIn('Preference saved',result.getvalue())
        self.assertIn('Saved to folder:',result.getvalue())
        self.assertEqual(r.style(self.profile),r.SEPARATE)
        self.assertEqual(dc.load(),data)
        self.assertEqual(self.readme.read_bytes(),self.old)
        self.assertEqual(len(list(self.output.glob('*/README-v1.3.0.md'))),1)

    def test_actual_update_everywhere_menu_reaches_preference(self):
        with patch('builtins.input', side_effect=['1','9','1','2','SAVE LAYOUT','0','0']), redirect_stdout(StringIO()) as result:
            rw.menu(self.profile,[])
        self.assertIn('Preference saved',result.getvalue())
        self.assertEqual(r.style(self.profile),r.SEPARATE)

    def test_cancel_preview_does_not_write_copy_or_preference(self):
        with patch('builtins.input', side_effect=['1','2','','2','','1',str(self.output),'','0']), redirect_stdout(StringIO()) as result:
            r.menu(self.profile, self.project)
        self.assertIn('Cancelled.',result.getvalue())
        self.assertEqual(list(self.output.iterdir()),[])
        self.assertFalse(r._preferences_path().exists())


class DraftReadmeTests(unittest.TestCase):
    def setUp(self):
        source=Path(__file__).resolve().parents[1]/'scripts'/'draft_release'/'Prepare-DistributionPackageBuilderDraft.py'
        spec=importlib.util.spec_from_file_location('readme_test_draft',source)
        self.draft=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.draft)
        self.temp=Path(self.enterContext(TemporaryDirectory()))
        self.zip=self.temp/'source.zip'

    def extract(self, entries, version='1.3.0'):
        with ZipFile(self.zip,'w') as archive:
            for name, data in entries.items(): archive.writestr(name,data)
        with ZipFile(self.zip) as archive:
            return self.draft.reviewed_notes(archive,self.draft.zip_rows(archive,5000),version)

    def test_exact_readme_section_and_legacy_files(self):
        notes=b'# Example\n<!-- DPB RELEASE NOTES v1.2.0 BEGIN -->\nOld\n<!-- DPB RELEASE NOTES v1.2.0 END -->\n<!-- DPB RELEASE NOTES v1.3.0 BEGIN -->\nNew\n<!-- DPB RELEASE NOTES v1.3.0 END -->\n'
        self.assertEqual(self.extract({'README.md':notes,'RELEASE_NOTES-v1.1.0.md':b'Prior'}),b'New\n')
        self.assertEqual(self.extract({'README.md':b'# Example','README-v1.3.0.md':b'New'}),b'New')
        self.assertEqual(self.extract({'README.md':b'# Example','RELEASE_NOTES-v1.3.0.md':b'Old format'}),b'Old format')
        with self.assertRaisesRegex(ValueError,'Missing'):
            self.extract({'README.md':notes},'1.4.0')

    def test_ambiguous_duplicate_or_unclosed_sections_block(self):
        notes=b'<!-- DPB RELEASE NOTES v1.3.0 BEGIN -->\nNew\n<!-- DPB RELEASE NOTES v1.3.0 END -->\n'
        for input_files in ({'README.md':notes,'README-v1.3.0.md':b'New'},
                            {'README.md':notes+notes},
                            {'README.md':notes.split(b' END')[0]},
                            {'README-v1.3.0.md':b'New','RELEASE_NOTES-v1.3.0.md':b'Other'}):
            with self.subTest(input_files=input_files),self.assertRaises(ValueError): self.extract(input_files)


if __name__=='__main__': unittest.main()
