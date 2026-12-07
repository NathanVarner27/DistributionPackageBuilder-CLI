import contextlib
import csv
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dbp import distribution_center as dc
from dbp import distribution_import as imp


def profile():
    return {'meta':{'name':'Demo','version':'1.2.0'},'channels':{},'artifacts':[]}


def legacy(entries=None):
    entries=entries or [
        ('GitHub Releases','https://github.com/example/demo/releases/tag/v1.2.0','Not recorded'),
        ('GitHub Container Registry','','Not recorded'),
        ('WinGet','https://github.com/microsoft/winget-pkgs/pull/42','Awaiting approval'),
        ('Chocolatey','https://community.chocolatey.org/packages/demo.portable/1.2.0','Awaiting approval'),
        ('Scoop bucket','https://github.com/example/bucket/blob/main/bucket/demo.json','Not recorded'),
        ('Microsoft Store','https://apps.microsoft.com/detail/9N6ZWW792GSS','Awaiting approval'),
        ('SourceForge','https://sourceforge.net/projects/demo/files/v1.2.0/','Approved'),
    ]
    out=io.StringIO()
    w=csv.writer(out)
    w.writerow(['index','Channel','Local files','Submission (your record)','Public result','Discovery metadata','Checked (UTC)','Link','Evidence'])
    for i,(name,link,private) in enumerate(entries):
        w.writerow([i,name,3,private,'Public listing confirmed','Needs: Search keywords','2026-12-05T20:00:00+00:00',link,'A reported observation.'])
    return out.getvalue()


class CsvImport(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        env=patch.dict(os.environ,{'LOCALAPPDATA':t.name})
        env.start()
        self.addCleanup(env.stop)

    def test_seven_channel_legacy_report_sets_only_proven_fields(self):
        p=profile()
        result,changes,notes,follow=imp.build_plan(p,imp.parse_csv(legacy()))
        c=result['channels']
        self.assertFalse(p['channels'])
        self.assertEqual(len(c),7)
        self.assertEqual(c['github']['id'],'example/demo')
        self.assertEqual(c['choco']['private'],'Awaiting approval')
        self.assertEqual(c['winget']['review'],'42')
        self.assertNotIn('id',c['winget'])
        self.assertNotIn('id',c['ghcr'])
        self.assertNotIn('version',c['store'])
        self.assertNotIn('private',c['sf'])
        self.assertNotIn('asset',c['sf'])
        self.assertEqual(c['scoop']['package'],'demo')
        self.assertFalse(result['artifacts'])
        self.assertTrue(all('check' not in v for v in c.values()))
        self.assertTrue(any('GitHub Container Registry: add' in x for x in follow))
        self.assertTrue(any('older report' in n for n in notes))

    def test_precise_settings_round_trip_uses_distinct_store_version(self):
        p=profile()
        p['meta'].update(description='A detailed description',keywords='demo, tools')
        p['channels']={'ghcr':{'id':'example/demo-oci','version':'1.2.0'},
                       'store':{'id':'9N6ZWW792GSS','version':'1.2.1.0','private':'Awaiting approval'},
                       'sf':{'id':'demo','version':'v1.2.0','asset':'Demo Windows.zip'}}
        dst=dc.report(p)
        target,*_=imp.build_plan(profile(),imp.read_csv(dst/'Distribution-Settings.csv'))
        self.assertEqual(target,p)
        self.assertTrue((dst/'Distribution-Status.csv').exists())
        self.assertTrue((dst/'Distribution-Status.txt').exists())

    def test_rich_export_refuses_wrong_release(self):
        p=profile()
        p['channels']['github']={'id':'example/demo'}
        rows=imp.read_csv(dc.report(p)/'Distribution-Settings.csv')
        wrong=profile()
        wrong['meta']['version']='2.0'
        with self.assertRaisesRegex(dc.CenterError,'different application'):
            imp.build_plan(wrong,rows)

    def test_preserves_local_files_checks_and_provider_status(self):
        p=profile()
        p['artifacts']=[{'channel':'github','path':'private.zip'}]
        p['channels']['github']={'id':'example/demo','version':'v1.2.0',
                                 'check':{'status':'Public listing confirmed'}}
        p['channels']['choco']={'id':'other','private':'Action needed'}
        target,_,notes,_=imp.build_plan(p,imp.parse_csv(legacy()))
        self.assertEqual(target['artifacts'],p['artifacts'])
        self.assertEqual(target['channels']['github']['check'],p['channels']['github']['check'])
        self.assertEqual(target['channels']['choco'],p['channels']['choco'])
        self.assertTrue(any('destinations differ' in n or 'saved destination differ' in n for n in notes))

    def test_rejects_bad_header_repeated_channels_and_extra_cells(self):
        with self.assertRaises(dc.CenterError):imp.parse_csv('Name,Age\nx,1\n')
        with self.assertRaises(dc.CenterError):imp.parse_csv(legacy([('WinGet','','')]*2))
        with self.assertRaises(dc.CenterError):imp.parse_csv(legacy().strip()+',extra\n')

    def test_unrecognized_link_cannot_provide_settings_or_markdown_link(self):
        rows=imp.parse_csv(legacy([('GitHub Releases','https://example.invalid/a','Approved')]))
        p=profile()
        plan=imp.build_plan(p,rows)
        self.assertFalse(plan[0]['channels']['github'])
        s=imp.export_markdown(p,rows,plan).read_text(encoding='utf-8')
        self.assertNotIn('example.invalid',s)
        self.assertIn('Not applicable',s)

    def run_menu(self,actions,p=None):
        p=p or profile()
        dc.save({'demo':p})
        path=self.root/'Status.csv'
        path.write_text(legacy(),encoding='utf-8')
        with patch('builtins.input',side_effect=['1','21',str(path),*actions,'0']), contextlib.redirect_stdout(io.StringIO()) as out:
            dc.menu()
        return p,out.getvalue()

    def test_actual_menu_preview_export_does_not_save_settings(self):
        p,out=self.run_menu(['1'])
        self.assertIn('CSV preview for Demo 1.2.0: 7 channel(s).',out)
        self.assertIn('Markdown feedback saved',out)
        self.assertEqual(dc.load()['demo'],p)
        md=next(self.root.rglob('CSV-Release-Review.md')).read_text(encoding='utf-8')
        self.assertIn('Imported snapshot only',md)
        self.assertIn('Suggested next steps',md)

    def test_actual_menu_applies_only_after_explicit_confirmation(self):
        _,out=self.run_menu(['2','APPLY CSV'])
        self.assertIn('CSV settings applied',out)
        self.assertEqual(len(dc.load()['demo']['channels']),7)

    def test_actual_menu_cancellation_writes_nothing(self):
        p,out=self.run_menu(['2','no'])
        self.assertIn('Cancelled. Nothing changed.',out)
        self.assertEqual(dc.load()['demo'],p)
        self.assertFalse(list(self.root.rglob('CSV-Release-Review.md')))

    def test_provider_review_menu_excludes_direct_publishers(self):
        p=profile()
        p['channels']={'github':{'private':'Approved'},'choco':{},'store':{},'sf':{}}
        with patch('builtins.input',side_effect=['1','5']),contextlib.redirect_stdout(io.StringIO()) as out:
            dc.record_status(p)
        self.assertNotIn('GitHub Releases',out.getvalue())
        self.assertNotIn('SourceForge',out.getvalue())
        self.assertEqual(p['channels']['choco']['private'],'Awaiting approval')
        self.assertEqual(dc.report_rows(p)[0]['Submission (your record)'],'Not applicable')
