import contextlib
import csv
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dbp import cli, distribution_center as center, distribution_exports as ex


def data():
    return {
        'meta':{
            'name':'ProjectShell', 'version':'1.2.0', 'publisher':'Nathan',
            'summary':'Workspace | launcher _example_ @everyone',
            'description':'<script>Pass & review</script>', 'notes':'Release finished.',
            'homepage':'https://example.com/docs/(new)|format',
            'keywords':'PowerShell, accessibility',
        },
        'channels':{'github':{'private':'Draft','check':{
            'status':'Public listing confirmed','detail':'Exact version | installer verified.',
            'time':'2026-12-05T00:00:00+00:00','link':'https://example.com/project',
        }}},
        'artifacts':[{'channel':'github','path':'C:/Private/secret.zip'}],
    }


def downloads_data():
    p=data()
    p['meta']['notes']='PRIVATE DRAFT: C:/Private/secret.zip'
    github='https://github.com/NathanVarner27/ProjectShell/releases/tag/v1.2.0'
    scoop='https://github.com/NathanVarner27/ProjectShell/blob/main/bucket/projectshell.json'
    def check(status, link='', detail=''):
        return {'status':status, 'time':'2026-12-05T00:00:00+00:00', 'link':link, 'detail':detail}
    p['channels']={
        'github':{'version':'v1.2.0','id':'NathanVarner27/ProjectShell',
                  'check':check('Public listing confirmed',github,
                                'The exact public release lists 3 uploaded asset(s). Downloads and installation were not tested.'),
                  'link':'https://example.com/arbitrary-link'},
        'ghcr':{'id':'NathanVarner27/ProjectShell','check':check('Public artifact confirmed')},
        'winget':{'id':'NathanVarner.ProjectShell','private':'Submitted',
                  'check':check('Pending approval','https://github.com/microsoft/winget-pkgs/pull/123')},
        'choco':{'id':'projectshell','private':'Submitted',
                 'check':check('Pending approval','https://community.chocolatey.org/packages/projectshell/1.2.0')},
        'scoop':{'id':'NathanVarner27/ProjectShell','package':'projectshell',
                 'check':check('Public manifest confirmed',scoop)},
        'store':{'id':'9NP5FTG4996Z','private':'Approved','link':'https://apps.microsoft.com/detail/9NP5FTG4996Z'},
    }
    return p


class Exports(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        env=patch.dict(os.environ,{'LOCALAPPDATA':t.name})
        env.start()
        self.addCleanup(env.stop)

    def test_github_and_reddit_use_intact_tables(self):
        for style in ('github','reddit'):
            text='\n\n'.join(ex.status_blocks(data(),style))
            self.assertIn('| Channel | Public result |',text)
            self.assertIn(' | --- | ',text)
            self.assertIn(r'version \| installer',text)
            self.assertIn('[View channel](https://example.com/project)',text)

    def test_commonmark_discord_and_slack_use_labeled_sections(self):
        for style in ('commonmark','discord','slack'):
            text='\n\n'.join(ex.status_blocks(data(),style))
            self.assertIn('GitHub Releases',text)
            self.assertIn('Public result',text)
            self.assertNotIn('| --- |',text)
            expected='<https://example.com/project|Open link>' if style=='slack' else '[Open link](https://example.com/project)'
            self.assertIn(expected,text)

    def test_discord_and_slack_do_not_create_mentions_or_raw_markup(self):
        for style in ('discord','slack'):
            text='\n'.join(ex.metadata_blocks(data(),style))
            self.assertNotIn('@everyone',text)
            self.assertNotIn('<script>',text)
            self.assertIn('＠everyone',text)
            self.assertIn('&lt;script&gt;',text)

    def test_public_omits_internal_evidence_fields_and_paths(self):
        p=data()
        pub='\n'.join(ex.status_blocks(p,'github'))
        inside='\n'.join(ex.status_blocks(p,'github',True))
        self.assertNotIn('Draft',pub)
        self.assertNotIn('Local files',pub)
        self.assertIn('Not applicable',inside)
        self.assertIn('Local files',inside)
        self.assertNotIn('secret.zip',inside)

    def test_invalid_or_injectable_link_not_written(self):
        self.assertEqual(ex.link('javascript:110','github','Link'),'')
        self.assertEqual(ex.link('https://u:pw@example.com/','slack','Link'),'')
        self.assertEqual(ex.link('https://example.com/?token=x','discord','Link'),'')
        self.assertEqual(ex.link('https://example.com/file)|more','github','Link'),
                         '[Link](https://example.com/file%29%7Cmore)')

    def test_discord_message_chunks_keep_whole_links_and_stay_under_limit(self):
        p=data()
        p['meta']['description']='😀 & ' * 275 + 'End of description.'
        p['meta']['notes']='Another long section ' * 70
        parts=ex.split_chat(ex.metadata_blocks(p,'discord'),'discord','Listing metadata')
        self.assertGreater(len(parts),1)
        self.assertTrue(all(ex.units(x)<=1800 for x in parts))
        self.assertEqual(sum('[Open link](https://example.com/docs/%28new%29%7Cformat)' in x for x in parts),1)
        self.assertIn('End of description', ''.join(parts))

    def test_always_export_scope_matched_csv_data(self):
        public=ex.export(data(),['github'])
        with (public/'Distribution-Data.csv').open(encoding='utf-8-sig',newline='') as f:
            r=next(csv.DictReader(f))
        self.assertNotIn('Submission (your record)',r)
        self.assertEqual(r['Public result'],'Public listing confirmed')
        private=ex.export(data(),['github'],True)
        with (private/'Distribution-Data.csv').open(encoding='utf-8-sig',newline='') as f:
            self.assertEqual(next(csv.DictReader(f))['Submission (your record)'],'Not applicable')
        self.assertTrue((public/'Metadata-Data.csv').is_file())
        self.assertNotEqual(public,private)

    def test_csv_formula_protection_applies_to_metadata(self):
        p=data()
        p['meta']['summary']='=1+2'
        dst=ex.export(p,['commonmark'])
        with (dst/'Metadata-Data.csv').open(encoding='utf-8-sig',newline='') as f:
            rows={x['Field']:x['Value'] for x in csv.DictReader(f)}
        self.assertEqual(rows['Short description'],"'=1+2")

    def test_all_five_export_separate_texts_without_network(self):
        with patch.object(center,'fetch',side_effect=AssertionError('Network prohibited')):
            dst=ex.export(data(),list(ex.FORMATS))
        self.assertEqual({x.name for x in dst.iterdir() if x.is_dir()},set(ex.FORMATS))
        for style,(_,ext,_) in ex.FORMATS.items():
            for start in ('Distribution-Status','Listing-Metadata'):
                self.assertTrue(list((dst/style).glob(start+'*'+ext)))
            self.assertIn('Nothing has been posted',(dst/style/'HOW-TO-USE.txt').read_text(encoding='utf-8'))

    def test_cli_reaches_export_with_english_choices(self):
        center.save({'one':data()})
        output=io.StringIO()
        steps=['25','1','17','6','1','0','0']
        with patch.object(cli,'recent_repo',return_value=None),patch('builtins.input',side_effect=steps),contextlib.redirect_stdout(output):
            self.assertEqual(cli.main([]),0)
        self.assertIn('Public share copy',output.getvalue())
        self.assertIn('Export complete',output.getvalue())
        self.assertIn('Nothing was posted',output.getvalue())
        self.assertEqual(len(list(self.root.rglob('HOW-TO-USE.txt'))),5)

    def test_download_availability_is_narrower_than_public_status(self):
        p=downloads_data()
        ordinary='\n'.join(ex.status_blocks(p,'github'))
        self.assertIn('Pending approval',ordinary)
        self.assertIn('winget-pkgs/pull/123',ordinary)
        for style in ex.FORMATS:
            with self.subTest(style=style):
                dst=ex.export(p,[style],downloads=True)
                out=dst/style
                self.assertEqual({x.name for x in dst.iterdir()},{style})
                self.assertEqual(len(list(out.iterdir())),2)
                text=(out/('Download-Availability'+ex.FORMATS[style][1])).read_text(encoding='utf-8')
                for expected in ('github.com/NathanVarner27/ProjectShell/releases/tag/v1.2.0',
                                 'ghcr.io/nathanvarner27/projectshell:1.2.0','bucket/projectshell.json'):
                    self.assertIn(expected,text)
                for absent in ('WinGet','Chocolatey','Microsoft Store','Pending approval','Submitted',
                               'winget-pkgs/pull','secret.zip','PRIVATE DRAFT','arbitrary-link'):
                    self.assertNotIn(absent,text)

    def test_download_copy_requires_evidence_matching_destination(self):
        p=downloads_data()
        github=p['channels']['github']
        github['check']['detail']=github['check']['detail'].replace('3 uploaded','0 uploaded')
        winget=p['channels']['winget']
        winget['check']['status']='Listed in catalog source'
        scoop=p['channels']['scoop']
        scoop['check']['link']='https://example.com/not-verified'
        p['channels']['ghcr']['check']['time']=''
        download='\n'.join(ex.download_blocks(p,'github'))
        self.assertIn('No download destinations',download)
        for absent in ('GitHub Releases','Container Registry','WinGet','Scoop','example.com'):
            self.assertNotIn(absent,download)

    def test_download_copy_accepts_confirmed_chocolatey_version(self):
        p=downloads_data()
        p['channels']['choco']['check']['status']='Public listing confirmed'
        download='\n'.join(ex.download_blocks(p,'commonmark'))
        self.assertIn('https://community.chocolatey.org/packages/projectshell/1.2.0',download)

    def test_cli_reaches_download_availability_without_checking_or_posting(self):
        center.save({'one':downloads_data()})
        output=io.StringIO()
        steps=['25','1','17','1','3','0','0']
        with patch.object(cli,'recent_repo',return_value=None),patch.object(center,'fetch',side_effect=AssertionError('Network prohibited')),patch('builtins.input',side_effect=steps),contextlib.redirect_stdout(output):
            self.assertEqual(cli.main([]),0)
        self.assertIn('Downloads available now',output.getvalue())
        self.assertIn('Nothing was posted',output.getvalue())
        self.assertEqual(len(list(self.root.rglob('Download-Availability.md'))),1)
        self.assertFalse(list(self.root.rglob('Distribution-Data.csv')))

    def test_empty_profile_keeps_readable_summary(self):
        p=data();p['channels']={}
        self.assertIn('No distribution channels',ex.status_blocks(p,'reddit')[-1])

    def test_slack_chunking_uses_utf16_and_neutralizes_mrkdwn(self):
        p=data();p['meta']['description']='😀 & * _ ~ ` @here ' * 90
        parts=ex.split_chat(ex.metadata_blocks(p,'slack'),'slack','Listing metadata')
        self.assertGreater(len(parts),1)
        self.assertTrue(all(ex.units(x)<=2500 for x in parts))
        self.assertNotIn('@here',''.join(parts))
        self.assertIn('＊',''.join(parts))
