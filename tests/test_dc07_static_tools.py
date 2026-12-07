import contextlib
import io
import os
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile
from dbp import cli, static_tools as s

def png(w,h):
    def chunk(k,d):
        return struct.pack('>I',len(d))+k+d+struct.pack('>I',zlib.crc32(k+d))
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',w,h,8,0,0,0,0))+chunk(b'IDAT',zlib.compress(b'\0'*((w+1)*h)))+chunk(b'IEND',b'')

class StaticTools(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)

    def test_store_presets(self):
        self.assertEqual([x[1:] for x in s.ART['1'][1]],[(300,300),(150,150),(71,71)])
        self.assertIn(('screenshot-1366',1366,768),s.ART['4'][1])

    def test_png_rejects_bad_crc_or_trailing_bytes(self):
        data=png(12,17)
        self.assertEqual(s.png_size(data),(12,17))
        for bad in (data[:-1],data+b'x',data[:30]+b'\xff'+data[31:]):
            with self.assertRaises(ValueError):s.png_size(bad)

    def test_art_snapshot_preserves_source(self):
        p=self.root/'original.png'
        raw=png(21,40); p.write_bytes(raw)
        out=self.root/'result';out.mkdir()
        def fake(src,dest,sizes,mode,pad):
            self.assertEqual(src.read_bytes(),raw)
            self.assertNotEqual(src,p)
            for x in sizes:(dest/(x['name']+'.png')).write_bytes(png(x['w'],x['h']))
        result=s.generate_art(p,'1','fit','navy',out,renderer=fake)
        self.assertEqual(len(result['outputs']),3)
        self.assertEqual(p.read_bytes(),raw)
        self.assertTrue((out/'ArtworkVerification.json').is_file())

    def test_wrong_renderer_output_gets_no_receipt(self):
        p=self.root/'original.png';p.write_bytes(png(3,3))
        def fake(src,dest,sizes,mode,pad):
            (dest/'tile-300.png').write_bytes(png(4,4))
        with self.assertRaisesRegex(ValueError,'dimensions differ'):
            s.generate_art(p,'1','fit','navy',self.root,renderer=fake)
        self.assertFalse((self.root/'ArtworkVerification.json').exists())

    def test_package_local_hash_match_mismatch_and_no_claim(self):
        p=self.root/'demo.zip'
        with ZipFile(p,'w') as z:z.writestr('README.txt','hello')
        self.assertIn('Checksum: MATCH',s.package_report(p,s.sha(p)))
        self.assertIn('Checksum: MISMATCH',s.package_report(p,'0'*64))
        self.assertIn('no trusted expected hash',s.package_report(p))
        self.assertIn('Archive CRC: verified',s.package_report(p))
        (self.root/'demo.exe').write_bytes(b'demo')
        self.assertNotIn('Archive CRC',s.package_report(self.root/'demo.exe'))

    def test_archive_path_is_fail_closed(self):
        p=self.root/'demo.zip'
        with ZipFile(p,'w') as z:z.writestr('../outside','hello')
        with self.assertRaisesRegex(ValueError,'unsafe'):
            s.package_report(p)
        self.assertFalse((self.root.parent/'outside').exists())

    def test_link_validation(self):
        self.assertEqual(s.public_link('https://example.com/project'),'https://example.com/project')
        for bad in ('http://example.com','https://a:b@example.com','https://a.com/?token=abc',
                    'https://a.com:77/x','https://example.com/hi#private','https://a.com/hi\nbye'):
            with self.assertRaises(ValueError):s.public_link(bad)

    def test_text_keeps_untested_status(self):
        report=s.discoverability('ProjectShell','1.2.0','https://github.com/n/p',
                                 {'1':'https://github.com/n/p/releases'})
        self.assertIn('https://github.com/n/p/releases',report)
        self.assertIn('not a record of successful publication',report)
        self.assertEqual(report.count('Result: [not checked]'),10)
        self.assertIn('SourceForge',report)

    def test_real_menu_export_and_reset_without_repository(self):
        output=io.StringIO()
        p=self.root/'demo.png';p.write_bytes(png(1,2))
        with patch.dict(os.environ,{'LOCALAPPDATA':str(self.root)}),patch.object(cli,'recent_repo',return_value=None),contextlib.redirect_stdout(output),patch(
            'builtins.input',side_effect=['23','1',str(p),'8','7','EXPORT','ProjectShell','1.2.0','','1','https://example.com/release','','0','0']):
            self.assertEqual(cli.main([]),0)
        self.assertIn('Artwork selections reset. No files removed.',output.getvalue())
        f,=self.root.rglob('Discoverability-Checklist.txt')
        self.assertIn('https://example.com/release',f.read_text())
        self.assertTrue(p.exists())

    @unittest.skipUnless(os.name=='nt','Windows System.Drawing required')
    def test_windows_native_renderer_verified(self):
        p=self.root/'original.png';p.write_bytes(png(15,22))
        out=self.root/'result';out.mkdir()
        result=s.generate_art(p,'1','fit','navy',out)
        self.assertEqual(result['outputs']['tile-71.png']['size'],[71,71])
