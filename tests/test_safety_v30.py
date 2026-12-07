import unittest, tempfile, json, struct
from pathlib import Path
from unittest.mock import patch
from dbp import safety_v30 as m
from dbp.distribution_safety import SafetyError
class Tests(unittest.TestCase):
    def pe(self):
        b=bytearray(1024);b[:2]=b'MZ';struct.pack_into('<I',b,60,64);b[64:68]=b'PE\0\0';struct.pack_into('<HHIIIHH',b,68,0x8664,1,0,0,0,112,0);struct.pack_into('<H',b,88,0x20b);struct.pack_into('<II',b,216,512,512);struct.pack_into('<I',b,236,0x60000000);return b
    def test_pe(self):self.assertEqual(m.pe_structure(self.pe())['overlay_bytes'],0)
    def test_bad_pe(self):
        with self.assertRaises(SafetyError):m.pe_structure(b'MZ')
    def test_bad_section(self):
        b=self.pe();struct.pack_into('<I',b,220,900)
        with self.assertRaises(SafetyError):m.pe_structure(b)
    def test_wx(self):
        b=self.pe();struct.pack_into('<I',b,236,0xe0000000);self.assertEqual(m.pe_structure(b)['writable_executable_sections'],1)
    def test_privacy(self):
        with tempfile.TemporaryDirectory() as t,patch.object(m.v,'state',return_value=Path(t)):
            f=Path(t)/'a.json';f.write_text(json.dumps({'path':r'C:\Users\Example\file','token':'sample'}));r=m.receipt_privacy([f]);self.assertTrue(r['privacy_findings_present']);self.assertNotIn('Example',str(r));self.assertEqual(r['formal_accepted'],0)
    def test_duplicate(self):
        with tempfile.TemporaryDirectory() as t,patch.object(m.v,'state',return_value=Path(t)):
            f=Path(t)/'a.json';f.write_text('{}')
            with self.assertRaises(SafetyError):m.receipt_privacy([f,f])
    def test_no_missing(self):
        with patch.object(m.v,'deps',return_value={'git':{'status':'located'}}),patch.object(m.v,'catalogue_preview',return_value={'status':'No mapped missing dependencies'}):self.assertFalse(m.live_dependencies('unused','REVIEW LIVE DEPENDENCIES')['actual_missing_dependency_preview'])
    def test_missing(self):
        with patch.object(m.v,'deps',return_value={'git':{'status':'missing'}}),patch.object(m.v,'catalogue_preview',return_value={'status':'PREVIEW_VERIFIED','targets':['Git.Git'],'action_performed':False}):self.assertTrue(m.live_dependencies('unused','REVIEW LIVE DEPENDENCIES')['actual_missing_dependency_preview'])
    def test_wrong_target(self):
        with patch.object(m.v,'deps',return_value={'git':{'status':'missing'}}),patch.object(m.v,'catalogue_preview',return_value={'status':'PREVIEW_VERIFIED','targets':['wrong'],'action_performed':False}):
            with self.assertRaises(SafetyError):m.live_dependencies('unused','REVIEW LIVE DEPENDENCIES')
    def test_no_approval(self):
        with self.assertRaises(SafetyError):m.live_dependencies('unused','')
