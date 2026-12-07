import unittest
from unittest.mock import patch
from dbp import safety_v15 as m
from dbp.distribution_safety import SafetyError
class Destinations(unittest.TestCase):
 def test_approval(self):
  with self.assertRaises(SafetyError):m.prepare('x',[1],'')
 def test_independent(self):
  with patch.object(m.life,'source',return_value=('root','sha',{'passed':True})),patch.object(m.profile,'store',side_effect=SafetyError('Store unavailable')),patch.object(m.ef,'readiness',return_value={'source_sha':'sha'}),patch.object(m.v,'save',return_value='receipt'):
   r=m.prepare('x',[3,4],'REVIEW SELECTED DESTINATIONS');self.assertEqual(r['results']['3']['status'],'review failed');self.assertEqual(r['results']['4']['status'],'blocked for publication');self.assertFalse(r['remote_mutations'])
 def test_ci(self):
  with patch.object(m.life,'source',return_value=('root','sha',{'passed':False})):
   with self.assertRaises(SafetyError):m.prepare('x',[1],'REVIEW SELECTED DESTINATIONS')
 def test_drift(self):
  with patch.object(m.life,'source',side_effect=[('root','sha',{'passed':True}),('root','new',{})]):
   with self.assertRaises(SafetyError):m.prepare('x',[1],'REVIEW SELECTED DESTINATIONS')
 def test_proposal_missing_anchor(self):
  from dbp.installer_proposal import edit
  with self.assertRaises(SafetyError):edit('unrelated installer')
 def test_proposal_approval(self):
  from dbp.installer_proposal import propose
  with self.assertRaises(SafetyError):propose('root','parent','')
 def test_proposal_edit(self):
  from dbp.installer_proposal import edit
  fixture="    [switch]$Guided\n)\n$ErrorActionPreference = 'Stop'\n$choice = ''\ndo {\n    $choice = (Read-Host 'Number [1]').Trim()\n} while ($choice -notin @('0','1','2','3'))\n\n# These two launcher\n    if ($profiles.Count -gt 0) {\n"
  result=edit(fixture);self.assertIn('[switch]$Unattended',result);self.assertIn("$choice = '0'\nif (-not $Unattended)",result);self.assertIn('$profiles.Count -gt 0 -and -not $Unattended',result)
