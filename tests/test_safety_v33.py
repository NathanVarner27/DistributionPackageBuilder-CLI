import unittest
from unittest.mock import patch,Mock
from pathlib import Path
from datetime import datetime,timezone,timedelta
from dbp import safety_v33 as m
from dbp.distribution_safety import SafetyError

class Tests(unittest.TestCase):
    def test_unique_foundation(self):
        with patch.object(m,'candidates',side_effect=lambda p:[(Path(p),{'source_sha':'a'*40})]):self.assertEqual(m.foundation(),list(m.PREFIXES))
    def test_ambiguous_foundation(self):
        with patch.object(m,'candidates',return_value=[(Path('a'),{}),(Path('b'),{})]):
            with self.assertRaisesRegex(SafetyError,'ambiguous'):m.foundation()
    def test_foundation_mismatch(self):
        with patch.object(m,'candidates',side_effect=lambda p:[(Path(p),{'source_sha':('a' if p==m.PREFIXES[0] else 'b')*40})]):
            with self.assertRaises(SafetyError):m.foundation()
    def test_regression_old(self):
        with patch.object(m,'candidates',return_value=[(Path('a'),{})]),patch.object(m.old.lifecycle,'regression_evidence',return_value={'tests':465,'skipped':5}):
            with self.assertRaisesRegex(SafetyError,'No valid current'):m.regression()
    def test_regression_invalid(self):
        with patch.object(m,'candidates',return_value=[(Path('a'),{})]),patch.object(m.old.lifecycle,'regression_evidence',side_effect=SafetyError('bad log')):
            with self.assertRaises(SafetyError):m.regression()
    def test_regression_valid(self):
        f=Mock();f.name='valid';f.stat.return_value.st_mtime_ns=5
        with patch.object(m,'candidates',return_value=[(f,{})]),patch.object(m.old.lifecycle,'regression_evidence',return_value={'tests':475,'skipped':5}):self.assertEqual(m.regression(),str(f))
    def test_scan_mismatch(self):
        with patch.object(m,'candidates',return_value=[(Path('a'),{})]):
            with self.assertRaises(SafetyError):m.scan_receipt({'repository':'a/b','source_sha':'a'*40})
    def test_scan_newest(self):
        plan={'repository':'a/b','source_sha':'a'*40};row={'database':{'freshness_within_local_policy':True},'scanner_exits_ok':True,'structured_trivy_exit':0,'structured_counts':{'high_or_critical':0,'secrets':0}}
        now=datetime.now(timezone.utc);rec=plan|{'plan_sha256':m.pub.fingerprint(plan),'source':row,'artifacts':row}
        with patch.object(m,'candidates',return_value=[(Path('old'),rec|{'checked_at':(now-timedelta(hours=2)).isoformat()}),(Path('new'),rec|{'checked_at':now.isoformat()}),(Path('future'),rec|{'checked_at':(now+timedelta(days=1)).isoformat()})]):self.assertEqual(m.scan_receipt(plan),'new')
    def test_approval(self):
        with patch.object(m,'discover') as d:
            with self.assertRaises(SafetyError):m.automatic_index(None,'')
            d.assert_not_called()
    def test_dossier_no_public_authority(self):
        plan={'repository':'a/b','source_sha':'a'*40,'canonical_readback_verified':3,'assets':{'a':1,'b':2,'c':3}}
        with patch.object(m.p.receipts,'receipt'),patch.object(m.old.prior,'exact_stage',return_value=(Path('stage'),{'f':'h'})):
            r=m.reviewable(None,['a'],plan);self.assertEqual(len(r['evidence']),5);self.assertEqual(r['formal_accepted'],0);self.assertFalse(r['release_ready'])
