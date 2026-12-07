import contextlib
import io
import os
import tempfile
import unittest
from unittest.mock import patch

from dbp import cli, distribution_center as center


class MarketingPreviewTests(unittest.TestCase):
    def test_marketing_preview_lists_planned_help_without_network_or_changes(self):
        p={'meta':{'name':'Demo','version':'1.2.0'},'channels':{},'artifacts':[]}
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ,{'LOCALAPPDATA':root}):
            center.save({'demo':p})
            out=io.StringIO()
            inputs=['25','1','20','0','0']
            with patch.object(cli,'recent_repo',return_value=None), patch('builtins.input',side_effect=inputs), \
                 patch.object(center,'fetch',side_effect=AssertionError('Preview must not contact the network')), \
                 contextlib.redirect_stdout(out):
                self.assertEqual(cli.main([]),0)
            text=out.getvalue()
            for phrase in ('Marketing and outreach ideas (AI)','AI coming soon','subreddits','news sites',
                           'press or submission emails','post titles','subject lines','tags','launch announcement ideas',
                           'will not send emails or post'):
                self.assertIn(phrase,text)
            self.assertEqual(center.load(),{'demo':p})
