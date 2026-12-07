import contextlib
import io
import sys
import unittest
from unittest.mock import patch

from dbp.cli import main

class QuietNDlogMenuTests(unittest.TestCase):
    def test_missing_ndlog_status_is_only_printed_before_menu(self):
        out, err = io.StringIO(), io.StringIO()
        def choose(prompt):
            self.assertEqual(prompt.strip(), 'Number:')
            self.assertEqual(out.getvalue().count('NDlog: activity tracking off.'), 1)
            self.assertEqual(err.getvalue(), '')
            return next(choices)
        choices = iter(('bad', '0'))
        with (patch.dict(sys.modules, {'ndlog': None}),
              patch('dbp.cli.recent_repo', return_value=None),
              patch('builtins.input', side_effect=choose),
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            self.assertIn(main([]), (0, None))
        self.assertEqual(out.getvalue().count('NDlog: activity tracking off.'), 1)
        self.assertEqual(err.getvalue(), '')

    def test_explicit_probe_still_reports_missing_ndlog(self):
        out, err = io.StringIO(), io.StringIO()
        with (patch.dict(sys.modules, {'ndlog': None}),
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            self.assertEqual(main(['ndlog-check']), 3)
        self.assertIn('"recording": false', out.getvalue())
        self.assertEqual(err.getvalue(), '')
