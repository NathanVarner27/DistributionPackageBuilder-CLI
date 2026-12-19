import contextlib
import io
import re
import unittest
from unittest.mock import patch

from dbp import cli, distribution_center


class MainMenuOrder(unittest.TestCase):
    def test_options_are_in_order_and_distribution_center_keeps_25(self):
        out=io.StringIO()
        with patch.object(cli,'recent_repo',return_value=None), \
             patch.object(distribution_center,'menu') as center, \
             patch('builtins.input',side_effect=['25','0']), \
             contextlib.redirect_stdout(out):
            self.assertEqual(cli.main([]),0)
        center.assert_called_once_with(None)
        menu=out.getvalue().split(' 0. Exit',1)[0]
        self.assertEqual([int(x) for x in re.findall(r'^\s*(\d+)\.',menu,re.MULTILINE)],[*range(1,22),23,24,25,26])
        self.assertIn('25. Distribution Center',menu)
        self.assertLess(menu.index('Starting a release? Enter 25 for Distribution Center.'), menu.index('1. Select repository folder'))
