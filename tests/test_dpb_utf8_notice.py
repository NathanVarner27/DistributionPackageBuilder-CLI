"""Exercise the frozen license command on a redirected Windows-style stream."""
from contextlib import redirect_stdout
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from dbp import cli


class NoticeOutputTests(unittest.TestCase):
    def test_frozen_notice_prints_exact_unicode_on_legacy_stream(self):
        text = 'Reviewed attribution: Дмитрий\n'
        self.assertRaises(UnicodeEncodeError, text.encode, 'cp1252')
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'DPB-RELEASE-LICENSES.txt'
            path.write_bytes(text.encode('utf-8'))
            raw = io.BytesIO()
            out = io.TextIOWrapper(raw, encoding='cp1252', newline='\r\n')
            with redirect_stdout(out), patch.object(sys, 'frozen', True, create=True), \
                    patch.object(sys, '_MEIPASS', d, create=True):
                self.assertEqual(cli.main(['--licenses']), 0)
            out.flush()
            self.assertEqual(raw.getvalue(), text.replace('\n','\r\n').encode('utf-8'))
            self.assertEqual(path.read_bytes(), text.encode('utf-8'))


if __name__ == '__main__':
    unittest.main()
