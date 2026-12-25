import io
import unittest
from contextlib import redirect_stderr
from charmifi.cli import main

class TestCli(unittest.TestCase):
    def test_bad_run(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(['run','--silent']),2)
    def test_bad_flags(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(['run','--network','1.2.3.4/24']),2)
