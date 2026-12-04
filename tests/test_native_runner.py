# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise Make's native test runners without building or scanning anything."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class NativeRunnerTests(unittest.TestCase):
    def test_missing_fixture_does_not_hide_next_binary(self):
        for target, variable in [('check-core', 'CORE_TESTS'), ('check-detectors', 'DETECTOR_TESTS')]:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                for name, body in [('first', 'test -f synthetic-fixture'), ('second', 'touch ran-second')]:
                    path = directory / name
                    path.write_text('#!/bin/sh\n' + body + '\n')
                    path.chmod(0o700)
                args = ['make', '-s', '-f', str(ROOT / 'Makefile'), target,
                        f'{variable}={directory}/first {directory}/second']
                result = subprocess.run(args, cwd=tmp, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f'FAILED: {directory}/first\n', result.stderr)
                self.assertTrue((directory / 'ran-second').exists())
                (directory / 'synthetic-fixture').touch()
                subprocess.run(args, cwd=tmp, check=True, capture_output=True)
