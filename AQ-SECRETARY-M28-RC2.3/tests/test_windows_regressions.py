"""M28 Windows regression cases; synthetic data only."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from helpers import SRC, SecTestCase
from aqsec.config import load


class WindowsRegressions(SecTestCase):
    def test_cli_json_survives_legacy_console_codepage(self):
        config = self.tmp/'cli-config.json'
        config.write_text(json.dumps({'state_dir': str(self.tmp/'حالت فارسی')}), encoding='utf-8')
        env = os.environ.copy()
        env['PYTHONIOENCODING'] = 'cp1252'
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        proc = subprocess.run([sys.executable, '-B', '-m', 'aqsec', '--config', str(config), 'init'], cwd=SRC, env=env, capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode('cp1252', errors='replace'))
        result = json.loads(proc.stdout.decode('cp1252'))
        self.assertEqual(Path(result['state']), self.tmp/'حالت فارسی')

    def test_native_state_prefix_in_unicode_directory(self):
        state = self.tmp/'حالت فارسی'
        cfg = load(overrides={'state_dir': str(state)}, root=SRC)
        for section, key in [('archive', 'inbox'), ('archive', 'store'), ('transfers', 'mock_remote_dir')]:
            self.assertTrue(Path(cfg[section][key]).is_relative_to(state))

    def test_server_log_survives_legacy_console_codepage(self):
        from aqsec.server import serve
        import io
        from unittest.mock import patch
        sec = self.make({'state_dir': str(self.tmp/'حالت فارسی')})
        output = io.TextIOWrapper(io.BytesIO(), encoding='cp1252')
        try:
            with patch('sys.stdout', output), patch('aqsec.server.ThreadingHTTPServer.serve_forever'):
                serve(sec, host='127.0.0.1', port=0, tick_seconds=3600)
        finally:
            sec.shutdown()

if __name__ == '__main__':
    unittest.main()
