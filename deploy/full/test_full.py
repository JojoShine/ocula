import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import engines


class FullInstallTests(unittest.TestCase):
    def test_address_is_not_an_origin_or_dotenv_assignment(self):
        for host in ('monitor.example.org', '192.0.2.9', 'intranet'):
            self.assertTrue(engines.valid_host(host))
        for host in ('127.1', '1234', '999.9.9.9', 'https://example.org', '-host', 'a..b',
                     'example.org:443', 'host\nSECRET=x', 'host;id', 'host/ocula', 'user@host'):
            self.assertFalse(engines.valid_host(host))

    def test_rejects_foreign_and_partial_installation_before_issuing_credentials(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(engines, 'ROOT', Path(tmp)), \
                patch.object(engines, 'HERE', Path(tmp)), patch.object(engines, 'fingerprint'), \
                patch.object(engines, 'register') as register:
            (Path(tmp)/'managed.json').touch()
            with self.assertRaisesRegex(ValueError, 'existing engine'):
                engines.install('fresh.example.org')
            (Path(tmp)/'started').touch()
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                engines.install('fresh.example.org')
            register.assert_not_called()

    def test_repeat_only_verifies_existing_engines(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(engines, 'ROOT', Path(tmp)), \
                patch.object(engines, 'HERE', Path(tmp)), patch.object(engines, 'fingerprint', return_value='pin'), \
                patch.object(engines, 'register') as register, patch('subprocess.Popen') as proc:
            root = Path(tmp)
            (root/'keys').mkdir()
            (root/'engines').mkdir()
            (root/'started').touch()
            (root/'managed.json').touch()
            (root/'engine-catalog.json').write_text('{}')
            for key in engines.KEYS:
                (root/'keys'/key).touch()
            for name in engines.SOURCES:
                (root/'engines'/name).touch()
            task = proc.return_value.__enter__.return_value
            task.wait.return_value = 0
            rows = [dict(key=key, version='1', rules=1) for key in engines.KEYS]
            task.stdout = [json.dumps(dict(report=dict(rows=rows)))]
            with contextlib.redirect_stdout(io.StringIO()):
                engines.install('fresh.example.org')
            req = json.loads(task.stdin.__enter__.return_value.write.call_args.args[0])
            self.assertEqual(req['action'], 'verify')
            self.assertEqual(req['packages'], [])
            self.assertNotIn('tokens', req)
            register.assert_called_once_with('fresh.example.org', 'pin', 'finish', rows)
