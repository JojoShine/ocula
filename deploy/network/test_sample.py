import json
import tempfile
import unittest
from pathlib import Path

from sample import record


class NetworkSample(unittest.TestCase):
    def test_sample_only_includes_selected_counter_fields_and_prunes_old_files(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            dev = base / 'eth0'
            (dev / 'statistics').mkdir(parents=True)
            (dev / 'ifindex').write_text('2')
            for i, field in enumerate(('rx_bytes','tx_bytes','rx_dropped','tx_dropped','rx_errors','tx_errors')):
                (dev / 'statistics' / field).write_text(str(100+i))
            (base / '2001-01-01.jsonl').touch()
            (base / 'other.jsonl').touch()
            record(dev, base, 8640000000000, 'boot')
            self.assertFalse((base / '2001-01-01.jsonl').exists())
            self.assertTrue((base / 'other.jsonl').exists())
            self.assertEqual(json.loads((base / '2243-10-17.jsonl').read_text()),
                             [8640000000000, 'boot', 'eth0', 2, 100, 101, 102, 103, 104, 105])
