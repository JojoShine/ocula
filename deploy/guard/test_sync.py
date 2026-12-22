import tempfile
import unittest
from pathlib import Path
from sync import markers, nft_batch, plan


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.config = dict(host="example.org", firewall=True, protect=["9.9.9.0/24"])
        self.data = dict(host="example.org", revision="a" * 64, blocks=[
            dict(ip="8.8.4.4", mode="both", until=1070),
            dict(ip="2001:4860:4860::8888", mode="nginx", until=1010)])

    def test_slots_and_scoped_firewall(self):
        files, sets, complete = plan(self.config, self.data, 1000)
        self.assertTrue(complete)
        self.assertEqual(files, {"8.8.4.4.100", "8.8.4.4.101", "8.8.4.4.102", "2001:4860:4860::8888.100"})
        batch = nft_batch("shop", sets)
        self.assertIn("8.8.4.4 timeout 30s", batch)
        self.assertNotIn("2001:", batch)
        self.assertNotIn("ruleset", batch)
        self.assertIn("8.8.4.4 timeout 1s", nft_batch("shop", plan(self.config, self.data, 1069)[1]))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "receipt").touch()
            markers(path, files)
            markers(path, plan(self.config, self.data, 1071)[0])
            self.assertEqual(list(path.iterdir()), [path / "receipt"])

    def test_local_protection_and_invalid_input(self):
        for ip in ("9.9.9.9", "127.0.0.1", "10.0.1.1", "::1", "224.0.0.1"):
            self.data["blocks"][0]["ip"] = ip
            _, sets, complete = plan(self.config, self.data, 1000)
            self.assertFalse(complete)
            self.assertFalse(sets[4] or sets[6])
        self.data["blocks"][0]["ip"] = "../bad"
        with self.assertRaises(ValueError):
            plan(self.config, self.data, 1000)
        with self.assertRaises(ValueError):
            nft_batch("shop;other", {})
        with self.assertRaises(ValueError):
            plan(self.config, dict(self.data, host="other.test"), 1000)
