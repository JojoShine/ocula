import hashlib
import json
import unittest
import worker


class CorrelationTest(unittest.TestCase):
    def test_no_guess_on_duplicate_targets(self):
        rows = [dict(at=at, host="example.test", path="/orders", method="POST", status=200,
                     requestHeaders={}, responseHeaders={}, query={"page": 1})
                for at in ("2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z")]
        entries = json.loads(worker.archive(rows))['log']['entries']
        item = dict(uri="http://example.test/orders", method="POST")
        zap = dict(site=[dict(alerts=[dict(instances=[item])])])
        worker.correlate("zap", [zap], entries, ["first", "second"])
        self.assertNotIn("_oculaRef", zap)
        worker.correlate("zap", [zap], entries[:1], ["first"])
        self.assertEqual(zap["_oculaRef"], "first")
        self.assertEqual(zap["@generated"], rows[0]["at"])
        uid = hashlib.sha256(json.dumps(entries[1], sort_keys=True).encode()).hexdigest()
        crs = dict(transaction=dict(unique_id=uid))
        worker.correlate("crs", [crs], entries, ["first", "second"])
        self.assertEqual(crs.pop("_oculaRef"), "second")
        worker.correlate("crs", [crs], entries[1:]*2, ["first", "second"])
        self.assertNotIn("_oculaRef", crs)
