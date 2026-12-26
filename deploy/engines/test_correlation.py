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

    def test_counters_and_public_status(self):
        from unittest.mock import patch
        state = dict(errors=["visits.TimeoutExpired"], crs=dict(checked=11, at=1, private="hidden"))
        with patch.object(worker, 'detect', return_value=[{}]), patch.object(worker, 'push', return_value=0), \
                patch.object(worker, 'web') as web, patch.object(worker, 'enabled', {'crs', 'sigma'}):
            worker.record(state, 'crs', b'', 2)
            first = state['crs']['since']
            worker.record(state, 'crs', b'', 3)
            state["crs"]["private"] = "hidden"
            worker.publish_http_status(state)
            status = json.loads(web.call_args.args[-1])
            self.assertEqual(status['enabled'], ['crs'])
            self.assertEqual(status['batches']['crs']['totalChecked'], 5)
            self.assertEqual(status['batches']['crs']['totalHits'], 2)
            self.assertEqual(status['batches']['crs']['since'], first)
            self.assertNotIn("private", status['batches']['crs'])
            self.assertTrue(status['batches']['sigma']['failed'])
            self.assertNotIn('zap', status['batches'])
