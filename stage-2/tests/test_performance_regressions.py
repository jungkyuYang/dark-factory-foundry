"""Small deterministic regressions for cached rankings and packed journals."""

import email.message
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import journal
from service import Store
from validation import Refusal, encode


INITIAL = {
    "teams": [{"team_id": "team", "token": "user"}],
    "deployments": [{"deployment_id": ident, "team_id": "team", "windows": list(range(7)),
                     "criticality": 1} for ident in ("a", "b")],
    "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
}


class PerformanceRegressions(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.filename = Path(temp.name) / "state.sqlite3"
        self.store = Store(self.filename)
        self.addCleanup(lambda: self.store.db.close())
        self.call("/_test/reset", INITIAL)

    def call(self, path, body=None, token="ops", key=None):
        headers = email.message.Message()
        headers["Authorization"] = f"Bearer {token}"
        headers["Idempotency-Key"] = key or str(len(self.store.state.retries))
        method = "GET" if body is None else "POST"
        payload = b"" if body is None else body if isinstance(body, bytes) else encode(body)
        return self.store.request(method, path, path[1:].split("/"), "", headers, payload)

    def release(self, package, version, day=0):
        return self.call("/releases", dict(package=package, version=version, day=day), "feed")

    def scan(self, ident, package, version, day, key=None, token="scan"):
        return self.call(f"/deployments/{ident}/scans",
                         dict(day=day, packages=[dict(package=package, version=version)]), token, key)

    def advisory(self, name, package, severity):
        return self.call("/advisories", dict(advisory_id=name, package=package, day=0,
                         ranges=[{"introduced": None, "fixed": "1.0.1"}],
                         severity=severity, likelihood=0), "feed")

    def plan(self, day):
        status, payload = self.call("/plans", dict(day=day, slots=1))
        self.assertEqual(status, 201)
        result = json.loads(payload)["plan"]["upgrades"]
        self.assertEqual(len(result), 1)
        return result[0]["deployment_id"], result[0]["version"]

    def test_ranking_reuses_phase_and_updates_on_mutations(self):
        self.advisory("old", "first", 95)
        self.advisory("new", "second", 80)
        for package in ("first", "second"):
            self.release(package, "1.0.0")
            self.release(package, "1.0.1")
        self.scan("a", "first", "1.0.0", 0)
        self.scan("b", "second", "1.0.0", 0)
        self.call("/deployments/b/changes", dict(day=0, criticality=2))
        self.assertEqual(self.plan(6), ("b", "1.0.1"))
        before = self.store.state.fleet.patch_rank
        self.assertEqual(self.plan(7), ("b", "1.0.1"))
        self.assertIs(before, self.store.state.fleet.patch_rank)
        self.assertEqual(self.plan(8), ("a", "1.0.1"))
        self.assertEqual(self.release("first", "1.0.2", 8)[0], 201)
        self.assertEqual(self.plan(9), ("a", "1.0.2"))
        self.call("/advisories/new/exploited", dict(day=9), "feed")
        self.assertEqual(self.plan(10), ("b", "1.0.1"))
        self.call("/deployments/b/changes", dict(day=10, windows=[3]))
        self.assertEqual(self.plan(11), ("a", "1.0.2"))
        self.scan("a", "first", "1.0.2", 11)
        self.assertEqual(self.plan(17), ("b", "1.0.1"))
        summary = json.loads(self.call("/summary")[1])
        self.assertEqual(summary, dict(day=17, open_exposures=1, overdue=0, exploited_open=1,
                                       risk=1600))

    def test_compact_and_legacy_snapshots_survive_rotation_and_restart(self):
        refusal = self.scan("a", "lib", "1.0.0", 0, "unknown")
        self.release("lib", "1.0.0")
        saved = self.scan("a", "lib", "1.0.0", 0, 'accepted"with-escape')
        self.call("/tokens", dict(role="scanner", token="rotated", day=1))
        later = self.scan("b", "lib", "1.0.0", 2, "same-inventory", "rotated")
        old_snapshot = self.call("/_test/export")[1]
        self.assertEqual(json.loads(old_snapshot)["format"], journal.TEXT)
        with patch.object(journal, "TEXT_BYTES", 1), patch.object(journal, "BLOCK_BYTES", 512):
            self.assertEqual(self.call("/_test/import", old_snapshot)[0], 204)
            snapshot = self.call("/_test/export")[1]
            self.assertEqual(json.loads(snapshot)["format"], journal.PACKED)
            self.assertGreater(len(json.loads(snapshot)["journal"]), 1)
            altered = json.loads(snapshot)
            altered["journal"][0] = "A" + altered["journal"][0][1:]
            with self.assertRaises(Refusal) as caught:
                self.call("/_test/import", altered)
            self.assertEqual(caught.exception.status, 422)
            self.assertEqual(self.call("/_test/export")[1], snapshot)
            self.assertEqual(self.call("/_test/import", json.loads(snapshot))[0], 204)
            self.store.db.close()
            self.store = Store(self.filename)
            self.assertEqual(self.call("/_test/export")[1], snapshot)
            self.assertEqual(self.scan("a", "lib", "1.0.0", 0, "unknown", "rotated"), refusal)
            self.assertEqual(self.scan("a", "lib", "1.0.0", 0, 'accepted"with-escape', "rotated"), saved)
            self.assertEqual(self.scan("b", "lib", "1.0.0", 2, "same-inventory", "rotated"), later)
            self.assertEqual(self.call("/plans", dict(day=3, slots=0))[0], 201)
            appended = self.call("/_test/export")[1]
            self.store.db.close()
            self.store = Store(self.filename)
            self.assertEqual(self.call("/_test/export")[1], appended)

    def test_deadline_cohorts_are_shared_and_reopening_replaces_dates(self):
        for version in ("1.0.2", "1.0.1", "1.0.0"):
            self.release("lib", version)
        self.scan("a", "lib", "1.0.0", 0)
        self.scan("b", "lib", "1.0.1", 0)
        for day, name in enumerate(("first", "second", "third")):
            self.call("/advisories", dict(advisory_id=name, package="lib", day=day,
                      ranges=[dict(introduced=None, fixed="1.0.2")], severity=45,
                      likelihood=0), "feed")
        for day, risk in ((90, 270), (91, 630), (92, 990), (93, 1350)):
            self.assertEqual(self.plan(day), ("a", "1.0.2"))
            self.assertEqual(json.loads(self.call("/summary")[1])["risk"], risk)
        held = self.store.state.fleet.deployments["b"].open["lib"]
        self.scan("b", "lib", "1.0.0", 93)
        self.assertIs(self.store.state.fleet.deployments["b"].open["lib"], held)
        choices = self.store.state.fleet.patch_choices["lib"]
        self.assertEqual(choices.cohorts.cache_info().misses, 1)
        self.assertEqual(choices.profile.cache_info().misses, 4)
        self.call("/deployments/a/scans", dict(day=93, packages=[]), "scan")
        self.scan("a", "lib", "1.0.0", 93)
        self.assertEqual(self.plan(94), ("b", "1.0.2"))
        self.assertEqual(json.loads(self.call("/summary")[1])["risk"], 810)

    def test_exploit_deltas_and_summary_are_linearizable(self):
        self.release("lib", "1.0.0")
        for ident in ("a", "b"):
            self.scan(ident, "lib", "1.0.0", 0)
        for i in range(25):
            self.advisory(f"flag{i}", "lib", 45)
        self.call("/plans", dict(day=91, slots=0))

        def request(i):
            if i % 2 == 0:
                result, _ = self.call(f"/advisories/flag{i // 2}/exploited", dict(day=91),
                                      "feed", f"exploit-{i}")
                self.assertEqual(result, 200)
            else:
                summary = json.loads(self.call("/summary")[1])
                self.assertEqual((summary["day"], summary["open_exposures"], summary["overdue"]),
                                 (91, 50, 50))
                self.assertEqual(summary["risk"], 50 * 45 * 5 + summary["exploited_open"] * 45 * 45)
                self.assertEqual(summary["exploited_open"] % 2, 0)

        with ThreadPoolExecutor(50) as executor:
            list(executor.map(request, range(50)))
        self.assertEqual(json.loads(self.call("/summary")[1])["risk"], 112500)
        self.call("/deployments/a/changes", dict(day=91, criticality=3))
        self.call("/deployments/b/scans", dict(day=91, packages=[]), "scan")
        snapshot = self.call("/_test/export")[1]
        self.assertEqual(self.call("/_test/import", snapshot)[0], 204)
        expected = dict(day=91, open_exposures=25, overdue=25, exploited_open=25, risk=168750)
        self.assertEqual(json.loads(self.call("/summary")[1]), expected)


if __name__ == "__main__":
    unittest.main()
