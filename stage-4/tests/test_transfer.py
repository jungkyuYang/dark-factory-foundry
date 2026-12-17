"""Stage 4: state transfer, restarts and Stage 1/2/3 -> 4 upgrades. Disposable servers only;
every configured URL is reset."""
import json
import os
import subprocess
import time

import httpx

from contract import API, ONE, TWO, VALID, base_url, exact, fleet, main, pkg, span


class Base(API):
    def prepare(self):
        """A Stage 4 history using every new request; keyed replies are kept for replay."""
        self.reset(fleet(3))
        for v in (ONE, "1.5.0", TWO):
            self.release("lib", v, day=0)
        for v in ("1", "2"):
            self.release("lib", v, "heron", day=0)
        self.adv("A", "lib", day=0)
        self.adv("B", "lib", severity=50, day=0)
        self.adv("H", "lib", [span(None, "2")], eco="heron", day=0)
        kept = []

        def keep(path, body, role, status, key, reply):
            kept.append((path, body, role, status, key, reply))
            return reply

        keep("/deployments/d1/scans", dict(day=1, packages=[pkg("lib")]), "scanner", 200,
             "t-scan", self.scan("d1", [pkg("lib")], 1, key="t-scan"))
        self.scan("d2", [pkg("lib", "1.5.0"), pkg("lib", "1", "heron")], 1)
        bad = dict(day=1, packages=[pkg("lib", "9.0.0")])
        keep("/deployments/d3/scans", bad, "scanner", 409, "t-bad-scan",
             self.call("/deployments/d3/scans", bad, "scan", 409, "unknown_release",
                       key="t-bad-scan"))
        self.tick(5)
        keep("/advisories/B/amendments", dict(day=5, severity=95), "feed", 200, "t-amend",
             self.amend("B", 5, severity=95, key="t-amend"))
        keep("/advisories/A/exploited", dict(day=6, since=2), "feed", 200, "t-flag",
             self.flag("A", 6, since=2, key="t-flag"))
        keep("/acceptances", dict(deployment_id="d1", advisory_id="A", until=20, day=6), "red",
             201, "t-accept", self.accept("d1", "A", 20, 6, "red", key="t-accept"))
        keep("/acceptances", dict(deployment_id="d3", advisory_id="A", until=20, day=6), "ops",
             409, "t-accept-no",
             self.accept("d3", "A", 20, 6, "ops", 409, "not_exposed", key="t-accept-no"))
        keep("/advisories/H/withdrawal", dict(day=7), "feed", 200, "t-withdraw",
             self.withdraw("H", 7, key="t-withdraw"))
        keep("/deployments/d3/scans", dict(day=3, packages=[pkg("lib")]), "scanner", 200,
             "t-late", self.scan("d3", [pkg("lib")], 3, key="t-late"))
        self.change("d2", 8, criticality=4)
        self.freeze("d1", 8, 9, 8)
        self.yank("lib", "1.5.0", day=8)
        self.call("/tokens", dict(role="scanner", token="scan2", day=8))
        self.scanner = "scan2"
        moves = self.plan(9, 2, key="t-plan")
        keep("/plans", dict(day=9, slots=2), "ops", 201, "t-plan",
             {"plan": dict(day=9, slots=2, upgrades=moves)})
        self.tick(10)
        return kept

    def check(self, kept, mutate=True):
        """Replies replay exactly; records, the past and what was known agree with the model;
        then (mutate) the service keeps working as the exporting one would."""
        for path, body, role, status, key, reply in kept:
            role = self.scanner if role == "scanner" else role
            exact(self.call(path, body, role, status, key=key), reply, f"replay {path}")
        for aid in ("A", "B", "H"):
            self.advisory(aid)
        for dep in ("d1", "d2", "d3"):
            exact(self.call(f"/deployments/{dep}"), {"deployment": self.m.deployment(dep)})
        self.agree_everywhere(knowns=mutate)
        if not mutate:
            return
        self.call("/deployments/d1/scans", dict(day=10, packages=[]), "scan", 401)
        self.plan(10, 1)
        self.call("/plans", dict(day=10, slots=1), status=409, error="already_planned")
        self.tick(20)
        self.scan("d2", [pkg("lib", TWO)], 5, 409, "stale_time")
        self.scan("d2", [pkg("lib", TWO)], 6)            # late scans still allowed
        self.amend("A", 20, severity=30)
        self.accept("d1", "B", 30, 20, "red")
        self.agree_everywhere()


class Roundtrip(Base):
    def test_export_import_roundtrip(self):
        kept = self.prepare()
        doc = self.export()
        json.dumps(doc)
        self.call("/_test/reset", fleet(1), None, 204)
        self.restore(doc)
        self.restore(doc)                                # importing again is the same
        self.check(kept)
        self.restore(self.export())
        self.agree_everywhere(knowns=False)

    def test_rejected_import_and_reset_change_nothing(self):
        kept = self.prepare()
        doc = self.export()
        bad = [None, [], {}, "invalid", 5, True, {"unrecognized": 1}, [doc]]
        if isinstance(doc, dict) and doc:
            bad.append({k: None for k in doc})
        for i, body in enumerate(bad):
            with self.subTest(i=i):
                self.call("/_test/import", body, None, 422, VALID)
        self.call("/_test/import", None, None, 422, VALID, raw=json.dumps(doc).encode()[:-7])
        first = fleet()["deployments"][0]
        for body in (dict(fleet(), extra=1), dict(fleet(), ops_token=""),
                     dict(fleet(), deployments=[dict(first, team_id="x")]),
                     dict(fleet(), deployments=[dict(first, criticality=6)]),
                     dict(fleet(), deployments=[dict(first, windows=[])])):
            self.call("/_test/reset", body, None, 422, VALID)
        self.check(kept, mutate=False)
        self.check(kept)

    @staticmethod
    def wait_healthy(client):
        until = time.monotonic() + 60
        while time.monotonic() < until:
            try:
                if client.get("/health", timeout=1).status_code == 200:
                    return True
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        return False

    def test_restart_keeps_state_and_replies(self):
        name = os.getenv("RESTART_CONTAINER")
        if not name:
            self.skipTest("set RESTART_CONTAINER to the dedicated Docker container of BASE_URL")
        kept = self.prepare()
        for action in ("kill", "start"):
            subprocess.run(["docker", action, "--", name], timeout=60, check=True,
                           capture_output=True)
        self.assertTrue(self.wait_healthy(self.client), "no healthy response within 60 s")
        self.check(kept)


class Upgrade(API):
    """A document exported by a disposable earlier-stage service imports into Stage 4."""

    def legacy(self, stage):
        url = os.getenv(f"STAGE{stage}_URL", "").rstrip("/")
        if not url:
            self.skipTest(f"set STAGE{stage}_URL to a disposable stage-{stage} service")
        self.assertNotEqual(url, base_url(), "earlier stage must be a separate service")
        names = [{}] if stage == 1 else [{}, dict(ecosystem="heron"), dict(ecosystem="wren"),
                                         dict(ecosystem="crane")]
        versions = {"": (ONE, TWO, ONE), "heron": ("1", "2", "1.0"),
                    "wren": (ONE + "+r", TWO, ONE + "+s"), "crane": ("01", "2", "1-0")}
        calls, records = [], {}
        with self.open_client(url) as old:
            self.call("/_test/reset", fleet(3), None, 204, client=old)

            def remember(path, body, role, status, error=None):
                key = f"legacy-{len(calls)}"
                reply = self.call(path, body, role, status, error, key, client=old)
                calls.append(((path, body, role, status, error, key), reply))
                return reply

            packages = []
            for i, eco in enumerate(names):
                low, fixed, scanned = versions[eco.get("ecosystem", "")]
                for v in (low, fixed):
                    remember("/releases", dict(eco, package="lib", version=v, day=0), "feed", 201)
                remember("/releases", dict(eco, package="lib", version=low, day=0), "feed", 409,
                         "already_released")
                packages.append(dict(eco, package="lib", version=scanned))
            for i, eco in enumerate(names):
                fixed = versions[eco.get("ecosystem", "")][1]
                remember("/advisories", dict(eco, advisory_id=f"X{i}", package="lib",
                                             severity=90, likelihood=50,
                                             ranges=[span(None, fixed)], day=min(i, 1)),
                         "feed", 201)
            remember("/advisories/X0/exploited", dict(day=1), "feed", 200)
            remember("/deployments/d1/scans", dict(day=2, packages=packages), "scan", 200)
            remember("/deployments/d2/scans", dict(day=2, packages=packages[:1]), "scan", 200)
            remember("/deployments/d3/scans",
                     dict(day=2, packages=[dict(package="nope", version=ONE)]), "scan", 409,
                     "unknown_release")
            remember("/plans", dict(day=3, slots=0), "ops", 201)
            for i in range(len(names)):
                records[f"X{i}"] = self.call(f"/advisories/X{i}", client=old)["advisory"]
            doc = self.call("/_test/export", role=None, client=old)
        self.restore(doc)
        return calls, records, names, packages

    def replay(self, calls):
        for args, reply in calls:
            exact(self.call(*args), reply, f"replay {args[0]}")

    def upgrade(self, stage):
        calls, records, names, packages = self.legacy(stage)
        self.replay(calls)
        for aid, old in records.items():
            want = dict(old, ecosystem=old.get("ecosystem", "plain"), amended_day=None,
                        withdrawn_day=None)
            exact(self.call(f"/advisories/{aid}"), {"advisory": want})

        def rows(d2_open=True):
            out = []
            for dep in ("d1", "d2"):
                for i, (eco, p) in enumerate(zip(names, packages)):
                    if dep == "d2" and (i or not d2_open):
                        continue
                    out.append(dict(deployment_id=dep, advisory_id=f"X{i}",
                                    ecosystem=eco.get("ecosystem", "plain"), package="lib",
                                    version=p["version"], opened_day=2, fix_by=9,
                                    exploited=i == 0, overdue=False, via=["lib"],
                                    accepted_until=None))
            return dict(exposures=out, has_more=False)

        exact(self.call("/exposures"), rows())
        exact(self.call("/exposures?as_of=3&known=3"), rows())
        exact(self.call("/summary")["day"], 3)
        exact(self.call("/deployments/d1")["deployment"]["last_scan_day"], 2)
        # Before the highest day the document records: refused, though within 14 days.
        self.call("/deployments/d1/scans", dict(day=2, packages=[]), "scan", 409, "stale_time")
        if stage < 3:
            for path in ("/summary", "/exposures", "/deployments/d1"):
                self.call(path + "?as_of=2", status=422, error=VALID)
        else:
            exact(self.call("/exposures?as_of=2"), rows())
        self.call("/releases", dict(package="tick", version="6.0.0", day=6), "feed", 201)
        self.call("/deployments/d2/scans", dict(day=2, packages=[]), "scan", 409, "stale_time")
        self.call("/deployments/d2/scans", dict(day=3, packages=[]), "scan")   # late, allowed
        exact(self.call("/exposures?as_of=3&known=5"), rows())
        exact(self.call("/exposures?as_of=3&known=6"), rows(False))
        exact(self.call("/exposures?as_of=3"), rows(False))
        if stage == 3:
            for q in ("as_of=2&known=2", "as_of=0&known=1"):
                self.call("/exposures?" + q, status=422, error=VALID)
                self.call("/summary?" + q, status=422, error=VALID)
            exact(self.call("/exposures?as_of=2&known=3"), self.call("/exposures?as_of=2"))
        amended = self.call("/advisories/X0/amendments", dict(day=6, severity=50), "feed")
        exact(amended, {"advisory": dict(records["X0"], ecosystem="plain", severity=50,
                                         amended_day=6, withdrawn_day=None)})
        exact(self.call("/acceptances", dict(deployment_id="d1", advisory_id="X0", until=9,
                                             day=6), "red", 201),
              {"acceptance": {"deployment_id": "d1", "advisory_id": "X0", "from": 6,
                              "until": 9}})
        first = self.call("/exposures?deployment_id=d1")["exposures"][0]
        exact((first["advisory_id"], first["fix_by"], first["accepted_until"], first["overdue"]),
              ("X0", 92, 9, False))
        self.call(f"/advisories/X{len(names) - 1}/withdrawal", dict(day=6), "feed")
        self.restore(self.export())                     # a Stage 4 document keeps the floor
        self.call("/deployments/d1/scans", dict(day=2, packages=[]), "scan", 409, "stale_time")
        if stage == 3:
            self.call("/exposures?as_of=2&known=2", status=422, error=VALID)
        else:
            self.call("/summary?as_of=2", status=422, error=VALID)
        self.replay(calls)

    def test_stage1_document(self):
        self.upgrade(1)

    def test_stage2_document(self):
        self.upgrade(2)

    def test_stage3_document(self):
        self.upgrade(3)


if __name__ == "__main__":
    main()
