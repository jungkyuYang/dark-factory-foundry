"""Stage 4: worst-case dependency graphs and realistic volume inside the specification's
budgets (1 s per request, 10 s for reset/import). Latency is logged for every request; the
only latency assertion is the specification's own budget. Disposable server only.

Dependencies runs by default. Volume (300 deployments, 600 advisories, 180 days) is opt-in
with SCALE=1.
"""
import os
import time
import unittest

from contract import (API, ONE, TIMINGS, TWO, exact, fleet, main, pkg, query, req, span)


def ver(i):
    return f"{i}.0.0"


class Dependencies(API):
    def test_infeasible_chain_cycle_diamond_and_shared_slots(self):
        self.reset(fleet(3))
        start = len(TIMINGS)
        # d1: a 28-package chain where every newer version of n{i} needs n{i+1} at 2.0.0 or
        # newer, and the newest link needs a package nobody runs: no upgrade is ever legal.
        for i in range(28):
            self.release(f"n{i}", day=0)
            nxt = f"n{i + 1}" if i < 27 else "absent"
            for v in range(2, 12):
                self.release(f"n{i}", ver(v), requires=[req(nxt, TWO)], day=0)
            self.adv(f"C{i:02}", f"n{i}", severity=95, day=0)
        # plus a two-package cycle that is only legal when both move together.
        for name, other in (("x", "y"), ("y", "x")):
            self.release(name, day=0)
            self.release(name, TWO, requires=[req(other, TWO)], day=0)
        self.adv("X", "x", severity=91, day=0)
        # d2 and d3: a heron diamond. top and side need base below 2; their 2s need base 2.
        for eco_v in ("1", "2"):
            reqs = [req("base", None, "2")] if eco_v == "1" else [req("base", "2")]
            for name in ("top", "side"):
                self.release(name, eco_v, "heron", requires=reqs, day=0)
            self.release("base", eco_v, "heron", day=0)
        self.adv("D", "base", [span(None, "2")], severity=70, eco="heron", day=0)
        chain = [pkg(f"n{i}") for i in range(28)] + [pkg("x"), pkg("y")]
        self.scan("d1", chain, 1)
        diamond = [pkg(n, "1", "heron") for n in ("base", "side", "top")]
        self.scan("d2", diamond, 1)
        self.scan("d3", diamond, 1)
        exact(self.plan(1, 1), [])                       # nothing fits in one slot
        moves = self.plan(2, 3)                          # x+y (2) or the shared diamond (3)
        self.assertTrue(moves, "three slots allow a closing set")
        moves = self.plan(3, 1000)
        want = [dict(pkg("x", TWO), deployment_id="d1"), dict(pkg("y", TWO), deployment_id="d1")]
        want += [dict(pkg(n, "2", "heron"), deployment_id=d) for d in ("d2", "d3")
                 for n in ("base", "side", "top")]
        self.assertCountEqual(moves, want)
        # Late scans, amendments and acceptances on the same graph, then plan again.
        self.tick(9)
        self.scan("d1", chain, 4)
        for i in range(0, 28, 4):
            self.amend(f"C{i:02}", 9, ranges=[span(None, ver(11))], severity=40)
        self.accept("d1", "X", 15, 9)
        self.accept("d3", "D", 15, 9, "red")
        self.plan(9, 1000)
        self.plan(10, 2)
        self.plan(16, 5)                                 # acceptances over: owed again
        self.agree_everywhere(knowns=False)
        for as_of, known in ((4, 8), (4, 9), (9, 16)):
            self.agree(as_of, known)
        spent = [t for t in TIMINGS[start:]]
        worst = max(spent, key=lambda t: t[2])
        print(f"[timing] dependency stress: {len(spent)} requests, slowest {worst[0]} "
              f"{worst[2] * 1000:.1f}ms")
        self.assertLessEqual(worst[2], 1.0)


@unittest.skipUnless(os.getenv("SCALE"), "opt-in volume probe: set SCALE=1")
class Volume(API):
    def test_fleet_quarter_with_revisions(self):
        self.reset(fleet(300))
        packages = [pkg(f"n{i}") for i in range(30)]
        for i in range(30):
            self.call("/releases", dict(package=f"n{i}", version=ONE, day=0), "feed", 201)
        for i in range(600):
            self.call("/advisories", dict(advisory_id=f"A{i:03}", package=f"n{i % 30}",
                                          ranges=[span(None, TWO)], severity=90,
                                          likelihood=1, day=0), "feed", 201)
        for i in range(1, 301):
            self.call(f"/deployments/d{i}/scans", dict(day=1, packages=packages), "scan")
        for d in range(2, 180):
            self.call("/deployments/d99/scans", dict(day=d, packages=[] if d % 2 == 0
                                                     else packages), "scan")
        self.call("/advisories/A599/withdrawal", dict(day=179), "feed")
        self.call("/advisories/A598/amendments", dict(day=179, severity=30), "feed")
        self.call("/deployments/d150/scans", dict(day=165, packages=[]), "scan")
        self.call("/deployments/d151/scans", dict(day=164, packages=[]), "scan", 409,
                  "stale_time")
        self.call("/acceptances", dict(deployment_id="d1", advisory_id="A000", until=200,
                                       day=179), "ops", 201)
        crit = 2
        risk = 298 * (598 * 90 * crit * 5 + 30 * crit) - 90 * crit * 5 + \
            (598 * 90 * crit + 30 * crit)
        want = dict(day=179, open_exposures=299 * 599, overdue=298 * 598 - 1,
                    exploited_open=0, risk=risk)
        exact(self.call("/summary"), want)
        for as_of, known, count in ((170, None, 298), (164, None, 299), (170, 178, 299),
                                    (170, 179, 298)):
            began = time.perf_counter()
            exact(self.call("/summary" + query(as_of=as_of, known=known)),
                  dict(day=as_of, open_exposures=count * 600, overdue=count * 600,
                       exploited_open=0, risk=count * 600 * 90 * crit * 5))
            tail = self.call("/exposures" + query(as_of=as_of, known=known, limit=500,
                                                  after="d98/A099"))
            exact(len(tail["exposures"]), 500)
            exact(tail["exposures"][0]["deployment_id"], "d98")
            print(f"[timing] summary + tail as_of={as_of} known={known}: "
                  f"{time.perf_counter() - began:.3f}s")
        doc = self.export()
        self.call("/_test/reset", fleet(1), None, 204)
        self.restore(doc)
        exact(self.call("/summary"), want)
        exact(self.call("/summary?as_of=170&known=178")["open_exposures"], 299 * 600)


if __name__ == "__main__":
    main()
