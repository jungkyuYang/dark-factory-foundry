"""Stage 4: exposures over time, late scans, reading what was known, order independence and
concurrency. Disposable server only."""
import random

import scenarios
from contract import (API, MISSING, ONE, TWO, VALID, exact, fleet, main, pkg, query, race,
                      row, span)

LIB = (ONE, "1.2.0", "1.5.0", TWO)


class Base(API):
    def basics(self, n=3):
        self.reset(fleet(n))
        for v in LIB:
            self.release("lib", v, day=0)
        self.adv("A", "lib", day=0)                  # lib below 2.0.0, severity 90

    def perform(self, e):
        kind, day = e["kind"], e["day"]
        if kind == "release":
            self.release(e["package"], e["version"], day=day)
        elif kind == "tick":
            self.tick(day)
        elif kind == "advisory":
            self.adv(e["aid"], e["package"], e["ranges"], e["severity"], day=day)
        elif kind == "amend":
            self.amend(e["aid"], day, ranges=e.get("ranges", MISSING),
                       severity=e.get("severity", MISSING))
        elif kind == "flag":
            self.flag(e["aid"], day, since=e.get("since", MISSING))
        elif kind == "withdraw":
            self.withdraw(e["aid"], day)
        elif kind == "change":
            self.change(e["dep"], day, criticality=e["criticality"])
        elif kind == "scan":
            self.scan(e["dep"], e["packages"], day)
        else:
            raise AssertionError(kind)

    def views(self):
        return [(self.exposures(query(as_of=d, limit=500)), self.summary(query(as_of=d)))
                for d in range(self.day() + 1)]


class LateScans(Base):
    def test_fourteen_day_window_and_other_requests(self):
        self.basics()
        self.scan("d2", [pkg("lib", TWO)], 0)
        self.tick(20)
        self.scan("d1", [pkg("lib")], 5, 409, "stale_time")
        self.scan("d1", [pkg("lib")], 6)                       # exactly 14 lower
        self.assertEqual(self.summary()["day"], 20)             # a late scan does not raise it
        stale = [("/releases", dict(package="lib", version="9.0.0", day=19), "feed"),
                 ("/advisories", dict(advisory_id="N", package="lib", severity=1,
                                      likelihood=1, ranges=[span()], day=19), "feed"),
                 ("/advisories/A/amendments", dict(day=19, severity=1), "feed"),
                 ("/advisories/A/withdrawal", dict(day=19), "feed"),
                 ("/advisories/A/exploited", dict(day=19, since=3), "feed"),
                 ("/deployments/d1/changes", dict(day=19, criticality=1), "ops"),
                 ("/acceptances", dict(deployment_id="d1", advisory_id="A", until=30,
                                       day=19), "ops"),
                 ("/freezes", {"deployment_id": "d1", "from": 19, "until": 19, "day": 19}, "ops"),
                 ("/yanks", dict(package="lib", version=TWO, day=19), "feed"),
                 ("/tokens", dict(role="feed", token="other", day=19), "ops"),
                 ("/plans", dict(day=19, slots=1), "ops")]
        for path, body, role in stale:
            with self.subTest(path=path):
                self.call(path, body, role, 409, "stale_time")
        self.scan("d1", [pkg("lib", "1.5.0")], 20)
        self.scan("d1", [pkg("lib", "1.2.0")], 10)              # late, superseded by day 20
        exact(self.call("/deployments/d1")["deployment"]["last_scan_day"], 20)
        exact(self.call("/deployments/d1")["deployment"]["packages"], [pkg("lib", "1.5.0")])
        for as_of, version, last in ((5, None, None), (6, ONE, 6), (9, ONE, 6),
                                     (10, "1.2.0", 10), (19, "1.2.0", 10), (20, "1.5.0", 20)):
            got = self.call(f"/deployments/d1?as_of={as_of}")["deployment"]
            exact(got["last_scan_day"], last, as_of)
            exact(got["packages"], [] if version is None else [pkg("lib", version)], as_of)
            exact(got, self.m.deployment("d1", as_of))
        exact(self.exposures(), [row("d1", "A", "lib", 6, version="1.5.0", overdue=True)])
        self.agree_everywhere()

    def test_late_scan_opens_earlier(self):
        self.basics()
        self.scan("d1", [], 1)
        self.tick(10)
        self.scan("d1", [pkg("lib")], 10)
        exact(self.exposures(), [row("d1", "A", "lib", 10)])
        self.scan("d1", [pkg("lib")], 4)
        exact(self.exposures(), [row("d1", "A", "lib", 4)])     # fix_by moved to 11
        self.tick(12)
        exact(self.exposures(), [row("d1", "A", "lib", 4, overdue=True)])
        exact(self.exposures(query(as_of=3)), [])
        exact(self.exposures(query(as_of=4)), [row("d1", "A", "lib", 4)])
        self.agree_everywhere()

    def test_late_clean_scan_splits_an_exposure(self):
        self.basics()
        self.scan("d1", [pkg("lib")], 1)
        self.tick(8)
        self.scan("d1", [pkg("lib", "1.5.0")], 8)
        exact(self.exposures(), [row("d1", "A", "lib", 1, version="1.5.0")])
        self.tick(12)
        self.scan("d1", [pkg("lib", TWO)], 5)
        exact(self.exposures(), [row("d1", "A", "lib", 8, version="1.5.0")])
        exact(self.exposures(query(as_of=4)), [row("d1", "A", "lib", 1)])
        for as_of in (5, 6, 7):
            exact(self.exposures(query(as_of=as_of)), [])
        exact(self.exposures(query(as_of=8)), [row("d1", "A", "lib", 8, version="1.5.0")])
        self.agree_everywhere()

    def test_superseded_interval_only_changes_the_past(self):
        self.basics()
        self.scan("d1", [pkg("lib")], 1)
        self.tick(6)
        self.scan("d1", [pkg("lib", TWO)], 6)
        self.tick(9)
        self.scan("d1", [pkg("lib", "1.5.0")], 9)
        current = self.exposures()
        exact(current, [row("d1", "A", "lib", 9, version="1.5.0")])
        self.scan("d1", [pkg("lib", "1.2.0")], 3)
        exact(self.exposures(), current)
        exact(self.exposures(query(as_of=2)), [row("d1", "A", "lib", 1)])
        exact(self.exposures(query(as_of=3)), [row("d1", "A", "lib", 1, version="1.2.0")])
        self.scan("d1", [], 4)
        exact(self.exposures(), current)
        exact(self.exposures(query(as_of=4)), [])
        exact(self.exposures(query(as_of=5)), [])
        exact(self.call("/deployments/d1")["deployment"]["last_scan_day"], 9)
        self.agree_everywhere()

    def test_same_day_ties_follow_acceptance_order(self):
        self.basics()
        self.scan("d1", [pkg("lib")], 5)
        self.scan("d2", [pkg("lib", TWO)], 5)
        self.tick(8)
        exact([r["deployment_id"] for r in self.exposures(query(as_of=5))], ["d1"])
        self.scan("d1", [pkg("lib", TWO)], 5)                  # later on day 5 than the first
        self.scan("d2", [pkg("lib")], 5)
        exact(self.exposures(), [row("d2", "A", "lib", 5)])
        for as_of in (5, 6, 7, 8):
            exact(self.exposures(query(as_of=as_of)), [row("d2", "A", "lib", 5)])
        exact(self.call("/deployments/d1?as_of=5")["deployment"]["packages"], [pkg("lib", TWO)])
        self.agree_everywhere()

    def test_late_scan_meets_publication_amendment_and_change(self):
        self.basics()
        self.adv("B", "lib", [span(None, "1.5.0")], severity=75, day=0)
        self.tick(6)
        self.adv("C", "lib", severity=40, day=6)
        self.amend("B", 7, ranges=[span(None, "1.2.0")])
        self.change("d1", 8, criticality=5)
        self.tick(10)
        self.scan("d1", [pkg("lib", "1.2.0")], 3)
        # A from day 3; B only from 3 until its amendment on day 7; C from its publication.
        exact(self.exposures(), [row("d1", "A", "lib", 3, version="1.2.0"),
                                 row("d1", "C", "lib", 6, 40, version="1.2.0")])
        exact([r["advisory_id"] for r in self.exposures(query(as_of=6))], ["A", "B", "C"])
        exact([r["advisory_id"] for r in self.exposures(query(as_of=7))], ["A", "C"])
        exact(self.summary(query(as_of=7))["risk"], 2 * 90 + 2 * 40)
        exact(self.summary(query(as_of=8))["risk"], 5 * 90 + 5 * 40)
        self.agree_everywhere()


class Known(Base):
    def test_validation(self):
        self.basics()
        self.scan("d1", [pkg("lib")], 1)
        self.tick(10)
        for path in ("/exposures", "/summary"):
            for q in ("known=5", "known=5&as_of=6", "as_of=5&known=11", "as_of=11&known=11",
                      "as_of=5&known=", "as_of=5&known=a", "as_of=5&known=7.0",
                      "as_of=5&known=-1", "as_of=5&known=true", "as_of=5&known=1e1",
                      "as_of=5&known=" + "9" * 40, "as_of=-1&known=5", "as_of=x&known=5"):
                with self.subTest(path=path, q=q):
                    self.call(f"{path}?{q}", status=422, error=VALID)
        for q in ("limit=0&as_of=5&known=11", "after=x&as_of=5&known=5", "ecosystem=x&known=1"):
            self.call("/exposures?" + q, status=422, error=VALID)
        self.call("/summary?known=x", role="red", status=403)
        self.call("/summary?known=x", role=None, status=401)
        self.call("/exposures?as_of=1&known=99", role=None, status=401)
        for as_of in (0, 1, 5, 10):
            for known in (as_of, 10):
                exact(self.call(f"/summary?as_of={as_of}&known={known}"),
                      self.call(f"/summary?as_of={as_of}"))
                exact(self.exposures(f"?as_of={as_of}&known={known}"),
                      self.exposures(f"?as_of={as_of}"))
        self.call("/deployments/d1?as_of=11", status=422, error=VALID)

    def test_acceptance_prefix(self):
        self.basics()
        self.scan("d1", [pkg("lib", TWO)], 1)
        self.scan("d2", [pkg("lib", TWO)], 1)
        self.tick(4)
        self.scan("d1", [pkg("lib")], 2)       # accepted before any request dated after 4
        self.tick(5)
        self.scan("d2", [pkg("lib")], 3)       # accepted after a request dated 5
        d1, d2 = row("d1", "A", "lib", 2), row("d2", "A", "lib", 3)
        for as_of, known, want in ((3, None, [d1, d2]), (3, 3, []), (3, 4, [d1]),
                                   (3, 5, [d1, d2]), (2, 2, []), (2, 3, []), (2, 4, [d1]),
                                   (4, 4, [d1]), (5, 5, [d1, d2])):
            with self.subTest(as_of=as_of, known=known):
                exact(self.exposures(query(as_of=as_of, known=known)), want)
                exact(self.summary(query(as_of=as_of, known=known))["open_exposures"],
                      len(want))
        exact(self.exposures(query(as_of=3, known=4), role="red"), [d1])     # d1 is red's
        exact(self.exposures(query(as_of=3, known=5), role="blue"), [d2])
        exact(self.exposures(query(as_of=3, known=4, deployment_id="d2")), [])
        exact(self.exposures(query(as_of=3, known=5, limit=1), more=True), [d1])
        exact(self.exposures(query(as_of=3, known=5, after="d1/A")), [d2])
        self.agree_everywhere()
        for team in ("red", "blue"):
            self.agree(3, 4, team=team)

    def test_known_with_acceptances_amendments_and_withdrawals(self):
        self.basics()
        self.adv("B", "lib", severity=50, day=0)
        self.scan("d1", [pkg("lib")], 1)
        self.tick(6)
        self.accept("d1", "A", 9, 6)
        self.amend("B", 7, severity=95)
        self.withdraw("A", 8)
        self.tick(9)
        self.scan("d2", [pkg("lib")], 2)       # late, after everything above
        self.tick(12)
        self.agree_everywhere()
        for team in ("red", "blue"):
            for as_of, known in ((2, 2), (2, 8), (2, 9), (6, 7), (7, 12)):
                self.agree(as_of, known, team=team)


class Oracle(Base):
    """Seeded histories compared with the independent reference model."""

    def test_late_delivery_matches_on_time_delivery(self):
        for seed in (4101, 4102, 4103):
            with self.subTest(seed=seed):
                plan = scenarios.timeline(seed)
                self.reset(plan["config"])
                for e in plan["on_time"]:
                    self.perform(e)
                self.agree_everywhere(knowns=False)
                on_time = self.views()
                self.reset(plan["config"])
                for e in plan["late"]:
                    self.perform(e)
                self.agree_everywhere(knowns=True)
                exact(self.views(), on_time, f"seed {seed}: late delivery changed the past")

    def test_random_histories_with_refusals(self):
        for seed in (77, 78, 79):
            with self.subTest(seed=seed):
                self.random_history(random.Random(seed))

    def random_history(self, rng, days=20):
        self.reset(scenarios.config(4))
        for v in scenarios.VERSIONS:
            for name in scenarios.PACKAGES:
                self.release(name, v, day=0)
        published, flagged, gone = {}, set(), set()
        deps = sorted(self.m.deps)
        for d in range(1, days + 1):
            self.tick(d)
            for _ in range(rng.randint(2, 6)):
                roll = rng.random()
                if roll < 0.12 and len(published) < 6:
                    aid = f"A{len(published)}"
                    self.adv(aid, rng.choice(("lib", "app")),
                             [scenarios.random_range(rng)], rng.choice(scenarios.SEVERITIES),
                             day=d)
                    published[aid] = d
                elif roll < 0.42:
                    dep = rng.choice(deps)
                    when = max(0, d - rng.randint(0, 17))
                    status = self.m.scan_status(when)
                    self.scan(dep, scenarios.random_packages(rng), when, status,
                              None if status == 200 else "stale_time")
                elif roll < 0.52 and published:
                    aid = rng.choice(sorted(published))
                    status = 409 if aid in gone else 200
                    self.amend(aid, d, severity=rng.choice(scenarios.SEVERITIES),
                               status=status, error="withdrawn" if status == 409 else None)
                elif roll < 0.56 and published:
                    aid = rng.choice(sorted(published))
                    self.withdraw(aid, d, 409 if aid in gone else 200,
                                  "withdrawn" if aid in gone else None)
                    gone.add(aid)
                elif roll < 0.64 and published:
                    aid = rng.choice(sorted(published))
                    if aid in gone and aid in flagged:
                        continue        # two refusals at once: the spec gives no order
                    conflict = "withdrawn" if aid in gone else \
                        "already_exploited" if aid in flagged else None
                    low = published[aid] if conflict else 0
                    since = rng.randint(low, d)
                    if conflict is None and since < published[aid]:
                        conflict = "before_publication"
                    self.flag(aid, d, since, 409 if conflict else 200, conflict)
                    if conflict is None:
                        flagged.add(aid)
                elif roll < 0.82:
                    dep = rng.choice(deps)
                    aid = rng.choice(sorted(published) + ["unknown"])
                    team = self.m.teams[dep]
                    role = rng.choice(("ops", team))
                    ok = aid != "unknown" and self.m.holds_now(dep, aid)
                    self.accept(dep, aid, d + rng.randint(0, 8), d, role,
                                201 if ok else 409, None if ok else "not_exposed")
                    if ok:
                        other = "blue" if team == "red" else "red"
                        self.accept(dep, aid, d + 1, d, other, 404, "not_found")
                elif roll < 0.88:
                    self.change(rng.choice(deps), d, criticality=rng.randint(1, 5))
                elif roll < 0.94:
                    self.plan(d, rng.randint(0, 3)) if not any(
                        e["kind"] == "plan" and e["day"] == d for e in self.m.events) else None
                else:
                    aid = rng.choice(sorted(published) or ["A0"])
                    if d > 0 and aid in published:
                        self.amend(aid, d - 1, severity=1, status=409, error="stale_time")
        self.agree_everywhere()
        for team in ("red", "blue"):
            for as_of in range(0, days + 1, 3):
                self.agree(as_of, None, team)
                self.agree(as_of, min(days, as_of + 4), team)


class Concurrency(Base):
    def test_one_amendment_from_fifty_retries(self):
        self.basics()
        body = dict(day=3, severity=72)
        results = race(lambda i: self.send("/advisories/A/amendments", body, "feed",
                                           "same-amendment")[:2], 50)
        for status, value in results:
            exact((status, value), results[0])
        self.assertEqual(results[0][0], 200)
        self.records["A"].update(severity=72, amended_day=3)
        self.advisory("A")
        exact(results[0][1], {"advisory": self.records["A"]})

    def test_conflicting_bodies_under_one_key(self):
        self.basics()
        bodies = [dict(day=2, severity=10), dict(day=2, ranges=[span(None, "1.5.0")])]
        results = race(lambda i: self.send("/advisories/A/amendments", bodies[i % 2], "feed",
                                           "contested")[:2], 16)
        winners = {i % 2 for i, (status, _) in enumerate(results) if status == 200}
        self.assertEqual(len(winners), 1, results)
        win = winners.pop()
        for i, (status, value) in enumerate(results):
            if i % 2 == win:
                exact((status, value), results[win])
            else:
                exact(status, 409)
                exact(value["error"]["code"], "idempotency_key_reuse")
        self.records["A"].update(bodies[win], amended_day=2)
        del self.records["A"]["day"]
        self.advisory("A")

    def test_late_scans_amendments_and_acceptances_together(self):
        self.reset(fleet(20))
        for v in LIB:
            self.release("lib", v, day=0)
        for i in range(10):
            self.adv(f"A{i}", "lib", severity=40, day=0)
        for i in range(1, 21):
            self.scan(f"d{i}", [pkg("lib")], 1)
        self.tick(10)
        requests = [(f"/deployments/d{i}/scans",
                     dict(day=7, packages=[pkg("lib", "1.5.0")]), "scan") for i in range(1, 21)]
        requests += [(f"/advisories/A{i}/amendments", dict(day=10, severity=91), "feed")
                     for i in range(10)]
        requests += [("/acceptances", dict(deployment_id=f"d{i}", advisory_id=f"A{i}",
                                           until=20 + i, day=10), "ops") for i in range(1, 10)]
        results = race(lambda i: self.send(*requests[i])[:2], len(requests))
        for (path, body, _), (status, value) in zip(requests, results):
            self.assertEqual(status, 201 if path == "/acceptances" else 200, (path, value))
        for path, body, _ in requests:
            if "/scans" in path:
                self.m.record("scan", 7, dep=path.split("/")[2],
                              packages={("plain", "lib"): "1.5.0"})
            elif "/amendments" in path:
                aid = path.split("/")[2]
                self.m.record("amend", 10, aid=aid, ranges=None, severity=91)
                self.records[aid].update(severity=91, amended_day=10)
            else:
                self.m.record("accept", 10, dep=body["deployment_id"],
                              aid=body["advisory_id"], until=body["until"])
        for i in range(10):
            self.advisory(f"A{i}")
        self.agree_everywhere(knowns=False)
        self.agree(7, 9)
        self.agree(7, 10)

    def test_stale_boundary_under_load(self):
        self.reset(fleet(40))
        self.release("lib", day=0)
        self.tick(30)
        days = [16 if i % 2 else 15 for i in range(40)]
        results = race(lambda i: self.send(f"/deployments/d{i + 1}/scans",
                                           dict(day=days[i], packages=[pkg("lib")]),
                                           "scan")[:2], 40)
        for day, (status, value) in zip(days, results):
            if day == 16:
                exact(status, 200)
            else:
                exact((status, value["error"]["code"]), (409, "stale_time"))
        exact(self.summary()["day"], 30)

    def test_acceptance_retries_and_plans_race(self):
        self.basics()
        self.scan("d1", [pkg("lib")], 1)
        body = dict(deployment_id="d1", advisory_id="A", until=9, day=1)
        results = race(lambda i: self.send("/acceptances", body, "red", "accept-once")[:2], 30)
        for result in results:
            exact(result, (201, {"acceptance": {"deployment_id": "d1", "advisory_id": "A",
                                                "from": 1, "until": 9}}))
        self.m.record("accept", 1, dep="d1", aid="A", until=9)
        self.agree()
        plans = race(lambda i: self.send("/plans", dict(day=2, slots=2), "ops", "plan-once")[:2],
                     12)
        for result in plans:
            exact(result, plans[0])
        self.assertEqual(plans[0][0], 201)
        exact(self.m.violations(2, 2, plans[0][1]["plan"]["upgrades"]), [])
        self.m.record("plan", 2, slots=2, upgrades=plans[0][1]["plan"]["upgrades"])
        self.call("/plans", dict(day=2, slots=2), status=409, error="already_planned")
        exact(self.call("/deployments/d1"), {"deployment": self.m.deployment("d1")})


if __name__ == "__main__":
    main()
