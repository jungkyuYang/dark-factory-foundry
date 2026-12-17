"""Stage 4: accepted risk, upgrades that fail, and plan legality against the independent
reference model (rules 1-5, windows, freezes, yanks, requirements, shared slots, accepted
risk). Disposable server only."""
import os
import random

from contract import (API, ONE, TWO, VALID, exact, fleet, main, pkg, query, req, row, span)


class Base(API):
    def basics(self, n=3):
        self.reset(fleet(n))
        for v in (ONE, TWO):
            self.release("lib", v, day=0)
        self.adv("A", "lib", day=0)


class Acceptances(Base):
    def test_auth_validation_and_refusals(self):
        self.basics()
        self.scan("d1", [pkg("lib")], 1)                 # red
        self.scan("d2", [pkg("lib")], 1)                 # blue
        good = dict(deployment_id="d1", advisory_id="A", until=5, day=1)
        for role, status in ((None, 401), ("nobody", 401), ("feed", 403), ("scan", 403)):
            self.call("/acceptances", good, role, status)
        self.call("/acceptances", dict(good, until="x"), "feed", 403)
        self.call("/acceptances", good, "blue", 404)               # another team's
        self.call("/acceptances", dict(good, deployment_id="zz"), "ops", 404)
        self.call("/acceptances", dict(good, deployment_id="zz"), "red", 404)
        for body in (dict(good, until=0), dict(good, until=-1), dict(good, until="5"),
                     dict(good, until=True), dict(good, until=5.5), dict(good, until=None),
                     dict(good, day=-1), dict(good, day="1"), dict(good, day=None),
                     {k: v for k, v in good.items() if k != "until"},
                     {k: v for k, v in good.items() if k != "day"},
                     {k: v for k, v in good.items() if k != "deployment_id"},
                     {k: v for k, v in good.items() if k != "advisory_id"},
                     dict(good, deployment_id="bad id"), dict(good, deployment_id=""),
                     dict(good, deployment_id="d" * 65), dict(good, deployment_id=1),
                     dict(good, advisory_id="a/b"), dict(good, advisory_id=None),
                     dict(good, **{"from": 1}), dict(good, extra=1), [good], "x", None):
            with self.subTest(body=body):
                self.call("/acceptances", body, "ops", 422, VALID)
        self.call("/acceptances", role="ops", status=422, error=VALID, raw=b'{"day":')
        for key in (None, "k" * 201):
            self.call("/acceptances", good, "red", 422, VALID, key=key)
        self.accept("d1", "unknown", 5, 1, status=409, error="not_exposed")
        self.accept("d3", "A", 5, 1, status=409, error="not_exposed")        # never scanned
        self.scan("d2", [pkg("lib", TWO)], 1)
        self.accept("d2", "A", 5, 1, "blue", status=409, error="not_exposed")  # closed
        self.accept("d1", "A", 1, 1, "red")                                    # until == day
        self.accept("d1", "A", 7, 1, "ops")
        self.tick(3)
        self.accept("d1", "A", 9, 2, status=409, error="stale_time")
        self.accept("d1", "unknown", 9, 2, status=409, error="stale_time")
        self.agree_everywhere()

    def test_idempotency_and_caller_scope(self):
        self.basics()
        self.scan("d1", [pkg("lib")], 1)
        body = dict(deployment_id="d1", advisory_id="A", until=4, day=1)
        first = self.accept("d1", "A", 4, 1, "red", key="mine")
        refusal = self.accept("d2", "A", 4, 1, "ops", 409, "not_exposed", key="early")
        self.scan("d2", [pkg("lib")], 2)                 # d2 is exposed from now on
        self.scan("d1", [pkg("lib", TWO)], 2)            # d1 no longer is
        self.tick(3)
        exact(self.call("/acceptances", body, "red", 201, key="mine"), first)
        exact(self.call("/acceptances", dict(body, deployment_id="d2"), "ops", 409,
                        "not_exposed", key="early"), refusal)
        self.call("/acceptances", dict(body, until=5), "red", 409, "idempotency_key_reuse",
                  key="mine")
        self.call("/freezes", {"deployment_id": "d1", "from": 1, "until": 4, "day": 1}, "red",
                  409, "idempotency_key_reuse", key="mine")
        self.call("/acceptances", dict(body, until="x"), "red", 422, VALID, key="mine")
        # Keys belong to the caller: ops reusing red's key is a new request.
        self.accept("d2", "A", 6, 3, "ops", key="mine")
        self.agree_everywhere()

    def test_accepted_days_weights_and_bounds(self):
        self.basics()
        self.adv("B", "lib", severity=95, day=0)
        self.scan("d1", [pkg("lib")], 1)                 # red, criticality 2; fix_by 8
        self.tick(10)
        exact(self.summary(), dict(day=10, open_exposures=2, overdue=2, exploited_open=0,
                                   risk=900 + 950))
        self.accept("d1", "A", 12, 10, "red")
        self.accept("d1", "A", 11, 10, "ops")            # overlapping, lower until
        exact(self.exposures(), [row("d1", "A", "lib", 1, accepted_until=12),
                                 row("d1", "B", "lib", 1, 95, overdue=True)])
        exact(self.summary(), dict(day=10, open_exposures=2, overdue=1, exploited_open=0,
                                   risk=950))
        self.tick(11)
        self.accept("d1", "A", 15, 11)
        exact(self.exposures()[0]["accepted_until"], 15)
        exact(self.exposures(query(as_of=10))[0]["accepted_until"], 12)
        exact(self.exposures(query(as_of=9))[0], row("d1", "A", "lib", 1, overdue=True))
        self.flag("A", 13)
        exact(self.exposures()[0], row("d1", "A", "lib", 1, exploited=True, accepted_until=15))
        exact(self.summary(), dict(day=13, open_exposures=2, overdue=1, exploited_open=1,
                                   risk=950))
        self.tick(15)
        exact(self.exposures()[0]["accepted_until"], 15)
        self.tick(16)                                    # until + 1: full weight again
        exact(self.exposures()[0], row("d1", "A", "lib", 1, exploited=True, overdue=True))
        exact(self.summary()["risk"], 9000 + 950)
        exact(self.summary(query(as_of=15))["risk"], 950)
        # An acceptance is of a deployment and an advisory: a reopened exposure is covered.
        self.scan("d2", [pkg("lib")], 16)
        self.accept("d2", "B", 25, 16, "blue")
        self.scan("d2", [pkg("lib", TWO)], 17)
        self.scan("d2", [pkg("lib")], 18)
        exact(self.exposures(query(deployment_id="d2"))[1],
              row("d2", "B", "lib", 18, 95, accepted_until=25))
        self.accept("d2", "A", 18, 18, "blue")
        self.tick(19)
        exact(self.exposures(query(deployment_id="d2"))[0]["accepted_until"], None)
        self.agree_everywhere()
        self.agree(11, 13, team="red")
        self.agree(10, 19, team="blue")

    def test_rule4_does_not_count_accepted_exposures(self):
        self.basics()
        for v in (ONE, TWO):
            self.release("net", v, day=0)
        self.adv("B", "net", severity=20, day=0)
        self.scan("d1", [pkg("lib"), pkg("net")], 1)
        self.accept("d1", "A", 5, 2)
        moves = self.plan(2, 2)                          # legality includes rule 4
        self.assertIn(dict(pkg("net", TWO), deployment_id="d1"), moves)
        self.scan("d1", [pkg("lib"), pkg("net", TWO)], 3)
        self.plan(4, 1)                                  # only an accepted exposure is open
        self.plan(5, 3)
        exact(self.plan(6, 1), [dict(pkg("lib", TWO), deployment_id="d1")])   # expired


class FailedUpgrades(Base):
    def test_unperformed_upgrade_is_planned_again(self):
        self.basics()
        self.scan("d1", [pkg("lib")], 1)
        before = self.call("/deployments/d1")
        upgrade = [dict(pkg("lib", TWO), deployment_id="d1")]
        exact(self.plan(1, 1), upgrade)
        exact(self.call("/deployments/d1"), before)      # a plan changes nothing
        exact(self.plan(2, 1), upgrade)                  # nothing was carried out
        exact(self.exposures(), [row("d1", "A", "lib", 1)])
        self.agree_everywhere()

    def test_partly_carried_out(self):
        self.basics()
        for v in (ONE, TWO):
            self.release("net", v, day=0)
        self.adv("N", "net", day=0)
        self.scan("d1", [pkg("lib"), pkg("net")], 1)
        self.assertCountEqual(self.plan(1, 2), [dict(pkg("lib", TWO), deployment_id="d1"),
                                                dict(pkg("net", TWO), deployment_id="d1")])
        self.scan("d1", [pkg("lib"), pkg("net", TWO)], 1)       # lib failed
        exact(self.plan(2, 2), [dict(pkg("lib", TWO), deployment_id="d1")])
        self.agree_everywhere()

    def test_coordinated_set_failing(self):
        self.reset(fleet(1))
        self.release("api", ONE, requires=[req("lib", None, "1.1.0")], day=0)
        self.release("api", TWO, requires=[req("lib", "1.1.0")], day=0)
        for v in (ONE, "1.1.0"):
            self.release("lib", v, day=0)
        self.adv("X", "lib", [span(None, "1.1.0")], day=0)
        self.scan("d1", [pkg("api"), pkg("lib")], 1)
        exact(self.plan(1, 1), [])
        together = [dict(pkg("api", TWO), deployment_id="d1"),
                    dict(pkg("lib", "1.1.0"), deployment_id="d1")]
        self.assertCountEqual(self.plan(2, 2), together)
        self.assertCountEqual(self.plan(3, 2), together)        # day 2 was not carried out
        self.scan("d1", [pkg("api"), pkg("lib", "1.1.0")], 3)   # only lib was moved
        self.plan(4, 2)
        exact(self.exposures(), [])
        exact(self.exposures(query(as_of=2)), [row("d1", "X", "lib", 1, via=["api"])])
        self.agree_everywhere()


class PlanOracle(Base):
    def test_random_plans_are_legal(self):
        for seed in range(6):
            with self.subTest(seed=seed):
                self.random_planning(random.Random(8800 + seed))

    def random_planning(self, rng, days=14):
        deps = 4
        config = fleet(deps)
        for d in config["deployments"]:
            d["windows"] = sorted(rng.sample(range(7), rng.randint(2, 6)))
            d["criticality"] = rng.randint(1, 5)
        self.reset(config)
        names = [("plain", "p"), ("plain", "q"), ("heron", "h"), ("heron", "k")]
        versions = {"plain": [f"{i}.0.0" for i in range(1, 5)], "heron": ["1", "2", "3", "4"]}
        for eco, name in names:
            for i, v in enumerate(versions[eco]):
                requires = []
                partner = {"p": "q", "h": "k"}.get(name)
                if partner and i and rng.random() < 0.5:
                    lo = rng.randrange(1, 4)
                    requires = [req(partner, versions[eco][lo - 1], versions[eco][lo]
                                    if rng.random() < 0.5 and lo < 4 else None)]
                self.release(name, v, eco, 0, requires)
        advisories = []
        for i in range(5):
            eco, name = rng.choice(names)
            hi = rng.randrange(1, 4)
            self.adv(f"A{i}", name, [span(None, versions[eco][hi])],
                     rng.choice((20, 45, 75, 95)), eco, 0)
            advisories.append(f"A{i}")
        running = {}
        for i in range(1, deps + 1):
            running[f"d{i}"] = {(e, n): rng.choice(versions[e][:3])
                                for e, n in names if rng.random() < 0.75}
            self.scan(f"d{i}", self.listed(running[f"d{i}"]), 0)
        yanked, gone = set(), set()
        for d in range(1, days + 1):
            for _ in range(rng.randint(0, 3)):
                roll = rng.random()
                live = [a for a in advisories if a not in gone]
                if roll < 0.2 and live:
                    aid = rng.choice(live)
                    eco = self.records[aid]["ecosystem"]
                    hi = rng.randrange(1, 4)
                    self.amend(aid, d, ranges=[span(None, versions[eco][hi])],
                               severity=rng.choice((20, 45, 75, 95)))
                elif roll < 0.27 and live:
                    aid = rng.choice(live)
                    self.withdraw(aid, d)
                    gone.add(aid)
                elif roll < 0.4:
                    dep = f"d{rng.randint(1, deps)}"
                    start = d + rng.randint(0, 2)
                    self.freeze(dep, start, start + rng.randint(0, 2), d)
                elif roll < 0.5:
                    eco, name = rng.choice(names)
                    v = rng.choice(versions[eco][1:])
                    if (eco, name, v) not in yanked:
                        self.yank(name, v, eco, d)
                        yanked.add((eco, name, v))
                elif roll < 0.7:
                    pairs = sorted(self.m.replay().open)
                    if pairs:
                        dep, aid = rng.choice(pairs)
                        self.accept(dep, aid, d + rng.randint(0, 4), d)
                elif roll < 0.8:
                    dep = f"d{rng.randint(1, deps)}"
                    self.change(dep, d, windows=sorted(rng.sample(range(7), rng.randint(1, 7))))
                else:
                    dep = f"d{rng.randint(1, deps)}"
                    late = max(0, d - rng.randint(1, 5))
                    if self.m.scan_status(late) == 200:
                        reported = {(e, n): rng.choice(versions[e][:3])
                                    for e, n in names if rng.random() < 0.75}
                        self.scan(dep, self.listed(reported), late)
            moves = self.plan(d, rng.randint(0, 4))
            # Teams carry out most upgrades; some fail (Stage 4 "Upgrades that fail").
            touched = {}
            for m in moves:
                if rng.random() < 0.7:
                    touched.setdefault(m["deployment_id"], {})[
                        (m["ecosystem"], m["package"])] = m["version"]
            for dep, moved in sorted(touched.items()):
                now = dict(self.m.replay().running[dep] or {})
                now.update(moved)
                self.scan(dep, self.listed(now), d)
        self.agree_everywhere(knowns=False)

    @staticmethod
    def listed(running):
        return [pkg(n, v, e) for (e, n), v in sorted(running.items())]

    def test_quality_probe_against_starting_policy(self):
        """Independent upgrades: one-day loss after the plan, compared with the starting
        policy (accepted exposures left off). Printed always; asserted with QUALITY=1."""
        worse = []
        for seed in (5101, 5102, 5103):
            rng = random.Random(seed)
            self.reset(fleet(2))
            weights = rng.sample(range(40, 101), 12)
            for i, w in enumerate(weights):
                self.release(f"n{i}", ONE, day=0)
                self.release(f"n{i}", TWO, day=0)
                self.adv(f"A{i}", f"n{i}", severity=w, day=0)
            self.scan("d1", [pkg(f"n{i}") for i in range(12)], 0)
            self.scan("d2", [pkg(f"n{i}") for i in range(0, 12, 2)], 0)
            for i in rng.sample(range(12), 3):
                self.accept("d1", f"A{i}", 30, 0)
            for day, slots in enumerate((1, 3, 5, 8), 1):
                moves = self.plan(day, slots)
                loss = self.m.loss_after(day, moves)
                start = self.m.loss_after(day, self.m.policy(day, slots))
                print(f"[quality] seed {seed} slots {slots}: loss {loss}, starting policy {start}")
                if loss > start:
                    worse.append((seed, slots, loss, start))
        if os.getenv("QUALITY"):
            exact(worse, [], "plans worse than the starting policy")


if __name__ == "__main__":
    main()
