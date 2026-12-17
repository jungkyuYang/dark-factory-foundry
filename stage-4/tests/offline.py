"""Offline checks without any HTTP: every suite imports and collects, scenario generators
are deterministic, and the reference model reproduces hand-worked Stage 4 cases.

    python -B offline.py
"""
import json
import unittest

import scenarios
from contract import ONE, TWO, fleet, span
from oracle import Model, sla

MODULES = ("test_revisions", "test_history", "test_acceptance", "test_transfer",
           "test_scale", "test_dashboard")


def collect():
    loader = unittest.defaultTestLoader
    total = 0
    for name in MODULES:
        suite = loader.loadTestsFromName(name)
        assert not getattr(loader, "errors", []), loader.errors
        count = suite.countTestCases()
        total += count
        print(f"{name}: {count} tests")
    return total


def model(n=3):
    m = Model(fleet(n))
    for v in (ONE, "1.2.0", "1.5.0", TWO):
        m.record("release", 0, eco="plain", pkg="lib", version=v)
    m.record("advisory", 0, aid="A", eco="plain", pkg="lib", ranges=[span(None, TWO)],
             severity=90)
    return m


def scan(m, dep, version, day):
    m.record("scan", day, dep=dep, packages={} if version is None else {("plain", "lib"):
                                                                          version})


def opened(m, as_of=None, known=None):
    return [(r["deployment_id"], r["opened_day"]) for r in m.rows(as_of, known)]


def check_known_prefix():
    m = model()
    scan(m, "d1", TWO, 1)
    scan(m, "d2", TWO, 1)
    m.record("release", 4, eco="plain", pkg="tick", version="4.0.0")
    scan(m, "d1", ONE, 2)
    m.record("release", 5, eco="plain", pkg="tick", version="5.0.0")
    scan(m, "d2", ONE, 3)
    cases = {(3, None): [("d1", 2), ("d2", 3)], (3, 3): [], (3, 4): [("d1", 2)],
             (3, 5): [("d1", 2), ("d2", 3)], (2, 2): [], (2, 4): [("d1", 2)]}
    for (as_of, known), want in cases.items():
        assert opened(m, as_of, known) == want, (as_of, known, opened(m, as_of, known))


def check_split_and_ties():
    m = model()
    scan(m, "d1", ONE, 1)
    m.record("release", 8, eco="plain", pkg="tick", version="8.0.0")
    scan(m, "d1", "1.5.0", 8)
    scan(m, "d1", TWO, 5)
    assert opened(m) == [("d1", 8)], opened(m)
    assert opened(m, 4) == [("d1", 1)] and opened(m, 6) == []
    m = model()
    scan(m, "d1", ONE, 5)
    scan(m, "d2", TWO, 5)
    m.record("release", 8, eco="plain", pkg="tick", version="8.0.0")
    scan(m, "d1", TWO, 5)
    scan(m, "d2", ONE, 5)
    assert opened(m) == [("d2", 5)] and opened(m, 5) == [("d2", 5)]
    assert m.deployment("d1", 5)["packages"][0]["version"] == TWO


def check_revisions_and_acceptance():
    m = model()
    scan(m, "d1", "1.5.0", 1)
    m.record("amend", 3, aid="A", ranges=[span(None, "1.2.0")], severity=None)
    assert opened(m) == [] and opened(m, 2) == [("d1", 1)]
    m.record("amend", 6, aid="A", ranges=[span(None, "1.8.0")], severity=None)
    assert opened(m) == [("d1", 6)]
    m.record("amend", 7, aid="A", ranges=None, severity=50)
    row = m.rows()[0]
    assert row["fix_by"] == 6 + sla(50) == 96, row
    assert m.rows(6)[0]["fix_by"] == 13
    m.record("release", 20, eco="plain", pkg="tick", version="20.0.0")
    m.record("flag", 20, aid="A", since=10)
    assert m.rows(9)[0]["exploited"] is False and m.rows(10)[0]["exploited"] is True
    assert m.rows(10, 19)[0]["exploited"] is False and m.rows(10, 20)[0]["exploited"]
    m.record("accept", 20, dep="d1", aid="A", until=22)
    m.record("accept", 20, dep="d1", aid="A", until=21)
    assert m.rows()[0]["accepted_until"] == 22 and m.summary()["risk"] == 0
    assert m.summary()["open_exposures"] == 1 and m.summary()["exploited_open"] == 1
    m.record("release", 23, eco="plain", pkg="tick", version="23.0.0")
    assert m.rows()[0]["accepted_until"] is None
    assert m.summary()["risk"] == 2 * 50 * 10
    m.record("withdraw", 23, aid="A")
    assert opened(m) == [] and opened(m, 22) == [("d1", 6)]
    assert not m.holds_now("d1", "A")


def check_plan_rules():
    m = Model(fleet(2))
    for name in ("lib", "net"):
        for v in (ONE, TWO):
            m.record("release", 0, eco="plain", pkg=name, version=v)
    m.record("advisory", 0, aid="A", eco="plain", pkg="lib", ranges=[span(None, TWO)],
             severity=90)
    m.record("advisory", 0, aid="B", eco="plain", pkg="net", ranges=[span(None, TWO)],
             severity=20)
    m.record("scan", 1, dep="d1", packages={("plain", "lib"): ONE, ("plain", "net"): ONE})
    up = lambda name: dict(deployment_id="d1", ecosystem="plain", package=name, version=TWO)
    assert m.violations(2, 2, [up("lib"), up("net")]) == []
    assert m.violations(2, 2, [up("lib")]), "rule 4 must flag a spare slot"
    assert m.violations(2, 1, [up("lib"), up("net")]), "slots exceeded"
    m.record("accept", 2, dep="d1", aid="A", until=5)
    assert m.violations(2, 2, [up("net")]) == []
    assert m.violations(2, 2, [up("lib")]), "net is still owed"
    assert m.policy(2, 2) == [up("net")]
    m.record("freeze", 2, dep="d1", until=3, **{"from": 3})
    assert m.violations(3, 2, [up("net")]), "frozen"
    assert m.violations(3, 2, []) == []
    m.record("yank", 3, eco="plain", pkg="net", version=TWO)
    assert m.violations(4, 2, [up("net")]), "yanked"
    assert m.loss_after(4, []) == 2 * 20 and m.loss_after(4, [up("lib")]) == 2 * 20
    # requirements: api 2.0.0 needs lib >= 1.1.0; api 1.0.0 needs lib < 1.1.0
    m = Model(fleet(1))
    m.record("release", 0, eco="plain", pkg="api", version=ONE,
             requires=[dict(package="lib", range=span(None, "1.1.0"))])
    m.record("release", 0, eco="plain", pkg="api", version=TWO,
             requires=[dict(package="lib", range=span("1.1.0", None))])
    for v in (ONE, "1.1.0"):
        m.record("release", 0, eco="plain", pkg="lib", version=v)
    m.record("advisory", 0, aid="X", eco="plain", pkg="lib", ranges=[span(None, "1.1.0")],
             severity=90)
    m.record("scan", 1, dep="d1", packages={("plain", "api"): ONE, ("plain", "lib"): ONE})
    lib = dict(deployment_id="d1", ecosystem="plain", package="lib", version="1.1.0")
    api = dict(deployment_id="d1", ecosystem="plain", package="api", version=TWO)
    assert m.violations(1, 1, []) == []
    assert m.violations(1, 1, [lib]) and m.violations(1, 1, [api])
    assert m.violations(1, 2, [lib, api]) == []
    assert m.violations(1, 2, []), "a two-upgrade set fits"
    assert m.rows()[0]["via"] == ["api"]
    # shared heron slots
    m = Model(fleet(2))
    for v in ("1", "2"):
        m.record("release", 0, eco="heron", pkg="h", version=v)
    m.record("advisory", 0, aid="H", eco="heron", pkg="h", ranges=[span(None, "2")],
             severity=90)
    for dep in ("d1", "d2"):
        m.record("scan", 1, dep=dep, packages={("heron", "h"): "1"})
    both = [dict(deployment_id=d, ecosystem="heron", package="h", version="2")
            for d in ("d1", "d2")]
    assert Model.slots_used(both) == 1 and m.violations(1, 1, both) == []
    assert m.violations(1, 2, both[:1]), "the second upgrade shares the slot"


def check_scenarios():
    for seed in (4101, 4102, 4103):
        first, again = scenarios.timeline(seed), scenarios.timeline(seed)
        assert first == again
        json.dumps(first)
        assert sorted(map(json.dumps, first["on_time"])) == \
            sorted(map(json.dumps, first["late"]))
        a, b = Model(first["config"]), Model(first["config"])
        for target, events in ((a, first["on_time"]), (b, first["late"])):
            high = 0
            for e in events:
                if e["kind"] == "scan":
                    assert e["day"] >= high - 14, (seed, e, high)
                    target.record("scan", e["day"], dep=e["dep"],
                                  packages={("plain", p["package"]): p["version"]
                                            for p in e["packages"]})
                elif e["kind"] == "advisory":
                    target.record("advisory", e["day"], aid=e["aid"], eco="plain",
                                  pkg=e["package"], ranges=e["ranges"], severity=e["severity"])
                elif e["kind"] == "amend":
                    target.record("amend", e["day"], aid=e["aid"], ranges=e.get("ranges"),
                                  severity=e.get("severity"))
                elif e["kind"] == "flag":
                    target.record("flag", e["day"], aid=e["aid"], since=e.get("since", e["day"]))
                elif e["kind"] == "withdraw":
                    target.record("withdraw", e["day"], aid=e["aid"])
                elif e["kind"] == "change":
                    target.record("change", e["day"], dep=e["dep"],
                                  criticality=e["criticality"])
                else:
                    target.record("release", e["day"], eco="plain",
                                  pkg=e.get("package", "tick"),
                                  version=e.get("version", f"{e['day']}.{len(target.events)}.0"))
                if e["kind"] != "scan":
                    assert e["day"] >= high, (seed, e, high)
                high = max(high, e["day"])
        assert a.high == b.high == first["days"]
        late, high = 0, 0
        for e in first["late"]:
            late += e["kind"] == "scan" and e["day"] < high
            high = max(high, e["day"])
        assert late, f"seed {seed} has no late scan"
        for day in range(a.high + 1):
            assert a.rows(day) == b.rows(day), (seed, day)
            assert a.summary(day) == b.summary(day), (seed, day)
        assert any(b.rows(d, d) != b.rows(d) for d in range(b.high + 1)), \
            f"seed {seed}: known never differs"
        print(f"seed {seed}: {len(first['late'])} requests, {late} late scans, "
              f"{sum(len(a.rows(d)) for d in range(a.high + 1))} exposure-days")


if __name__ == "__main__":
    total = collect()
    check_known_prefix()
    check_split_and_ties()
    check_revisions_and_acceptance()
    check_plan_rules()
    check_scenarios()
    json.dumps(fleet(300))
    print(f"offline checks passed; {total} tests collected")
