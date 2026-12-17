import os
import random
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
import re

from contract import BASE, OLD, ECO, Service, adv, fleet, pkg, same, scan

ORDER = {
    "plain": "0.0.0 1.0.0 1.0.2 1.0.10 1.9.0 1.10.0 2.0.0 999999999.999999999.999999999",
    "wren": "1.0.0-- 1.0.0-A 1.0.0-a 1.0.0-a.b 1.0.0-a.2 1.0.0-a.10 1.0.0-z 1.0.0-0 1.0.0-999999999 1.0.0 1.0.1-a",
    "heron": "1.dev99 1a0 1b0 1rc2 1rc10 1 1.post0 1.post10 1.0.0.0.1.dev0 1.9 1.10 2!0 10!0",
    "crane": "1~~ 1~ 1-~ 1 1-2 1-10 1-A 1-a 1A 1a 1a2 1a10 1. 1+ 2 2:0 10:0",
}
ALIAS = dict(wren=("1.0.0+01", "1.0.0+00000000000.x"), heron=("1", "0!1.0.0.0.0"),
             crane=("1", "0:00001-000"), plain=("1.0.0", "1.0.0"))
BAD = {
    "plain": "0 1.0 01.0.0 1.0.00 0.0.0-rc 1000000000.0.0",
    "wren": "1.0 01.0.0 1.0.0- 1.0.0+ 1.0.0-01 1.0.0-a..b 1.0.0-1000000000 1.0.0+x_y 1.0.0+a+b",
    "heron": "01 1! 00!1 1.2.3.4.5.6 1rc 1rc01 1.dev0.post1 1a1b1 1.post1000000000 1.dev-1",
    "crane": "v1 1: 01:2 1- 1-a-b 1_a 1-- 1:2:3 1000000000 1-0000000000 1.0000000000",
}
LONG = {"wren": "3.0.0+" + "0"*58, "crane": "0" + "a"*63,
        "heron": "123456789!" + ".".join(["123456789"]*5) + ".dev1"}


class Contracts(Service):
    def test_order_and_atomicity(self):
        snapshots = []
        for reverse in (False,True):
            config = fleet()
            if reverse:
                config["teams"].reverse()
            self.reset(config)
            items = [pkg(e) for e in ECO]
            advisories = [adv(e,e) for e in ECO]
            if reverse:
                items.reverse()
                advisories.reverse()
                for a in advisories:
                    self.publish(a)
            for item in items:
                self.release(item)
            self.install(0,items)
            if not reverse:
                for a in advisories:
                    self.publish(a)
            self.call(scan(),dict(day=9,packages=[items[0],pkg(p="missing")]),
                      "scanner",409,"unknown_release")
            self.call("/_test/reset",dict(config,scanner_token="feed"),None,422)
            self.call("/_test/import",{},None,422)
            snapshots.append([self.call("/deployments/D0"),self.rows(),self.call("/summary")])
            same(snapshots[-1][2],dict(day=0,open_exposures=4,overdue=0,exploited_open=0,risk=360))
            same(len(snapshots[-1][0]["deployment"]["packages"]),4)
        same(*snapshots)

    def test_versions(self):
        for e, order in ORDER.items():
            versions = order.split()
            for v in versions:
                self.release(pkg(e, v))
            for index, (a, b) in enumerate(zip(versions, versions[1:])):
                with self.subTest(ecosystem=e, lower=a, upper=b):
                    name = e + str(index)
                    self.call("/advisories", adv(name, e, b, a), "feed", 422)
                    self.publish(adv(name, e, a, b))
                    self.install(0, [pkg(e, a)])
                    same([x["advisory_id"] for x in self.rows()], [name])
                    self.install(0, [pkg(e, b)])
                    same(self.rows(), [])
            if e in LONG:
                self.release(pkg(e, LONG[e]))
            for bad in BAD[e].split() + ["", versions[0]+"\n", True, 1, None, [], {}] + (
                    [LONG[e]+"1"] if e in LONG else []):
                with self.subTest(ecosystem=e, invalid=bad):
                    item = pkg(e, bad)
                    for route in ("/releases", "/yanks"):
                        self.call(route, dict(item, day=0), "feed", 422)
                    self.call(scan(), dict(day=0, packages=[item]), "scanner", 422)
                    for bounds in ((bad, None), (None, bad)) if bad is not None else []:
                        self.call("/advisories", adv("bad", e, *bounds), "feed", 422)

    def test_identity(self):
        items = []
        for e in ECO:
            canonical, alias = ALIAS[e]
            self.release(pkg(e, canonical))
            self.call("/releases", dict(pkg(e, alias), day=0), "feed", 409, "already_released")
            self.call("/advisories", adv(e, e, canonical, alias), "feed", 422)
            self.publish(adv(e, e, alias, None))
            items.append(pkg(e, alias))
        items[0].pop("ecosystem")
        self.release(pkg("wren", "1.0.0", "0"))
        self.install(0, items[::-1] + [pkg("wren", "1.0.0", "0")])
        expected = [dict(pkg(e, ALIAS[e][1]), deployment_id="D0", advisory_id=e,
                         opened_day=0, fix_by=7, exploited=False, overdue=False) for e in sorted(ECO)]
        same(self.rows(), expected)
        for row in expected:
            same(self.rows("?ecosystem="+row["ecosystem"]+"&limit=1&deployment_id=D0", "team0"), [row])
        self.call(scan(), dict(day=0, packages=items+[pkg()]), "scanner", 422)
        self.call(scan(), dict(day=0, packages=[pkg("heron", "1", "0")]), "scanner", 409, "unknown_release")
        same(self.rows(), expected)
        for e in ["", "Wren", "other", None, 1, False, [], {}]:
            for path, body, role in [("/advisories", adv("X", e), "feed"),
                                     (scan(), dict(day=0, packages=[pkg(e)]), "scanner"),
                                     ("/releases", dict(pkg(e), day=0), "feed"),
                                     ("/yanks", dict(pkg(e), day=0), "feed")]:
                self.call(path, body, role, 422)
            self.call("/exposures?ecosystem="+str(e), status=422)

    def test_validation_and_access(self):
        self.call("/health", token=None)
        self.publish(adv())
        same(self.call("/deployments/D0", token="team0"),
             dict(deployment=dict(fleet()["deployments"][0], packages=[], last_scan_day=None)))
        for path in ["/deployments/D1", "/exposures?deployment_id=D1"]:
            self.call(path, token="team0", status=404)
        for path in ["/deployments/X", "/advisories/X", "/exposures?deployment_id=X"]:
            self.call(path, status=404)
        for path in ["/summary", "/advisories/A", "/deployments/D0", "/exposures"]:
            for token in [None, "bad", "feed", "scanner", "team0"]:
                if token == "team0" and path in ["/deployments/D0", "/exposures"]:
                    continue
                self.call(path, token=token, status=401 if token in (None, "bad") else 403)
        for query in ["limit=0", "limit=501", "limit=1.5", "after=A", "after=A/B/C",
                      "after=/A", "after=D/", "after=D/%21"]:
            self.call("/exposures?"+query, status=422)
        for path, role, body in [
            ("/tokens", "ops", dict(team_id="T1", token="next", day=0)),
            ("/releases", "feed", dict(pkg(), day=0)), ("/advisories", "feed", adv("B")),
            ("/advisories/A/exploited", "feed", dict(day=0)),
            (scan(), "scanner", dict(day=0, packages=[pkg()])),
            ("/deployments/D0/changes", "ops", dict(day=0, windows=[1])),
            ("/plans", "ops", dict(day=0, slots=1)),
            ("/yanks", "feed", dict(pkg(), day=0)),
            ("/freezes", "team0", {"deployment_id":"D0", "from":0, "until":1, "day":0})]:
            with self.subTest(path=path):
                for t in (None, "bad", "feed", "scanner", "ops", "team0"):
                    if t != role and (path, t) != ("/freezes", "ops"):
                        self.call(path, {}, t, 401 if t in (None, "bad") else 403, key=None)
                for key in [None, "", "k"*201]:
                    self.call(path, body, role, 422, key=key)
                for raw in [b"{", b"null", b"[]", b"1"]:
                    self.call(path, token=role, status=422, raw=raw)
                for field in body:
                    if field != "ecosystem":
                        self.call(path, {k:v for k,v in body.items() if k!=field}, role, 422)
                    for wrong in [None, True, 1.5, {}]:
                        self.call(path, {**body, field:wrong}, role, 422)
                for extra in [dict(day=-1), dict(day="0"), dict(extra=1)]:
                    self.call(path, {**body, **extra}, role, 422)
        for path, role in [("/deployments/X/scans", "scanner"), ("/advisories/X/exploited", "feed")]:
            self.call(path, {}, role, 404, key=None)
        for bad in [dict(criticality=0), dict(criticality=6), dict(windows=[]),
                    dict(windows=[True]), dict(windows=[0,0]), dict(windows=[-1]), dict(windows=[7])]:
            self.call("/deployments/D0/changes", dict(bad, day=0), "ops", 422)
            config = fleet()
            config["deployments"][0].update(bad)
            self.call("/_test/reset", config, None, 422)
        for bad in [dict(ops_token="feed"), dict(feed_token=""), dict(extra=True),
                    dict(teams=fleet()["teams"]*2), dict(deployments=fleet()["deployments"]*2),
                    dict(teams=fleet()["teams"][:1]), dict(teams=[dict(t, extra=0) for t in fleet()["teams"]])]:
            self.call("/_test/reset", dict(fleet(), **bad), None, 422)
        for bad in [dict(severity=-1), dict(severity=101), dict(likelihood=-1), dict(likelihood=1001),
                    dict(ranges=[]), dict(ranges=adv()["ranges"]*11), dict(ranges=[dict(fixed=None)]),
                    dict(ranges=[dict(fixed=None, introduced=None, extra=True)]),
                    dict(advisory_id="a"*65), dict(advisory_id="x/y")]:
            self.call("/advisories", {**adv("B"), **bad}, "feed", 422)
        for name in ["", "A", "-a", "a"*65, "a_b", "x\n"]:
            self.call("/releases", dict(pkg(p=name), day=0), "feed", 422)
        for slots in [-1, 1001, False]:
            self.call("/plans", dict(day=0, slots=slots), "ops", 422)
        self.call(scan(), dict(day=0, packages=[dict(pkg(), extra=0)]), "scanner", 422)
        self.call("/advisories", adv(), "feed", 409, "already_exists")
        self.publish(dict(adv("A.:-_"+"z"*59, p="0"+"-"*63, s=0), likelihood=0,
                          ranges=adv()["ranges"]*10))
        same(self.plan(0, 0), [])

    def test_risk_lifecycle(self):
        self.release(dict(package="lib", version="1.0.0"))
        self.release(pkg(v="1.1.0"))
        self.install(0, [pkg()])
        levels = [0,39,40,69,70,89,90,100]
        offsets = [180,180,90,90,30,30,7,7]
        for i, s in enumerate(levels):
            body = adv(str(i), s=s, day=1)
            body.pop("ecosystem")
            self.publish(body)
        flagged = self.call("/advisories/7/exploited", dict(day=2), "feed")
        same(flagged, self.call("/advisories/7"))
        same(flagged["advisory"]["exploited_day"], 2)
        self.call("/advisories/7/exploited", dict(day=2), "feed", 409, "already_exploited")
        self.install(0, [pkg(v="1.1.0")], 3)
        for day in [8,9,31,32,91,92,181,182]:
            updated = self.call("/deployments/D0/changes", dict(day=day, criticality=5), "ops")
            self.config["deployments"][0]["criticality"] = 5
            same(updated, dict(deployment=dict(self.config["deployments"][0], last_scan_day=3,
                                               packages=[pkg(v="1.1.0")])))
            rows = [dict(pkg(v="1.1.0"), deployment_id="D0", advisory_id=str(i), opened_day=1,
                         fix_by=d+1, exploited=i==7, overdue=day>d+1) for i,d in enumerate(offsets)]
            same(self.rows(), rows)
            risk = sum(5*s*(10 if r["exploited"] else 1)*(5 if r["overdue"] else 1)
                       for s,r in zip(levels,rows))
            same(self.call("/summary"), dict(day=day, open_exposures=8, risk=risk,
                 exploited_open=1, overdue=sum(r["overdue"] for r in rows)))
        self.install(0, [], 182)
        same(self.rows(), [])
        self.install(0, [pkg()], 182)
        same([x["fix_by"] for x in self.rows()], [182+d for d in offsets])

    def test_restrictions_and_transfer(self):
        freeze = {"deployment_id":"D0", "from":2, "until":3, "day":1}
        for bad in [{"from":0}, {"until":1}, {"from":-1}, {"until":False}]:
            self.call("/freezes", {**freeze, **bad}, "team0", 422)
        for t, d in [("team1","D0"), ("ops","bad")]:
            self.call("/freezes", dict(freeze, deployment_id=d), t, 404)
        for e in ECO:
            self.release(pkg(e))
            self.publish(adv(e,e))
        self.install(0, [pkg(e) for e in ECO])
        replays = []
        for e in ECO:
            v = {"plain":"2.0.0", "heron":"2", "crane":"02-0", "wren":"2.0.0+b"}[e]
            alias = {"plain":"2.0.0", "heron":"2.0", "crane":"2", "wren":"2.0.0"}[e]
            body = dict(pkg(e, alias), day=1)
            if e == "plain":
                body.pop("ecosystem")
            failure = self.call("/yanks", body, "feed", 409, "unknown_release", key="no"+e)
            replays.append(("/yanks", body, "feed", 409, "unknown_release", "no"+e, failure))
            self.release(pkg(e, v), 1)
            answer = self.call("/yanks", body, "feed", key=e)
            same(answer, {"yank": dict(pkg(e, v), day=1)})
            replays.append(("/yanks", body, "feed", 200, None, e, answer))
            self.call("/yanks", dict(pkg(e, v), day=1), "feed", 409, "already_yanked")
            self.call("/yanks", dict(body, day=2), "feed", 409, "idempotency_key_reuse", e)
            self.install(1, [pkg(e, alias)], 1)
        answer = self.call("/freezes", freeze, "team0", 201, key="ice")
        same(answer, {"freeze": freeze})
        replays.append(("/freezes", freeze, "team0", 201, None, "ice", answer))
        self.call("/freezes", dict(freeze, until=4), "team0", 409, "idempotency_key_reuse", "ice")
        self.install(1, [], 1)
        same(self.plan(1, 1000), [])
        for e in ECO:
            self.release(pkg(e,"3.0.0"), 1)
        self.call("/freezes", {"deployment_id":"D0","day":1,"from":3,"until":3}, "ops", 201)
        before = self.rows()
        self.call("/_test/import", {"bogus":True}, None, 422)
        same(self.rows(), before)
        self.restore(self.call("/_test/export", token=None))
        same(self.rows(), before)
        self.call("/plans", dict(day=1, slots=0), "ops", 409, "already_planned")
        for day in [2,3]:
            same(self.plan(day, 1000), [])
        for path, body, role, status, code, key, answer in replays:
            same(self.call(path, body, role, status, code, key), answer)
        rows = self.plan(4, 1000)
        same(sorted(x["ecosystem"] for x in rows), sorted(ECO))
        for x in rows:
            self.assertEqual(x["deployment_id"], "D0")
            self.assertEqual(x["package"], "lib")
            self.assertTrue(equivalent(x["ecosystem"], x["version"], 3))
        same(self.rows(), before)

    def test_tokens_and_time(self):
        for body in [dict(role="ops"), dict(team_id="T0",role="feed"), {}, dict(role="team")]:
            self.call("/tokens", dict(body, day=0, token="new"), "ops", 422)
        self.call("/tokens", dict(team_id="X", day=9, token="new"), "ops", 404)
        for old, who in [("feed",dict(role="feed")), ("scanner",dict(role="scanner")),
                         ("team0",dict(team_id="T0"))]:
            path, data, status = {"feed":("/releases",dict(pkg(),day=0),201),
                                   "scanner":(scan(),dict(day=0,packages=[pkg()]),200),
                                   "team0":("/freezes",{"deployment_id":"D0","day":0,"from":0,"until":0},201)}[old]
            key = "k"*200
            first = self.call(path, data, old, status, key=key)
            same(self.call("/tokens", dict(who, day=0, token=old+"2"), "ops"),
                 {"token":dict(who, day=0)})
            self.call(path, data, old, 401, key=key)
            same(self.call(path, dict(reversed(list(data.items()))), old+"2", status, key=key), first)
            self.call("/tokens", dict(who, day=9, token=old), "ops", 409, "token_taken")
        self.plan(3, 0)
        for body, status, code in [(dict(pkg(),day=1),409,"idempotency_key_reuse"),
                                   (dict(pkg(),day=-1),422,None)]:
            self.call("/releases", body, "feed2", status, code, key)
        self.call("/yanks", dict(pkg(), day=0), "feed2", 409, "idempotency_key_reuse", key)
        self.call("/releases", dict(pkg(),day=0), "feed2", 409, "stale_time")
        self.call("/plans", dict(day=2,slots=100), "ops", 409, "stale_time")
        same(self.call("/summary")["day"], 3)

    def test_races(self):
        def race(n, fn):
            gate = threading.Barrier(n, timeout=10)
            def worker(i):
                gate.wait()
                return fn(i)
            with ThreadPoolExecutor(n) as pool:
                return list(pool.map(worker, range(n)))
        cases = [("/releases",dict(pkg(),day=0),"feed",201,"already_released"),
                 ("/yanks",dict(pkg(),day=0),"feed",200,"already_yanked"),
                 ("/plans",dict(day=0,slots=1),"ops",201,"already_planned")]
        for path, data, token, ok, reason in cases:
            results = race(16, lambda i:self.call(path,data,token,key=path+str(i),observe=True))
            same(sorted(s for s,_ in results), [ok]+[409]*15)
            for i,(s,value) in enumerate(results):
                same(self.call(path,data,token,s,reason,path+str(i)), value)
        data = {"deployment_id":"D0","day":0,"from":0,"until":2}
        answers = race(50, lambda _:self.call("/freezes",data,"ops",201,key="one"))
        same(answers, [{"freeze":data}]*50)
        choices = [dict(pkg(p="r"+str(i)),day=0) for i in range(12)]
        answers = race(12, lambda i:self.call("/releases",choices[i],"feed",key="race",observe=True))
        same(sorted(s for s,_ in answers), [201]+[409]*11)
        for item,(s,value) in zip(choices,answers):
            same(self.call("/releases",item,"feed",s,"idempotency_key_reuse","race"),value)
            self.call(scan(),dict(day=0,packages=[pkg(p=item["package"])]),"scanner",
                      200 if s==201 else 409,"unknown_release")

    @unittest.skipUnless(OLD and OLD != BASE, "provide a separate STAGE1_URL")
    def test_real_upgrade(self):
        self.reset(url=OLD)
        legacy = dict(package="lib",version="1.0.0")
        advisory = adv()
        advisory.pop("ecosystem")
        transcript = []
        for i,(path,data,role,status,code) in enumerate([
            (scan(),dict(day=0,packages=[legacy]),"scanner",409,"unknown_release"),
            ("/releases",dict(legacy, day=0),"feed",201,None),
            ("/releases",dict(legacy, version="2.0.0",day=0),"feed",201,None),
            (scan(),dict(day=1,packages=[legacy]),"scanner",200,None),
            ("/advisories",advisory | {"day":2},"feed",201,None),
            ("/advisories/A/exploited",dict(day=3),"feed",200,None),
            ("/deployments/D0/changes",dict(day=4,criticality=5),"ops",200,None),
            ("/tokens",dict(day=5,role="feed",token="rotated"),"ops",200,None),
            ("/plans",dict(day=10,slots=1),"ops",201,None)]):
            key = "old"+str(i)
            answer = self.call(path,data,role,status,code,key,url=OLD)
            transcript.append((path,data,"rotated" if role=="feed" else role,status,code,key,answer))
        doc = self.call("/_test/export",token=None,url=OLD)
        self.call("/_test/import",doc,None,204)
        for path,data,role,status,code,key,answer in transcript:
            same(self.call(path,data,role,status,code,key),answer)
        same(self.call("/summary"),dict(day=10,risk=22500,open_exposures=1,overdue=1,exploited_open=1))
        same(self.call("/deployments/D0")["deployment"]["packages"], [pkg()])
        same(self.call("/advisories/A")["advisory"]["ecosystem"], "plain")
        same(self.rows(),[dict(pkg(),deployment_id="D0",advisory_id="A",opened_day=2,fix_by=9,
                              overdue=True,exploited=True)])
        self.call("/plans",dict(day=10,slots=2),"ops",409,"already_planned")
        self.call("/releases",dict(legacy,day=9),"rotated",409,"stale_time")
        self.call("/releases",dict(legacy,day=11),"feed",401)
        self.call("/releases",dict(legacy,day=11,ecosystem="heron"),"rotated",201)
        same(self.plan(11,1), [dict(pkg(v="2.0.0"),deployment_id="D0")])

    def test_scale_and_cursor(self):
        self.reset(fleet(300,20))
        packages = [pkg(ECO[i%4],p="p"+str(i)) for i in range(100)]
        for item in packages:
            for patch in range(29):
                self.release(dict(item,version=f"0.0.{patch}"))
            self.release(item)
        for i in range(600):
            item = packages[i%100]
            self.publish(adv(str(i),item["ecosystem"],p=item["package"]))
        for i in range(300):
            self.install(i, packages[:30])
        expected = sorted((f"D{i}",str(j)) for i in range(300) for j in range(600) if j%100<30)
        same(self.call("/summary"),dict(day=0,open_exposures=54000,overdue=0,
                                         exploited_open=0,risk=54000*90*3))
        first = self.rows(more=True)
        same([(x["deployment_id"],x["advisory_id"]) for x in first],expected[:100])
        self.restore(self.call("/_test/export",token=None))
        page = self.rows("?limit=500&after="+"/".join(expected[99]),more=True)
        same([(x["deployment_id"],x["advisory_id"]) for x in page],expected[100:600])
        same(self.rows("?after="+"/".join(expected[-1])),[])
        team = self.rows("?ecosystem=wren&limit=500","team0",more=True)
        same([(x["deployment_id"],x["advisory_id"]) for x in team],
             [(d,a) for d,a in expected if int(d[1:])%20==0 and int(a)%4==1][:500])
        same(self.plan(179,1000),[])

    def test_sharing(self):
        for e in ECO:
            self.reset(fleet(6))
            self.release(pkg(e))
            self.release(pkg(e,"3.0.0"))
            self.publish(adv("A",e))
            for i in range(6):
                self.install(i,[pkg(e)])
            for day,slots in [(0,1),(1,2),(2,1000)]:
                rows = self.plan(day,slots)
                self.assertEqual(len(rows),len({x["deployment_id"] for x in rows}))
                if e=="plain":
                    self.assertEqual(len(rows),min(slots,6))
                else:
                    # One occupied slot permits stopping. A spare slot forces full coverage.
                    self.assertIn(len(rows),range(1,7) if slots==1 else [6])
                for x in rows:
                    self.assertIn(x["deployment_id"],[f"D{i}" for i in range(6)])
                    self.assertTrue(equivalent(e,x["version"],3))
                    same((x["package"],x["ecosystem"]),("lib",e))
                same(len(self.rows()),6)

    def test_randomized_validity(self):
        for seed in range(6):
            with self.subTest(seed=seed):
                scenario(self,seed,False)


@unittest.skipUnless(os.getenv("BENCHMARK"), "optional loss benchmark")
class Benchmark(Service):
    def test_loss(self):
        for seed in range(6):
            with self.subTest(seed=seed):
                scenario(self,seed,True)


def equivalent(e,v,n):
    # Only for fixture releases n.0.0 (crane dot runs are significant).
    forms = dict(plain=rf"{n}\.0\.0", wren=rf"{n}\.0\.0(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?",
                 heron=rf"(?:0!)?{n}(?:\.0){{0,4}}",
                 crane=rf"(?:0:)?0{{0,8}}{n}\.0{{1,9}}\.0{{1,9}}(?:-0{{1,9}})?")
    return len(v)<=64 and bool(re.fullmatch(forms[e],v))


def starting(candidates, slots):
    taken, groups = {}, set()
    for weight, d, a, e, p, versions in sorted(candidates,key=lambda r:(-r[0],r[1],r[2])):
        pair = (d,e,p)
        if pair in taken:
            continue
        for n in sorted(versions):
            group = (e,p,n,d if e=="plain" else "")
            if len(groups)<slots or group in groups:
                groups.add(group)
                taken[pair] = n
                break
    return taken


def scenario(t,seed,benchmark):
    rng = random.Random(seed)
    config = fleet(9)
    config["deployments"][7]["windows"] = [0]
    products = [(e,"lib") for e in ECO]+[("heron","lib2")]
    releases = [pkg(e,f"{n}.0.0",p) for e,p in products for n in [1,2,3,4]]
    rng.shuffle(releases)
    advisories = []
    for j,(e,p) in enumerate(products):
        for n in (2,3):
            a = adv(f"A{j}.{n}",e,hi=f"{n}.0.0",s=rng.randint(40,100),p=p)
            if n==2:
                a["ranges"].append(dict(introduced="3.0.0",fixed="4.0.0"))
            advisories.append(a)
    t.reset(config)
    for item in releases:
        t.release(item)
    for a in advisories:
        t.publish(a)
    for i in range(9):
        items = [pkg(e,"1.0.0",p) for e,p in products]
        rng.shuffle(items)
        t.install(i,items)
    t.call("/freezes",{"deployment_id":"D8","day":0,"from":1,"until":1},"ops",201)
    t.call("/yanks",dict(pkg("heron","4.0.0"),day=0),"feed")
    candidates = []
    for i in range(7):
        for a in advisories:
            e,p = a["ecosystem"],a["package"]
            choices = {2,4} if len(a["ranges"])==2 else {3,4}
            if (e,p)==("heron","lib"):
                choices.discard(4)
            candidates.append(((i%5+1)*a["severity"],f"D{i}",a["advisory_id"],e,p,choices))
    slots = [0,1,2,3,6,1000][seed]
    plan, groups = {},set()
    for row in t.plan(1,slots):
        d,e,p,v = (row[k] for k in ["deployment_id","ecosystem","package","version"])
        t.assertIn(d,[f"D{i}" for i in range(7)])
        t.assertIn((e,p),products)
        t.assertNotIn((d,e,p),plan)
        allowed = [2,3] if (e,p)==("heron","lib") else [2,3,4]
        matches = [n for n in allowed if equivalent(e,v,n)]
        t.assertEqual(len(matches),1,row)
        n = matches[0]
        plan[d,e,p] = n
        groups.add((e,p,n,d if e=="plain" else ""))
    t.assertLessEqual(len(groups),slots)
    if len(groups)<slots:
        t.assertEqual(set(plan),{(d,e,p) for _,d,_,e,p,_ in candidates})
    if benchmark:
        def loss(chosen):
            return sum(w for w,d,_,e,p,choices in candidates if chosen.get((d,e,p)) not in choices)
        baseline = starting(candidates, slots)
        print(f"seed={seed} loss={loss(plan)} starting={loss(baseline)}")
        t.assertLessEqual(loss(plan),loss(baseline))


class Fixtures(unittest.TestCase):
    def test_oracle(self):
        same([len(v) for v in LONG.values()],[64]*3)
        for e in ECO:
            self.assertTrue(equivalent(e,"3.0.0",3))
            self.assertFalse(equivalent(e,"2.0.0",3))
        entries = [(10,"D0","B","heron","lib",{2,3}),
                   (10,"D0","A","heron","lib",{3,4}),
                   (9,"D1","X","plain","lib",{3}),
                   (8,"D2","X","heron","lib",{2,3}),
                   (10,"D3","A","wren","lib",{3})]
        for rows in (entries,entries[::-1]):
            self.assertEqual(starting(rows,1),{("D0","heron","lib"):3,("D2","heron","lib"):3})
        same(len(fleet(300,20)["deployments"]),300)
