"""Disposable servers only. See README.md."""
import concurrent.futures as futures
import itertools
import json
import os
import random
import subprocess
import threading
import time
import unittest
from urllib.parse import urlsplit

import httpx

BASE = os.getenv("BASE_URL")
ONE, TWO, THREE = "1.0.0", "2.0.0", "3.0.0"
VALID = "validation_failed"
MISSING = object()


def fleet(n=2):
    return dict(teams=[dict(team_id=t, token=t) for t in ("red", "blue")],
                deployments=[dict(deployment_id=f"d{i}", team_id="red" if i % 2 else "blue",
                                  criticality=2, windows=list(range(7))) for i in range(1, n+1)],
                ops_token="ops", feed_token="feed", scanner_token="scan")


def pkg(name, version=ONE, eco="plain"):
    return dict(package=name, version=version, ecosystem=eco)


def span(lo=None, hi=None):
    return dict(introduced=lo, fixed=hi)


def req(name, lo=None, hi=None):
    return dict(package=name, range=span(lo, hi))


def exact(got, want):
    if json.dumps(got, sort_keys=True) != json.dumps(want, sort_keys=True):
        raise AssertionError(f"{got!r} != {want!r}")


def row(name, aid, via, opened=1, version=ONE, dep="d1", eco="plain",
        exploited=False, overdue=False, due=7):
    return dict(**pkg(name, version, eco), deployment_id=dep, advisory_id=aid,
                opened_day=opened, fix_by=opened+due, exploited=exploited,
                overdue=overdue, via=via)


class API(unittest.TestCase):
    def setUp(self):
        if not BASE:
            self.fail("Set BASE_URL to a disposable stage 3 server")
        self.client = httpx.Client(base_url=BASE, trust_env=False)
        self.addCleanup(self.client.close)
        self.keys = itertools.count()
        self.reset()

    def call(self, path, body=MISSING, role="ops", status=200, error=None,
             key=MISSING, client=None, raw=None):
        headers = {}
        if role:
            headers["Authorization"] = "Bearer "+role
        post = body is not MISSING or raw is not None
        if post and not path.startswith("/_test/") and key is not None:
            headers["Idempotency-Key"] = "t"+str(next(self.keys)) if key is MISSING else key
        timeout = 10 if path in ("/_test/reset", "/_test/import") else 1
        kwargs = {}
        if post:
            headers["Content-Type"] = "application/json"
            kwargs["content"] = raw if raw is not None else json.dumps(body).encode()
        start = time.perf_counter()
        r = (client or self.client).request("POST" if post else "GET", path,
                                           headers=headers, timeout=timeout, **kwargs)
        elapsed = time.perf_counter()-start
        if path == "/plans" or timeout == 10 and path.endswith("import") or elapsed > .4:
            print(f"{path} {r.status_code} {elapsed*1000:.1f}ms")
        self.assertEqual(r.status_code, status, (path, r.text[:400]))
        if status == 204:
            self.assertFalse(r.content)
            return
        data = r.json()
        if error:
            self.assertIsInstance(data["error"]["message"], str)
            exact(data, {"error": dict(code=error, message=data["error"]["message"])})
        return data

    def reset(self, data=None, client=None):
        self.call("/_test/reset", data or fleet(), None, 204, client=client)

    def release(self, name, version=ONE, edges=MISSING, day=0, eco="plain", **kw):
        body = dict(**pkg(name, version, eco), day=day)
        if edges is not MISSING:
            body["requires"] = edges
        result = self.call("/releases", body, "feed", 201, **kw)
        record = result["release"]
        self.assertCountEqual(record["requires"], body.get("requires", []))
        exact(result, {"release": dict(body, requires=record["requires"])})
        return result

    def adv(self, name, aid, day=0, fixed=TWO, eco="plain", severity=90):
        b = dict(package=name, advisory_id=aid, ecosystem=eco, severity=severity,
                 likelihood=100, ranges=[span(None, fixed)])
        result = self.call("/advisories", dict(b, day=day), "feed", 201)
        exact(result, dict(advisory=dict(b, published_day=day, exploited_day=None)))

    def scan(self, packages, day=1, dep="d1", **kw):
        result = self.call(f"/deployments/{dep}/scans", dict(day=day, packages=packages),
                           "scan", **kw)["deployment"]
        exact(result["packages"], sorted(packages, key=lambda x: (x["ecosystem"], x["package"])))
        exact(result["last_scan_day"], day)
        return result

    def exposures(self, expected, query="", more=False, role="ops"):
        exact(self.call("/exposures"+query, role=role), dict(exposures=expected, has_more=more))

    def plan(self, day, slots, **kw):
        data = self.call("/plans", dict(day=day, slots=slots), status=201, **kw)
        moves = data["plan"]["upgrades"]
        self.assertIsInstance(moves, list)
        exact(data, dict(plan=dict(day=day, slots=slots, upgrades=moves)))
        for m in moves:
            self.assertEqual(set(m), {"deployment_id", "ecosystem", "package", "version"})
            self.assertTrue(all(type(v) is str for v in m.values()))
        return moves

    def export(self):
        return self.call("/_test/export", role=None)

    def restore(self, doc):
        self.call("/_test/import", doc, None, 204)


class Records(API):
    def test_validation(self):
        self.release("zero")
        self.release("empty", edges=[])
        edges = [req("z"*63+str(i), "0.0.0", "999999999.0.0") for i in range(10)]
        self.release("ten", edges=edges)
        base = dict(package="app", version=ONE, day=8)
        bad = [None, {}, 1, False, "lib", edges+[req("a")], [req("app")],
               [req("x"), req("x", ONE)], [None], [["x"]], [{}], [dict(package="x")],
               [dict(range=span())], [dict(req("x"), ecosystem="plain")],
               [dict(req("x"), extra=0)]]
        bad += [[req(x)] for x in ("", "-x", "X", "a_b", "x"*65, 1, None, [], "a\n")]
        bad += [[dict(package="x", range=x)] for x in (
            None, [], True, {}, dict(fixed=None), dict(introduced=None),
            dict(span(), unknown=0), span(ONE, ONE), span(TWO, ONE), span(False),
            span(None, 0), span([]), span("01.0.0"), span("1.0.0+tag"), span("1000000000.0.0"))]
        for i, value in enumerate(bad):
            with self.subTest(i=i):
                self.call("/releases", dict(base, requires=value), "feed", 422, VALID)
        for eco, lo, hi in [("wren", ONE+"+b", ONE+"+a"), ("wren", ONE+"-0", ONE+"-z"),
                            ("heron", "1", "1.0"), ("crane", "1-00", "01"),
                            ("wren", ONE+"-01", None), ("wren", ONE+"+"+"x"*59, None)]:
            self.call("/releases", dict(base, ecosystem=eco, requires=[req("x", lo, hi)]),
                      "feed", 422, VALID)
        self.call("/releases", role="feed", status=422, error=VALID, raw=b'{"requires":')
        for key in (None, "k"*201):
            self.call("/releases", base, "feed", 422, VALID, key)
        self.assertEqual(self.call("/summary")["day"], 0)
        self.call("/deployments/d1/scans", dict(day=0, packages=[pkg("app")]), "scan",
                  409, "unknown_release")
        body = dict(base, requires=[req("future")])
        key = "k"*200
        original = self.call("/releases", body, "feed", 201, key=key)
        exact(original, dict(release=dict(body, ecosystem="plain")))
        self.call("/releases", dict(body, requires=None), "feed", 422, VALID, key)
        self.call("/releases", base, "feed", 409, "idempotency_key_reuse", key)
        self.call("/releases", base, "feed", 409, "already_released")
        self.call("/tokens", dict(day=9, role="feed", token="next"))
        self.call("/releases", body, "feed", 401, "unauthenticated", key)
        exact(self.call("/releases", body, "next", 201, key=key), original)
        self.call("/yanks", base, "next", 409, "idempotency_key_reuse", key)
        self.call("/releases", base, "next", 409, "stale_time")

    def test_roots(self):
        graph = {"z": ["mid","lib"], "a": ["mid"], "mid": ["lib"], "lib": ["loop"],
                 "loop": ["lib"], "pure": ["other"], "other": ["pure"], "solo": ["gone"]}
        for name, children in graph.items():
            self.release(name, edges=[req(c, TWO) for c in children])
            self.adv(name, name)
        self.release("gone", edges=[req("solo")])
        self.release("lib", eco="wren")
        self.adv("lib", "w", eco="wren")
        packages = [pkg(x) for x in graph]+[pkg("lib", ONE+"+scan", "wren")]
        self.scan(packages)
        expected = [row(x,x,[] if x in ("other","pure") else
                        ["a","z"] if x in ("lib","loop","mid") else [x]) for x in sorted(graph)]
        expected.insert(-1, row("lib","w",["lib"], version=ONE+"+scan", eco="wren"))
        self.exposures(expected)
        self.release("mid", TWO, [], day=2)
        self.exposures(expected)
        self.scan([pkg("mid", TWO), pkg("lib"), pkg("loop")], 3)
        self.exposures([row(x,x,[]) for x in ("lib","loop")])
        self.exposures(expected, "?as_of=2")

    def test_history(self):
        for n in ("app", "lib"):
            self.release(n, edges=[req("lib")] if n=="app" else [])
        self.release("lib", "1.1.0")
        self.release("lib", "1", eco="heron")
        self.adv("lib", "B")
        self.adv("lib", "A", eco="heron", fixed="2", severity=70)
        initial = dict(fleet()["deployments"][0], packages=[], last_scan_day=None)
        self.scan([pkg("lib")], 2)
        self.scan([pkg("app"),pkg("lib"),pkg("lib","1.0","heron")], 2)
        self.scan([pkg("lib")], 2, "d2")
        self.call("/deployments/d1/changes", dict(day=2, criticality=3))
        old = dict(initial, criticality=3, last_scan_day=2,
                   packages=[pkg("lib","1.0","heron"),pkg("app"),pkg("lib")])
        self.call("/deployments/d1/changes", dict(day=6, criticality=5, windows=[4]))
        self.scan([pkg("lib","1.1.0")], 6)
        self.call("/advisories/B/exploited", dict(day=9), "feed")
        self.scan([], 11)
        self.scan([pkg("lib")], 12)
        a = row("lib","A",["lib"],2,"1.0",eco="heron",due=30)
        b = row("lib","B",["app"],2)
        c = row("lib","B",["lib"],2,dep="d2")
        for day in (0,1,2,5,6,8,9,10,11,12):
            q = f"?as_of={day}"
            dep = initial if day<2 else old if day<6 else dict(initial, criticality=5,
                windows=[4], last_scan_day=min(day,6) if day<11 else day,
                packages=[] if day==11 else [pkg("lib",ONE if day==12 else "1.1.0")])
            exact(self.call("/deployments/d1"+q, role="red"), dict(deployment=dep))
            flags = dict(exploited=day>=9, overdue=day>9)
            rows = [] if day<2 else [a,b,c] if day<6 else [dict(c, **flags)]
            if 6<=day<=10:
                rows.insert(0, dict(b, version="1.1.0", via=["lib"], **flags))
            if day==12:
                rows.insert(0, row("lib","B",["lib"],12,exploited=True))
            self.exposures(rows,q)
            risk = 0 if day<2 else 660 if day<6 else 630 if day<9 else {
                9:6300,10:31500,11:9000,12:13500}[day]
            exact(self.call("/summary"+q), dict(day=day, open_exposures=len(rows),
                  overdue=sum(r["overdue"] for r in rows),
                  exploited_open=sum(r["exploited"] for r in rows),risk=risk))
        self.exposures(rows)
        for path in ("/summary","/deployments/d1","/exposures"):
            exact(self.call(path), self.call(path+"?as_of=12"))
            for invalid in ("", "-1","13","1.0","true","a","1e1","9"*50):
                self.call(path+"?as_of="+invalid, status=422, error=VALID)
        self.exposures([a],"?limit=1&as_of=5",True)
        self.exposures([b,c],"?after=d1%2FA&as_of=2&ecosystem=plain&limit=500")
        self.exposures([a,b],"?as_of=2",role="red")
        self.exposures([c],"?as_of=2&deployment_id=d2")
        for query in ("limit=0", "limit=501", "after=x", "after=a/b/c", "ecosystem=no"):
            self.call("/exposures?"+query+"&as_of=13", status=422,error=VALID)
            self.call("/exposures?"+query+"&as_of=5", status=422,error=VALID)
        for path in ("/deployments/d2?as_of=0","/exposures?deployment_id=d2&as_of=2"):
            self.call(path, role="red", status=404,error="not_found")
        self.call("/deployments/absent?as_of=99", status=404,error="not_found")
        for role,status,code in [(None,401,"unauthenticated"),("red",403,"forbidden")]:
            self.call("/summary?as_of=-1", role=role,status=status,error=code)

    def test_races(self):
        def race(fn, n):
            gate = threading.Barrier(n, timeout=10)
            def start(i):
                gate.wait()
                return fn(i)
            with futures.ThreadPoolExecutor(n) as pool:
                return list(pool.map(start, range(n)))
        body = dict(pkg("app"), day=0, requires=[req("lib")])
        responses = race(lambda i:self.call("/releases",body,"feed",201,key="race"), 50)
        for result in responses:
            exact(result, {"release":body})
        self.release("lib")
        self.adv("lib","C")
        def conflict(i):
            packages = [pkg("lib")]+([pkg("app")] if i%2 else [])
            r = self.client.post("/deployments/d1/scans", json=dict(day=1,packages=packages),
                                 headers={"Authorization":"Bearer scan","Idempotency-Key":"race"},
                                 timeout=1)
            if r.status_code==409:
                exact(r.json(),dict(error=dict(code="idempotency_key_reuse",
                                               message=r.json()["error"]["message"])))
            else:
                self.assertEqual(r.status_code,200)
                exact(r.json()["deployment"]["packages"],packages[::-1])
            return r.status_code
        statuses = race(conflict, 16)
        self.assertIn(statuses, [[200,409]*8,[409,200]*8])
        via = ["lib"] if statuses[0]==200 else ["app"]
        self.exposures([row("lib","C",via)],"?as_of=1")
        race(lambda i:self.release(f"r{i}",day=1), 24)
        self.scan([pkg(f"r{i}") for i in range(24)],2)
        self.exposures([])
        self.exposures([row("lib","C",via)],"?as_of=1")
        self.release("lib",TWO,day=2)
        self.scan([pkg("lib")],3)
        results = race(lambda i:self.plan(3,1,key="race"), 12)
        for moves in results:
            exact(moves,[dict(pkg("lib",TWO),deployment_id="d1")])
        self.call("/plans",dict(day=3,slots=1),status=409,error="already_planned")


# Small plain graphs use major version integers, and half-open integer intervals.
def options(graph, slots):
    names = sorted(graph)
    for versions in itertools.product(*(graph[n] for n in names)):
        state = dict(zip(names,versions))
        changed = {n:v for n,v in state.items() if v!=1}
        if len(changed)>slots:
            continue
        if all(lo<=state.get(target,-1)<hi for n,v in state.items()
               for target,lo,hi in graph[n][v] if n in changed or target in changed):
            yield changed


def graphs():
    rng = random.Random(3187)
    for i in range(15):
        names = list("abcd")
        g = {}
        for n in names:
            g[n] = {}
            for v in range(1,4):
                targets = rng.sample([x for x in names+["absent"] if x!=n], rng.randrange(3))
                g[n][v] = [(x,*rng.choice([(1,2),(2,4),(2,3),(3,4)])) for x in targets]
        yield g, rng.randint(1,4), rng.sample(range(90,101),4)


def ver(i):
    return f"{i}.0.0"


class Planning(API):
    def test_coordinated(self):
        for n in ("worker","api"):
            self.release(n, edges=[req("lib",None,"1.1.0")])
            self.release(n,TWO,[req("lib","1.1.0",TWO if n=="worker" else None)])
        for v in (ONE,"1.1.0",TWO):
            self.release("lib",v)
        self.release("broken",edges=[req("missing")])
        self.adv("lib","X",fixed="1.1.0")
        before = self.scan([pkg(x) for x in ("worker","api","lib","broken")])
        for slots in (-1,1001,False,"2",1.5):
            self.call("/plans",dict(day=1,slots=slots),status=422,error=VALID)
        for day,slots in enumerate((0,2,3,1000),1):
            moves = self.plan(day,slots)
            self.assertCountEqual(moves,[] if slots<3 else [
                dict(pkg(n,"1.1.0" if n=="lib" else TWO),deployment_id="d1")
                for n in ("worker","api","lib")])
        exact(self.call("/deployments/d1"),dict(deployment=before))
        self.call("/yanks",dict(pkg("lib","1.1.0"),day=4),"feed")
        exact(self.plan(5,3),[])

    def test_transitive_and_spare_capacity(self):
        for n,t in zip("abc","bca"):
            self.release(n)
            self.release(n,TWO,[req(t,TWO)])
        self.release("p")
        self.release("p",TWO)
        self.adv("p","A",severity=100)
        self.adv("a","B")
        self.scan([pkg(x) for x in "abcp"])
        expected = [dict(pkg(x,TWO),deployment_id="d1") for x in "abcp"]
        self.assertCountEqual(self.plan(1,5),expected)
        self.scan([pkg(x) for x in "ab"],2)
        exact(self.plan(2,1000),[])
        self.scan([pkg(x) for x in "abcp"],3)
        self.call("/freezes",{"day":3,"deployment_id":"d1","from":3,"until":4},"red",201)
        for d in (3,4):
            exact(self.plan(d,4),[])
        self.call("/deployments/d1/changes",dict(day=5,windows=[6]))
        exact(self.plan(5,4),[])
        self.assertCountEqual(self.plan(6,4),expected)

    def test_ecosystems(self):
        for eco,lo,same,hi in [("wren",ONE+"-alpha",ONE+"-alpha+scan",ONE+"-0"),
                               ("heron","1rc1","1.0rc1","1"),
                               ("crane","1~rc1","01~rc01-0","1-1")]:
            with self.subTest(eco=eco):
                self.reset()
                self.release("lib",lo,eco=eco)
                self.release("lib",hi,eco=eco)
                self.release("lib")
                self.release("app",ONE,eco=eco)
                self.release("app",TWO,[req("lib",lo,hi)],eco=eco)
                self.adv("app","A",eco=eco)
                for i,v in enumerate((same,hi),1):
                    self.scan([pkg("app",ONE,eco),pkg("lib",v,eco),pkg("lib")],1,f"d{i}")
                exact(self.plan(1,3),[dict(pkg("app",TWO,eco),deployment_id="d1")])
                self.scan([pkg("app",ONE,eco),pkg("lib",same,eco)],2,"d2")
                self.assertCountEqual(self.plan(2,2),[dict(pkg("app",TWO,eco),deployment_id=d)
                                                     for d in ("d1","d2")])
                self.scan([pkg("app",ONE,eco),pkg("lib")],3)
                self.scan([],3,"d2")
                exact(self.plan(3,1),[])

    def test_shared_group_and_capacity(self):
        self.reset(fleet(30))
        for eco in ("heron","plain"):
            for n,t in (("x","y"),("y","x")):
                self.release(n,eco=eco)
                self.release(n,TWO,[req(t,TWO)],eco=eco)
            self.adv("x",eco,eco=eco)
        for i in range(1,31):
            eco = "heron" if i<=20 else "plain"
            self.scan([pkg(n,ONE,eco) for n in "xy"],1,f"d{i}")
        exact(self.plan(1,1),[])
        moves = self.plan(2,23)
        # 2 shared slots + 20 private slots leave room. No feasible pair may be skipped.
        self.assertCountEqual(moves,[dict(pkg(n,TWO,"heron" if i<=20 else "plain"),
                                          deployment_id=f"d{i}")
                                    for i in range(1,31) for n in "xy"])
        moves = self.plan(3,7)
        pairs = {(m["deployment_id"],m["package"]) for m in moves}
        self.assertEqual(len(pairs),len(moves))
        for m in moves:
            i = int(m["deployment_id"][1:])
            self.assertIn(i,range(1,31))
            self.assertIn(m["package"],("x","y"))
            exact(m,dict(pkg(m["package"],TWO,"heron" if i<=20 else "plain"),
                         deployment_id=f"d{i}"))
            self.assertTrue(all((f"d{i}",n) in pairs for n in "xy"))
        self.assertEqual(sum(m["ecosystem"]=="plain" for m in moves)+
                         2*any(m["ecosystem"]=="heron" for m in moves),6)

    def test_exhaustive(self):
        for i,(graph,slots,weights) in enumerate(graphs()):
            feasible = list(options(graph,slots))
            for reverse in (False,True):
                with self.subTest(case=i,reverse=reverse):
                    self.reset()
                    for n in sorted(graph,reverse=reverse):
                        for v in sorted(graph[n],reverse=reverse):
                            edges = [req(t,ver(l),ver(h)) for t,l,h in graph[n][v]]
                            self.release(n,ver(v),edges[::-1] if reverse else edges)
                        self.adv(n,n,severity=weights["abcd".index(n)])
                    self.scan([pkg(x) for x in sorted(graph,reverse=reverse)])
                    moves = self.plan(1,slots)
                    chosen = {}
                    for m in moves:
                        exact((m["deployment_id"],m["ecosystem"]),("d1","plain"))
                        self.assertIn(m["version"],(TWO,THREE))
                        chosen[m["package"]] = int(m["version"][0])
                    self.assertEqual(len(chosen),len(moves))
                    self.assertIn(chosen,feasible)
                    self.assertFalse(any(len(o)>len(chosen) and chosen.items()<=o.items()
                                         for o in feasible), (chosen,feasible))

    def test_quality_probe(self):
        # Independent single upgrades, distinct severities. Here the starting walk is optimal.
        rng = random.Random(9201)
        weights = rng.sample(range(40,101),20)
        for i,w in enumerate(weights):
            self.release(str(i))
            self.release(str(i),TWO)
            self.adv(str(i),str(i),severity=w)
        self.scan([pkg(str(i)) for i in range(20)])
        for slots in (1,5,12):
            moves = self.plan(slots,slots)
            self.assertEqual(len(moves),slots)
            chosen = {m["package"] for m in moves}
            self.assertEqual(len(chosen),slots)
            for m in moves:
                self.assertIn(m,[dict(pkg(str(i),TWO),deployment_id="d1") for i in range(20)])
            loss = 2*sum(w for i,w in enumerate(weights) if str(i) not in chosen)
            baseline = 2*sum(sorted(weights)[:-slots])
            print("independent loss",loss,"starting loss",baseline)
            if os.getenv("QUALITY"):
                self.assertLessEqual(loss,baseline)

class Transfer(API):
    def prepare(self):
        body = dict(pkg("app"),day=0,requires=[req("lib")])
        replay = self.call("/releases",body,"feed",201,key="app")
        self.release("lib")
        self.release("lib",TWO,[req("missing")])
        self.adv("lib","A")
        failed = dict(day=1,packages=[pkg("no")])
        path = "/deployments/d1/scans"
        refusal = self.call(path,failed,"scan",409,"unknown_release","bad")
        self.scan([pkg("lib"),pkg("app")],1)
        self.release("no",day=1)
        self.call("/tokens",dict(role="scanner",token="new",day=2))
        exact(self.plan(2,3,key="plan"),[])
        self.call(path,dict(day=3,packages=[]),"new")
        def check():
            self.exposures([])
            self.exposures([row("lib","A",["app"])],"?as_of=1")
            exact(self.call("/releases",body,"feed",201,key="app"),replay)
            exact(self.call(path,failed,"new",409,"unknown_release","bad"),refusal)
            self.call(path,failed,"scan",401,"unauthenticated","bad")
            exact(self.plan(2,3,key="plan"),[])
            self.assertEqual(self.call("/summary")["day"],3)
            self.call(path,dict(day=4,packages=[pkg("lib"),pkg("app")]),"new")
            self.exposures([row("lib","A",["app"],4)])
            exact(self.plan(4,2),[])
        return check

    def test_roundtrip(self):
        check = self.prepare()
        doc = self.export()
        self.reset()
        self.restore(doc)
        for bad in (None, [], {"unrecognized":1}, "invalid"):
            self.call("/_test/import",bad,None,422,VALID)
        self.call("/_test/reset",dict(fleet(),extra=1),None,422,VALID)
        check()

    @unittest.skipUnless(os.getenv("RESTART_CONTAINER"),"needs dedicated Docker container")
    def test_restart(self):
        check = self.prepare()
        name = os.environ["RESTART_CONTAINER"]
        for action in ("kill","start"):
            subprocess.run(["docker",action,"--",name],timeout=30,check=True)
        until = time.monotonic()+60
        while time.monotonic()<until:
            try:
                if self.client.get("/health",timeout=1).status_code==200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(.15)
        else:
            self.fail("restart health timeout")
        check()

    def prior(self, stage):
        url = os.environ[f"STAGE{stage}_URL"]
        self.assertNotEqual(url.rstrip("/"),BASE.rstrip("/"))
        calls = []
        with httpx.Client(base_url=url,trust_env=False) as c:
            self.reset(client=c)
            def remember(path,b,role,status):
                key = f"legacy{len(calls)}"
                args = (path,b,role,status,None,key)
                calls.append((args,self.call(*args,client=c)))
            versions = [({},ONE,ONE,TWO)]
            if stage==2:
                versions += [(dict(ecosystem="heron"),"1","1.0","2"),
                             (dict(ecosystem="wren"),ONE+"+r",ONE+"+s",TWO),
                             (dict(ecosystem="crane"),"01","1-0","2")]
            packages,expected = [],[]
            for i,(eco,v,scan,fixed) in enumerate(versions):
                name = dict(package="lib",**eco)
                for release in (v,fixed):
                    remember("/releases", dict(name,day=0,version=release),"feed",201)
                remember("/releases",dict(name,day=0,version=v),"feed",409)
                remember("/advisories",dict(name,day=1 if i==len(versions)-1 else 0,
                         advisory_id=str(i),severity=90,likelihood=50,
                         ranges=[span(None,fixed)]),"feed",201)
                packages.append(dict(name,version=scan))
                expected.append(row("lib",str(i),["lib"],2,scan,eco=eco.get("ecosystem","plain")))
            remember("/deployments/d1/scans",dict(day=2,packages=packages),"scan",200)
            remember("/plans",dict(day=3,slots=0),"ops",201)
            doc = self.call("/_test/export",role=None,client=c)
        self.restore(doc)
        for args,reply in calls:
            exact(self.call(*args),reply)
        self.exposures(expected,"?as_of=3")
        self.assertEqual(self.call("/summary")["day"],3)
        self.assertEqual(self.call("/deployments/d1?as_of=3")["deployment"]["last_scan_day"],2)
        if stage==2:
            for path in ("/summary","/exposures","/deployments/d1"):
                self.call(path+"?as_of=2",status=422,error=VALID)
            self.call("/deployments/d1/changes",dict(day=3,criticality=4))
            self.assertEqual(self.call("/summary?as_of=3")["risk"],4*90*len(versions))
            self.call("/deployments/d1/changes",dict(day=4,criticality=1))
        self.release("app",edges=[req("lib")],day=4)
        self.scan([pkg("app")]+[pkg("lib",v,e.get("ecosystem","plain"))
                                for e,_,v,_ in versions],4)
        self.assertCountEqual(self.plan(5,10),[dict(pkg("lib",v,e.get("ecosystem","plain")),
                              deployment_id="d1") for e,_,_,v in versions])
        self.restore(self.export())
        self.exposures(expected,"?as_of=3")
        self.exposures([dict(expected[0],via=["app"])]+expected[1:],"?as_of=4")
        if stage==2:
            self.assertEqual(self.call("/summary?as_of=3")["risk"],4*90*len(versions))
            self.assertEqual(self.call("/summary?as_of=4")["risk"],90*len(versions))
            for path in ("/summary","/exposures","/deployments/d1"):
                for d in (0,2):
                    self.call(path+f"?as_of={d}",status=422,error=VALID)
        for args,reply in calls:
            exact(self.call(*args),reply)

    @unittest.skipUnless(os.getenv("STAGE2_URL"),"needs disposable stage 2")
    def test_stage2(self):
        self.prior(2)

    @unittest.skipUnless(os.getenv("STAGE1_URL"),"needs disposable stage 1")
    def test_stage1(self):
        self.prior(1)


@unittest.skipUnless(os.getenv("SCALE"),"opt-in volume probes")
class Volume(API):
    def test_infeasible(self):
        # Each non-current version forces the next package up. The last needs an absent one.
        for i in range(30):
            self.release(f"n{i}")
            for v in range(2,12):
                self.release(f"n{i}",ver(v),[req(f"n{i+1}",TWO)])
            self.adv(f"n{i}",str(i))
        self.scan([pkg(f"n{i}") for i in range(30)])
        for day in (1,2):
            exact(self.plan(day,1000),[])

    def test_history_volume(self):
        self.reset(fleet(300))
        for i in range(30):
            self.release(f"n{i}")
        for i in range(600):
            self.adv(f"n{i%30}",f"A{i:03}")
        packages = [pkg(f"n{i}") for i in range(30)]
        for i in range(1,301):
            self.scan(packages,1,f"d{i}")
        for d in range(2,180):
            self.scan([] if d%2==0 else packages,d)
        doc = self.export()
        self.reset()
        self.restore(doc)
        self.restore(doc)
        for d in (1,2,178,179):
            start = time.perf_counter()
            count = 180000 if d%2 else 179400
            exact(self.call(f"/summary?as_of={d}"),dict(day=d,open_exposures=count,
                  exploited_open=0,overdue=179400 if d>8 else 0,
                  risk=180*(count+(4*179400 if d>8 else 0))))
            self.exposures([row(f"n{i%30}",f"A{i:03}",[f"n{i%30}"],dep="d99",overdue=d>8)
                            for i in range(100,600)],f"?as_of={d}&limit=500&after=d99/A099")
            print("summary + tail page",d,round(time.perf_counter()-start,3))

@unittest.skipUnless(os.getenv("BROWSER"),"opt-in Chromium")
class Dashboard(API):
    def test_browser(self):
        from playwright.sync_api import sync_playwright, expect
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            try:
                for width in (375,1440):
                    with self.subTest(width=width):
                        self.reset()
                        page = browser.new_page(viewport={"width":width,"height":860},
                                                service_workers="block")
                        page.set_default_timeout(5000)
                        try:
                            self.exercise(page,expect)
                        finally:
                            page.close()
            finally:
                browser.close()

    def exercise(self,p,expect):
        external = []
        blocked = []
        interrupt = False
        def guard(route):
            url = urlsplit(route.request.url)
            if url.netloc and url.netloc!=urlsplit(BASE).netloc:
                external.append(route.request.url)
                route.abort()
            elif interrupt and route.request.resource_type in ("fetch","xhr"):
                blocked.append(route)
            else:
                route.continue_()
        p.route("**/*",guard)
        self.assertEqual(p.goto(BASE.rstrip("/")+"/dashboard").status,200)
        get = p.get_by_test_id
        token,op,refresh,select,error = map(get,("dashboard-token","dashboard-open",
            "dashboard-refresh","exposures-ecosystem","dashboard-error"))
        def fits():
            self.assertTrue(p.evaluate("document.documentElement.scrollWidth<=innerWidth"))
            self.assertEqual(external,[])
        def private():
            expect(p.locator('[data-testid^="summary-"]:visible,[data-testid^="exposure-"]:visible')).to_have_count(0)
            fits()
        def invoke(button):
            button.focus()
            expect(button).to_be_focused()
            p.keyboard.press("Enter")
        def check(eco):
            result = self.call("/summary")
            for k,v in result.items():
                field = get("summary-"+k.replace("_","-"))
                expect(field).to_be_visible()
                expect(field).to_have_text(str(v))
            expect(error).to_be_hidden()
            rows = get("exposures").locator(":scope > *")
            wanted = self.call("/exposures?limit=50"+("&ecosystem="+eco if eco else ""))["exposures"]
            expect(rows).to_have_count(len(wanted))
            if wanted:
                expect(rows.first).to_have_attribute("data-testid","exposure-"+wanted[0]["deployment_id"]+"/"+wanted[0]["advisory_id"])
            actual = rows.evaluate_all("""nodes=>nodes.map(node=>[node.dataset.testid,
                ...['package','version','due','state'].map(k=>node.querySelector(
                '[data-testid="'+node.dataset.testid+'-'+k+'"]')?.innerText.trim())])""")
            exact(actual,[["exposure-"+r["deployment_id"]+"/"+r["advisory_id"],
                           r["ecosystem"]+" "+r["package"],r["version"],str(r["fix_by"]),
                           "exploited" if r["exploited"] else "overdue" if r["overdue"] else "open"]
                          for r in wanted])
            fits()
        private()
        expect(error).to_be_hidden()
        token.fill("red")
        invoke(op)
        expect(error).to_be_visible()
        self.assertTrue(error.inner_text().strip())
        private()
        token.fill("ops")
        # Hold client-side reads to inspect loading, then fail and retry.
        interrupt = True
        token.focus()
        for _ in range(25):
            p.keyboard.press("Tab")
            if op.evaluate("node=>node===document.activeElement"):
                break
        expect(op).to_be_focused()
        p.keyboard.press("Enter")
        p.wait_for_timeout(150)
        interrupt = False
        if blocked:
            private()
            for route in blocked:
                route.abort()
            p.wait_for_timeout(150)
            if not token.is_visible():
                p.goto(BASE.rstrip("/")+"/dashboard")
            token.fill("ops")
            invoke(op)
        check("")
        self.assertCountEqual(select.locator("option").evaluate_all("opts=>opts.map(o=>o.value)"),
                              ["","plain","heron","wren","crane"])
        for eco in ("plain","wren","heron","crane"):
            self.release("lib",eco=eco)
        for i in range(56):
            self.adv("lib",f"A{i:02}",eco="plain" if i<51 else "wren",
                     severity=70 if i%3==1 else 90)
        self.scan([pkg("lib",ONE,eco) for eco in ("plain","wren","heron","crane")])
        self.call("/advisories/A00/exploited",dict(day=10),"feed")
        invoke(refresh)
        check("")
        for eco in ("heron","plain","crane","wren"):
            select.select_option(eco)
            check(eco)
        self.adv("lib","Z",day=11,eco="wren")
        invoke(refresh)
        expect(select).to_have_value("wren")
        check("wren")
        token.fill("bad")
        invoke(op)
        expect(error).to_be_visible()
        private()
        token.fill("ops")
        invoke(op)
        expect(error).to_be_hidden()
        expect(select).to_be_visible()
        check(select.input_value())


if __name__=="__main__":
    unittest.main(verbosity=2)
