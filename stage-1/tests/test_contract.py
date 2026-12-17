"""Stage 1 only. Every live test destroys the configured test instance's state."""
import concurrent.futures
import http.client
import itertools
import json
import os
import random
import subprocess
import threading
import time
import unittest
from copy import deepcopy
from urllib.parse import urlsplit

BASE = os.getenv("BASE_URL")
RESET, EXPORT, IMPORT = "/_test/reset", "/_test/export", "/_test/import"
R, A, P, T = "/releases", "/advisories", "/plans", "/tokens"
D, E, S = "/deployments/d", "/exposures", "/summary"
SCAN, CHANGE, FLAG = D+"/scans", D+"/changes", A+"/a/exploited"
BAD = "validation_failed"
AUTO = object()
V, W = "1.9.0", "1.10.0"
keys = itertools.count()


def fleet(n=2, teams=2):
    return dict(teams=[dict(team_id=f"t{i}", token=f"user{i}") for i in range(teams)],
                deployments=[dict(deployment_id="d" if not i else f"d{i}",
                                  team_id=f"t{i%teams}", criticality=3, windows=[0, 3])
                             for i in range(n)],
                feed_token="feed", scanner_token="scan", ops_token="ops")


def pkg(v=V, p="lib"):
    return dict(package=p, version=v)


def adv(i="a", s=90, day=0, p="lib", ranges=None):
    return dict(advisory_id=i, package=p, severity=s, likelihood=0, day=day,
                ranges=[dict(introduced=V, fixed=W)] if ranges is None else ranges)


def mutations(obj):
    yield dict(obj, extra=1)
    for field in obj:
        yield {k: v for k, v in obj.items() if k != field}
        yield dict(obj, **{field: True})


def version(v):
    return tuple(map(int, v.split(".")))


def affected(v, a):
    return any((r["introduced"] is None or version(r["introduced"]) <= version(v))
               and (r["fixed"] is None or version(v) < version(r["fixed"]))
               for r in a["ranges"])


def rows(inventory, advisories, day, flags=(), opened=0):
    result = []
    for d, packages in sorted(inventory.items()):
        for a in sorted(advisories, key=lambda x: x["advisory_id"]):
            i, p, s = a["advisory_id"], a["package"], a["severity"]
            if p in packages and affected(packages[p], a):
                start = max(opened, a["day"])
                due = start + (7 if s >= 90 else 30 if s >= 70 else 90 if s >= 40 else 180)
                result.append(dict(deployment_id=d, advisory_id=i, package=p,
                                   version=packages[p], opened_day=start, fix_by=due,
                                   exploited=i in flags, overdue=day > due))
    return result


def risk(entries, advisories, critical):
    severity = {a["advisory_id"]: a["severity"] for a in advisories}
    return sum(critical[e["deployment_id"]] * severity[e["advisory_id"]]
               * (10 if e["exploited"] else 1) * (5 if e["overdue"] else 1)
               for e in entries)


def choices(inventory, releases, windows, ads, day):
    legal, useful = {}, set()
    for d, packages in inventory.items():
        if day % 7 not in windows[d]:
            continue
        for p, v in packages.items():
            legal[d, p] = {x for x in releases[p] if version(x) > version(v)}
            if any(a["package"] == p and affected(v, a) and not affected(x, a)
                   for a in ads for x in legal[d, p]):
                useful.add((d, p))
    return legal, useful


def scenario(seed):
    rng = random.Random(seed)
    releases = {p: ["0.0.0", V, W, "2.0.0"] for p in "xyz"}
    inv = {d: {p: rng.choice(vs[:2]) for p, vs in releases.items()} for d in ("d", "d1")}
    ads = [adv(str(j), rng.randrange(101), p=p,
               ranges=[dict(introduced=None, fixed=rng.choice([V, W, "2.0.0", None]))])
           for j, p in enumerate("xyzxyzxyz")]
    return releases, inv, ads


def baseline(inv, releases, ads, slots):
    """Section 14 at day zero, equal criticality, all windows open."""
    by_id = {a["advisory_id"]: a for a in ads}
    ranked = sorted(rows(inv, ads, 0), key=lambda e: (
        -by_id[e["advisory_id"]]["severity"], e["deployment_id"], e["advisory_id"]))
    after = deepcopy(inv)
    selected = set()
    for e in ranked:
        if len(selected) == slots:
            break
        d, p = e["deployment_id"], e["package"]
        if (d,p) in selected:
            continue
        for v in sorted(releases[p], key=version):
            if version(v) > version(inv[d][p]) and not affected(v, by_id[e["advisory_id"]]):
                after[d][p] = v
                selected.add((d,p))
                break
    return after


class Offline(unittest.TestCase):
    def test_oracle(self):
        self.assertEqual(len(fleet(300, 20)["deployments"]), 300)
        for seed in range(6):
            releases, inv, ads = scenario(seed)
            legal, useful = choices(inv, releases, {"d": [0], "d1": [1]}, ads, 7)
            self.assertTrue(useful <= legal.keys())
            self.assertEqual(len(legal), 3)
            json.dumps(rows(inv, ads, 7))
            after = baseline(inv, releases, ads, seed+1)
            self.assertLessEqual(sum(inv[d][p] != after[d][p] for d in inv for p in inv[d]),seed+1)
        r = rows({"d": {"lib": V}}, [adv()], 8, ["a"])
        self.assertEqual(risk(r, [adv()], {"d": 5}), 22500)
        self.assertFalse(affected(W, adv()))


@unittest.skipUnless(BASE, "set BASE_URL to an isolated disposable service")
class Contract(unittest.TestCase):
    def setUp(self):
        self.reset()

    def equal(self, got, want):
        self.assertEqual(json.dumps(got, sort_keys=True), json.dumps(want, sort_keys=True))

    def call(self, path, body=None, token="ops", status=200, code=None, key=AUTO):
        url = urlsplit(BASE)
        assert url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1")
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        if body is not None and not path.startswith("/_test/"):
            if key is AUTO:
                key = f"k{next(keys)}"
            if key is not None:
                headers["Idempotency-Key"] = key
        payload = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        started = time.monotonic()
        c = http.client.HTTPConnection(url.hostname, url.port, timeout=20)
        try:
            c.request("GET" if body is None else "POST", path, payload, headers)
            reply = c.getresponse()
            raw = reply.read()
        finally:
            c.close()
        elapsed = time.monotonic() - started
        if os.getenv("TIMING"):
            category = path if path in (RESET, IMPORT) else "ordinary"
            with self.lock:
                self.maxima[category] = max(elapsed, self.maxima.get(category, 0))
            self.assertLessEqual(elapsed, 1 if category == "ordinary" else 10, path)
        self.assertIn(reply.status, (status,) if isinstance(status, int) else status,
                      (path, reply.status, raw[:200]))
        if reply.status == 204:
            self.assertEqual(raw, b"")
            return
        if path == "/health":
            return
        data = json.loads(raw)
        if reply.status >= 400:
            msg = data["error"]["message"]
            self.assertIsInstance(msg, str)
            self.equal(data, dict(error=dict(code=code, message=msg)))
        return data

    lock, maxima = threading.Lock(), {}

    @classmethod
    def tearDownClass(cls):
        if cls.maxima:
            print("Peak wall seconds", cls.maxima)

    def reset(self, f=None):
        self.call(RESET, f or fleet(), None, 204)

    def release(self, v=V, p="lib", day=0, **kwargs):
        b = dict(pkg(v, p), day=day)
        self.equal(self.call(R, b, "feed", 201, **kwargs), {"release": b})

    def publish(self, a):
        expected = dict(a, published_day=a["day"], exploited_day=None)
        del expected["day"]
        result = self.call(A, a, "feed", 201)
        self.equal(result, {"advisory": expected})
        return result

    def state(self, day, entries=(), ads=(), critical=None):
        self.equal(self.call(S), dict(day=day, open_exposures=len(entries),
                   overdue=sum(e["overdue"] for e in entries),
                   exploited_open=sum(e["exploited"] for e in entries),
                   risk=risk(entries, ads, critical or {"d": 3, "d1": 3})))
        self.equal(self.call(E), dict(exposures=list(entries[:100]), has_more=len(entries)>100))

    def test_reset(self):
        self.call("/health", token=None)
        self.equal(self.call(D, token="user0"), {"deployment": dict(
            fleet()["deployments"][0], packages=[], last_scan_day=None)})
        self.release(day=4)
        f = fleet()
        for k in ("teams", "deployments"):
            for x in [f[k][1], *mutations(f[k][0])]:
                self.call(RESET, dict(f, **{k: [x, f[k][1]]}), None, 422, BAD)
        for b in [*mutations(f), dict(f, ops_token=""), dict(f, scanner_token="user0"),
                  dict(f, feed_token="ops"), b"{"]:
            self.call(RESET, b, None, 422, BAD)
        for k, vals in dict(team_id=["missing"], windows=[[], [1,1], [True], [7], [-1]],
                            criticality=[0,6,1.5], deployment_id=["", "d/", "x"*65]).items():
            for v in vals:
                self.call(RESET, dict(f, deployments=[dict(f["deployments"][0], **{k:v})]),
                          None, 422, BAD)
        self.state(4)
        self.call(SCAN, dict(day=4, packages=[pkg()]), "scan")
        self.publish(adv(day=4))
        self.call(P, dict(day=4, slots=0), status=201, key="plan")
        self.reset(dict(fleet(1), feed_token="fresh"))
        self.state(0)
        self.call(D+"1", status=404, code="not_found")
        self.call(A+"/a", status=404, code="not_found")
        self.call(R, {}, "feed", 401, "unauthenticated")
        self.call(SCAN, dict(day=0, packages=[pkg()]), "scan", 409, "unknown_release")
        self.call(P, dict(day=4, slots=1), status=201, key="plan")

    def test_access_and_precedence(self):
        for path, body, allowed in [(R, {}, ["feed"]), (A, {}, ["feed"]),
                (A+"/absent/exploited", {}, ["feed"]), (SCAN, {}, ["scan"]),
                (P, {}, ["ops"]), (T, {}, ["ops"]), (CHANGE, {}, ["ops"]),
                (D, None, ["ops","user0","user1"]), (E, None, ["ops","user0","user1"]),
                (A+"/missing", None, ["ops"]), (S, None, ["ops"])]:
            for who in (None,"invalid","feed","scan","ops","user0","user1"):
                if who not in allowed:
                    status, code = (401,"unauthenticated") if who in (None,"invalid") else (403,"forbidden")
                    self.call(path, body, who, status, code, None)
        self.call(D, token="user1", status=404, code="not_found")
        self.call("/deployments/missing/scans", b"{", "scan", 404, "not_found", None)
        self.call(A+"/missing/exploited", {}, "feed", 404, "not_found", None)
        self.release(day=5, key="used")
        self.call(R, {}, "feed", 422, BAD, "used")
        self.call(R, dict(pkg(), day=0), "feed", 409, "idempotency_key_reuse", "used")
        self.call(R, dict(pkg(), day=0), "feed", 409, "stale_time")
        self.call(T, dict(team_id="absent", token="new", day=0), "ops", 409, "stale_time")
        self.state(5)

    def test_validation(self):
        self.publish(adv())
        for path, actor, body in [(R,"feed",dict(pkg(),day=0)), (A,"feed",adv("b")),
                (FLAG,"feed",dict(day=0)), (SCAN,"scan",dict(day=0,packages=[])),
                (CHANGE,"ops",dict(day=0,windows=[0])), (P,"ops",dict(day=0,slots=1)),
                (T,"ops",dict(day=0,role="feed",token="fresh"))]:
            for key in (None, "", "k"*201):
                self.call(path, body, actor, 422, BAD, key)
            for b in [*mutations(body), b"{", b"null", [], *(dict(body,day=x) for x in (-1,0.5,"0",None))]:
                with self.subTest(path=path, invalid=b):
                    self.call(path, b, actor, 422, BAD)
        for v in ("", "0", "1.0", "1.0.0.0", "01.0.0", "0.00.0", "0.0.01", "-1.0.0",
                  "1.0.0\n", "1.0.0-rc", "1.1000000000.0", "１.0.0", None, 2):
            self.call(R, dict(pkg(v),day=1), "feed", 422, BAD)
            self.call(SCAN, dict(packages=[pkg(v)],day=1), "scan", 422, BAD)
        for p in ("", "A", "-x", "x_", "x\n", "a"*65):
            self.call(R, dict(pkg(p=p),day=1), "feed", 422, BAD)
            self.call(A, adv("b",p=p), "feed", 422, BAD)
        for k, vs in dict(advisory_id=["", "/", "a b", "a"*65], severity=[-1,101,2.1,"5"],
                          likelihood=[-1,1001,0.3], ranges=[[],adv()["ranges"]*11,
                          [dict(introduced=W,fixed=V)], [dict(introduced=V,fixed=V)],
                          [dict(introduced=None,fixed="bad")],
                          *([r] for r in mutations(adv()["ranges"][0]))]).items():
            for v in vs:
                self.call(A, dict(adv("b"), **{k:v}), "feed", 422, BAD)
        for packages in [[pkg(), pkg(W)], *([x] for x in mutations(pkg()))]:
            self.call(SCAN, dict(day=3,packages=packages),"scan",422,BAD)
        for slots in (-1,1001,0.1,"1"):
            self.call(P, dict(day=2,slots=slots),"ops",422,BAD)
        for w in ([],[0,0],[1.5],[False],[7],[-1],None):
            self.call(CHANGE, dict(day=2,windows=w),"ops",422,BAD)
        for c in (0,6,False,2.5,"3"):
            self.call(CHANGE, dict(day=2,criticality=c),"ops",422,BAD)
        for x in (dict(role="ops"), dict(role="feed",team_id="t0"), dict(team_id="bad id"),
                  dict(role="scanner",token="")):
            self.call(T, dict({"day":3,"token":"next"}, **x),"ops",422,BAD)
        self.state(0)
        self.release("999999999.999999999.999999999","0"+"-"*63,key="k"*200)
        self.publish(dict(adv("A_.:-"+"0"*59,100,ranges=[
            dict(introduced=f"0.0.{i}",fixed=f"0.0.{i+1}") for i in range(10)]),likelihood=1000))

    def test_lifecycle(self):
        ads = [adv(str(s),s,day=2) for s in (0,39,40,69,70,89,90,100)]
        mid = "1.9.999"
        for v in (V,mid,W):
            self.release(v)
        self.release(p="aa")
        deploy = dict(fleet()["deployments"][0], last_scan_day=1, packages=[pkg(p="aa"),pkg()])
        self.equal(self.call(SCAN,dict(day=1,packages=deploy["packages"][::-1]),"scan"),
                   dict(deployment=deploy))
        for a in ads:
            self.publish(a)
        self.call(A,adv("0",day=20),"feed",409,"already_exists")
        self.state(2,rows({"d":{"lib":V}},ads,2),ads)
        self.call(SCAN,dict(day=10,packages=[pkg(W),pkg(p="other")]),"scan",409,"unknown_release")
        self.equal(self.call(D),dict(deployment=deploy))
        deploy.update(last_scan_day=3,packages=[pkg(mid)])
        self.equal(self.call(SCAN,dict(day=3,packages=[pkg(mid)]),"scan"),dict(deployment=deploy))
        flag = A+"/90/exploited"
        expected = self.call(A+"/90")
        expected["advisory"]["exploited_day"] = 4
        self.equal(self.call(flag,dict(day=4),"feed"),expected)
        self.equal(self.call(A+"/90"),expected)
        self.call(flag,dict(day=100),"feed",409,"already_exploited")
        for day in (9,10,32,33,92,93,182,183):
            deploy.update(criticality=5)
            self.equal(self.call(CHANGE,dict(day=day,criticality=5)),dict(deployment=deploy))
            self.state(day,rows({"d":{"lib":mid}},ads,day,["90"]),ads,{"d":5})
        self.call(SCAN,dict(day=184,packages=[pkg(W)]),"scan")
        self.state(184)
        self.call(SCAN,dict(day=185,packages=[pkg()]),"scan")
        self.state(185,rows({"d":{"lib":V}},ads,185,["90"],185),ads,{"d":5})
        self.call(SCAN,dict(day=186,packages=[]),"scan")
        self.state(186)

    def test_pages(self):
        self.release()
        ads = [adv(i) for i in ["A-1","A:1","A_1","A.1","a"]+[str(i) for i in range(51)]]
        for a in reversed(ads):
            self.publish(a)
        for d in ("d1","d"):
            self.call(f"/deployments/{d}/scans",dict(day=0,packages=[pkg()]),"scan")
        all_rows = rows({"d":{"lib":V},"d1":{"lib":V}},ads,0)
        self.state(0,all_rows,ads)
        for who, query, selected, size in [
                ("ops","limit=500",all_rows,500), ("ops","limit=1",all_rows,1),
                ("ops","after=d/9&limit=56",[e for e in all_rows if
                  (e["deployment_id"],e["advisory_id"]) > ("d","9")],56),
                ("ops","after=d0/absent",all_rows[56:],100),
                ("ops","deployment_id=d1",all_rows[56:],100),
                ("user1","limit=56",all_rows[56:],56), ("user0","after=d/a",[],100),
                ("user0","deployment_id=d",all_rows[:56],100)]:
            self.equal(self.call(E+"?"+query,token=who),
                       dict(exposures=selected[:size],has_more=len(selected)>size))
        for q in ("limit=0","limit=501","limit=1.5","limit=no","after=d","after=/a",
                  "after=d/","after=d/a/b","after=d/a%20b","after=d/"+"a"*65):
            self.call(E+"?"+q,status=422,code=BAD)
        for d, who in [("absent","ops"),("d","user1")]:
            self.call(E+"?deployment_id="+d,token=who,status=404,code="not_found")

    def check_plan(self, day, slots, inventory, releases, windows, ads):
        result = self.call(P,dict(day=day,slots=slots),status=201)
        upgrades = result["plan"]["upgrades"]
        self.assertIsInstance(upgrades,list)
        self.equal(result,dict(plan=dict(day=day,slots=slots,upgrades=upgrades)))
        self.assertLessEqual(len(upgrades),slots)
        legal, useful = choices(inventory,releases,windows,ads,day)
        seen = set()
        for u in upgrades:
            self.assertEqual(set(u),{"deployment_id","package","version"})
            pair = (u["deployment_id"],u["package"])
            self.assertNotIn(pair,seen)
            self.assertIn(u["version"], legal.get(pair,set()))
            seen.add(pair)
        if len(upgrades)<slots:
            self.assertFalse(useful-seen)
        return upgrades

    def test_windows_and_gaps(self):
        ads = [adv(ranges=[dict(introduced=None,fixed=W),dict(introduced="2.0.0",fixed=None)]),
               adv("b",p="other",ranges=[dict(introduced=None,fixed=None)])]
        for a in ads:
            self.publish(a)
        releases = {"lib":[V,"2.0.0"],"other":[V]}
        inv = {"d":{"lib":V,"other":V}}
        for p, vs in releases.items():
            for v in vs:
                self.release(v,p)
        self.call(SCAN,dict(day=0,packages=[pkg(),pkg(p="other")]),"scan")
        self.check_plan(0,0,inv,releases,{"d":[0,3]},ads)
        self.call(P,dict(day=0,slots=1),"ops",409,"already_planned")
        self.check_plan(3,1,inv,releases,{"d":[0,3]},ads)
        self.release(W,day=4)
        releases["lib"].append(W)
        self.call(CHANGE,dict(day=4,windows=[6],criticality=1))
        for day in (7,13):
            self.check_plan(day,1000,inv,releases,{"d":[6]},ads)
            self.state(day,rows(inv,ads,day),ads,{"d":1})

    def test_seeded_plans(self):
        for seed in range(6):
            releases, inv, ads = scenario(seed)
            for reverse in (False,True):
                self.reset()
                step = -1 if reverse else 1
                for p, vs in list(releases.items())[::step]:
                    for v in vs[::step]:
                        self.release(v,p)
                for a in ads[::step]:
                    self.publish(a)
                for d, packages in list(inv.items())[::step]:
                    items = [pkg(v,p) for p,v in sorted(packages.items())]
                    self.call(f"/deployments/{d}/scans",dict(day=0,packages=items[::step]),"scan")
                self.state(0,rows(inv,ads,0),ads)
                upgrades = self.check_plan(0,seed+1,inv,releases,{d:[0,3] for d in inv},ads)
                self.state(0,rows(inv,ads,0),ads)
                after = deepcopy(inv)
                for u in upgrades:
                    after[u["deployment_id"]][u["package"]] = u["version"]
                for d, packages in after.items():
                    self.call(f"/deployments/{d}/scans",dict(day=0,packages=[
                        pkg(v,p) for p,v in packages.items()]),"scan")
                self.state(0,rows(after,ads,0),ads)

    def history(self):
        saved = []
        def record(path, body, actor, status, key, code=None):
            args = path,body,actor,status,code,key
            answer = self.call(*args)
            saved.append((args,answer))
            return answer
        scan = dict(day=0,packages=[pkg()])
        record(SCAN,scan,"scan",409,"shared","unknown_release")
        record(R,dict(pkg(),day=0),"feed",201,"shared")
        record(A,adv(),"feed",201,"pub")
        record(SCAN,scan,"scan",200,"accepted")
        record(FLAG,dict(day=1),"feed",200,"flag")
        record(CHANGE,dict(day=2,criticality=5),"ops",200,"shared")
        self.release(W,day=2)
        record(P,dict(day=3,slots=1),"ops",201,"planned")
        self.call(T,dict(day=4,team_id="unknown",token="foo"),"ops",404,"not_found")
        for selector, old in [(dict(role="feed"),"feed"),(dict(role="scanner"),"scan"),
                              (dict(team_id="t0"),"user0")]:
            b = dict(selector,token=old+"2",day=4)
            self.equal(record(T,b,"ops",200,"rotate"+old),dict(token=dict(selector,day=4)))
            self.call(D,token=old,status=401,code="unauthenticated")
        self.call(CHANGE,dict(day=10,criticality=1,windows=[6]))
        return saved

    def verify_history(self, saved):
        for (path,body,who,status,code,key), expected in saved:
            actor = who if who=="ops" else who+"2"
            self.equal(self.call(path,dict(reversed(list(body.items()))),actor,status,code,key),expected)
        self.call(A,adv("other"),"feed2",409,"idempotency_key_reuse","shared")
        self.call(SCAN.replace("/d/","/d1/"),dict(day=0,packages=[pkg()]),"scan2",
                  409,"idempotency_key_reuse","accepted")
        for old in ("user0","feed","scan","ops","user1","feed2"):
            self.call(T,dict(day=11,role="feed",token=old),"ops",409,"token_taken")
        self.call(P,dict(day=3,slots=1),"ops",409,"stale_time")
        self.call(R,dict(pkg(W),day=11),"feed2",409,"already_released")
        self.call(D,token="user0",status=401,code="unauthenticated")
        self.equal(self.call(D,token="user02"),dict(deployment=dict(
            deployment_id="d",team_id="t0",windows=[6],criticality=1,last_scan_day=0,packages=[pkg()])))
        self.state(10,rows({"d":{"lib":V}},[adv()],10,["a"]),[adv()],{"d":1})

    def test_transfer(self):
        saved = self.history()
        self.verify_history(saved)
        doc = self.call(EXPORT,token=None)
        self.reset()
        self.release(p="discard",day=20)
        self.call(IMPORT,json.dumps(doc).encode(),None,204)
        self.verify_history(saved)
        for junk in (b"{",b"null",{"bogus":True}):
            self.call(IMPORT,junk,None,422,BAD)
            self.verify_history(saved)
        self.call(SCAN,dict(day=10,packages=[pkg(p="discard")]),"scan2",409,"unknown_release")
        self.call(SCAN,dict(day=10,packages=[pkg(W)]),"scan2")
        self.state(10)

    @unittest.skipUnless(os.getenv("RESTART_CONTAINER"),"requires disposable Docker container")
    def test_crash(self):
        saved = self.history()
        name = os.environ["RESTART_CONTAINER"]
        for cmd in ("kill","start"):
            subprocess.run(["docker",cmd,name],check=True,timeout=30)
        deadline = time.monotonic()+60
        while time.monotonic()<deadline:
            try:
                self.call("/health",token=None)
                break
            except (OSError,http.client.HTTPException,AssertionError):
                time.sleep(.1)
        else:
            self.fail("restart failed")
        self.assertLessEqual(time.monotonic(),deadline)
        self.verify_history(saved)

    @unittest.skipUnless(os.getenv("BENCHMARK"),"optional policy comparison")
    def test_loss(self):
        totals = [0,0]
        for seed in range(20):
            self.reset()
            releases, inv, ads = scenario(seed)
            for p, vs in releases.items():
                for v in vs:
                    self.release(v,p)
            for a in ads:
                self.publish(a)
            for d, packages in inv.items():
                self.call(f"/deployments/{d}/scans",dict(day=0,packages=[
                    pkg(v,p) for p,v in packages.items()]),"scan")
            slots = seed%5+1
            reference = baseline(inv,releases,ads,slots)
            for u in self.check_plan(0,slots,inv,releases,{d:[0] for d in inv},ads):
                inv[u["deployment_id"]][u["package"]] = u["version"]
            for j, outcome in enumerate((inv,reference)):
                totals[j] += risk(rows(outcome,ads,0),ads,{"d":3,"d1":3})
        print("20 one-day losses, candidate and starting policy",totals)
        self.assertLessEqual(*totals)

    def test_races(self):
        def race(fn):
            gate = threading.Barrier(50,timeout=15)
            def worker(i):
                gate.wait()
                return fn(i)
            with concurrent.futures.ThreadPoolExecutor(50) as pool:
                return list(pool.map(worker,range(50)))
        results = race(lambda i: self.call(R,dict(pkg(),day=0),"feed",201,key="race"))
        for r in results:
            self.equal(r,dict(release=dict(pkg(),day=0)))
        self.call(R,dict(pkg(),day=1),"feed",409,"already_released")
        self.release(W)
        self.publish(adv())
        results = race(lambda i: self.call(SCAN,dict(day=0,packages=[pkg(V if i%2 else W)]),
                                            "scan",(200,409),"idempotency_key_reuse","one"))
        current = self.call(D)
        winner = current["deployment"]["packages"][0]["version"]
        self.assertEqual(results.count(current),25)
        for i, r in enumerate(results):
            self.assertEqual("deployment" in r,(V if i%2 else W)==winner)
        self.state(0,rows({"d":{"lib":winner}},[adv()],0),[adv()])
        results = race(lambda i:self.call(P,dict(day=0,slots=i),"ops",(201,409),"already_planned"))
        self.assertEqual(sum("plan" in x for x in results),1)
        race(lambda i:self.release(p=f"p{i}"))
        for start in (0,25):
            packages = [pkg(p=f"p{i}") for i in range(start,start+25)]
            self.call(SCAN,dict(day=0,packages=packages),"scan")
            self.equal(self.call(D)["deployment"]["packages"],sorted(packages,key=lambda x:x["package"]))
        self.state(0)

    @unittest.skipUnless(os.getenv("SCALE"),"full volume opt-in")
    def test_volume(self):
        f = fleet(300,20)
        for d in f["deployments"]:
            d.update(criticality=5,windows=list(range(7)))
        self.reset(f)
        for i in range(100):
            for j in range(30):
                self.release(f"0.0.{j}",f"p{i}")
        for i in range(600):
            self.publish(adv(str(i),100,p="p0",ranges=[dict(introduced=None,fixed="0.0.1")]))
            self.call(f"/advisories/{i}/exploited",dict(day=0),"feed")
        packages = [pkg("0.0.0",f"p{i}") for i in range(30)]
        inv = {}
        for d in f["deployments"]:
            ident = d["deployment_id"]
            inv[ident] = {p["package"]:p["version"] for p in packages}
            self.call(f"/deployments/{ident}/scans",dict(day=0,packages=packages),"scan")
        for day in range(179):
            self.equal(self.call(P,dict(day=day,slots=0),status=201),
                       dict(plan=dict(day=day,slots=0,upgrades=[])))
        self.check_plan(179,1000,inv,{p["package"]:[f"0.0.{j}" for j in range(30)]
                        for p in packages},{d:list(range(7)) for d in inv},
                        [adv(p="p0",ranges=[dict(introduced=None,fixed="0.0.1")])])
        expected = dict(day=179,open_exposures=180000,overdue=180000,
                        exploited_open=180000,risk=4500000000)
        self.equal(self.call(S),expected)
        doc = self.call(EXPORT,token=None)
        self.reset()
        self.call(IMPORT,json.dumps(doc).encode(),None,204)
        self.equal(self.call(S),expected)
        self.call(P,dict(day=179,slots=0),"ops",409,"already_planned")


if __name__ == "__main__":
    unittest.main(verbosity=2)
