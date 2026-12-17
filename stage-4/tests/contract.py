"""Shared black-box HTTP plumbing for the Stage 4 suites.

Targets a live service over HTTP only (BASE_URL or --base-url). No production imports.
Every successful state change is also recorded in the independent reference model
(oracle.Model), so each test can compare what the service shows with what the
specification requires.
"""
import concurrent.futures as futures
import itertools
import json
import os
import sys
import threading
import time
import unittest
import uuid
from urllib.parse import urlencode

import httpx

from oracle import Model, sla

MISSING = object()
VALID = "validation_failed"
ONE, TWO, THREE = "1.0.0", "2.0.0", "3.0.0"
ECOSYSTEMS = ("plain", "wren", "heron", "crane")
ERRORS = {401: "unauthenticated", 403: "forbidden", 404: "not_found", 422: VALID}
ADVISORY_FIELDS = {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
                   "published_day", "exploited_day", "amended_day", "withdrawn_day"}
EXPOSURE_FIELDS = {"deployment_id", "advisory_id", "ecosystem", "package", "version",
                   "opened_day", "fix_by", "exploited", "overdue", "via", "accepted_until"}
TIMINGS = []            # (path, status, seconds) of every request, for telemetry
RUN = uuid.uuid4().hex[:8]
_keys = itertools.count()
_lock = threading.Lock()


def take_base_url(argv):
    """Accept `--base-url URL` or `--base-url=URL` on the command line (sets BASE_URL)."""
    out = []
    it = iter(argv)
    for arg in it:
        if arg == "--base-url":
            os.environ["BASE_URL"] = next(it)
        elif arg.startswith("--base-url="):
            os.environ["BASE_URL"] = arg.split("=", 1)[1]
        else:
            out.append(arg)
    return out


def base_url():
    return os.getenv("BASE_URL", "").rstrip("/")


def main():
    sys.argv[:] = take_base_url(sys.argv)
    try:
        unittest.main(verbosity=2)
    finally:
        report()


def report():
    if TIMINGS:
        slow = max(TIMINGS, key=lambda t: t[2])
        print(f"\n[timing] {len(TIMINGS)} requests, slowest {slow[0]} {slow[1]} "
              f"{slow[2] * 1000:.1f}ms")


def fleet(n=3, teams=("red", "blue"), windows=None):
    """Deployments d1..dn; odd ones belong to red, even ones to blue; criticality 2."""
    return dict(teams=[dict(team_id=t, token=t) for t in teams],
                deployments=[dict(deployment_id=f"d{i}", team_id=teams[(i + 1) % len(teams)],
                                  criticality=2,
                                  windows=list(range(7)) if windows is None else list(windows))
                             for i in range(1, n + 1)],
                ops_token="ops", feed_token="feed", scanner_token="scan")


def pkg(name, version=ONE, eco="plain"):
    return dict(ecosystem=eco, package=name, version=version)


def span(lo=None, hi=None):
    return dict(introduced=lo, fixed=hi)


def req(name, lo=None, hi=None):
    return dict(package=name, range=span(lo, hi))


def exact(got, want, note=""):
    """JSON equality including bool vs int; object key order is immaterial."""
    if json.dumps(got, sort_keys=True) != json.dumps(want, sort_keys=True):
        raise AssertionError(f"{note}\n got: {got!r}\nwant: {want!r}")


def query(**params):
    params = {k: v for k, v in params.items() if v is not None}
    return "?" + urlencode(params) if params else ""


def race(fn, n):
    """Run fn(0..n-1) simultaneously, released by one barrier."""
    gate = threading.Barrier(n, timeout=20)

    def start(i):
        gate.wait()
        return fn(i)
    with futures.ThreadPoolExecutor(n) as pool:
        return list(pool.map(start, range(n)))


class API(unittest.TestCase):
    """One disposable service; every test starts from POST /_test/reset."""

    def setUp(self):
        self.base = base_url()
        if not self.base:
            self.fail("Set BASE_URL (or pass --base-url) to a disposable Stage 4 service")
        self.client = self.open_client(self.base)
        self.addCleanup(self.client.close)
        self.reset()

    @staticmethod
    def open_client(url):
        return httpx.Client(base_url=url, trust_env=False,
                            limits=httpx.Limits(max_connections=64,
                                                max_keepalive_connections=64))

    # ---- transport ------------------------------------------------------------------
    def send(self, path, body=MISSING, role="ops", key=MISSING, client=None, raw=None,
             headers=None):
        """One request; returns (status, json or None, seconds)."""
        hdrs = dict(headers or {})
        if role is not None:
            hdrs["Authorization"] = "Bearer " + role
        post = body is not MISSING or raw is not None
        if post and not path.startswith("/_test/") and key is not None:
            hdrs["Idempotency-Key"] = f"{RUN}-{next(_keys)}" if key is MISSING else key
        budget = 10 if path in ("/_test/reset", "/_test/import") else 1
        kwargs = {}
        if post:
            hdrs["Content-Type"] = "application/json"
            kwargs["content"] = raw if raw is not None else json.dumps(body).encode()
        start = time.perf_counter()
        r = (client or self.client).request("POST" if post else "GET", path, headers=hdrs,
                                            timeout=budget, **kwargs)
        elapsed = time.perf_counter() - start
        with _lock:
            TIMINGS.append((path.split("?")[0], r.status_code, elapsed))
        if elapsed > 0.4 or path in ("/plans", "/_test/import", "/_test/export"):
            print(f"[timing] {path[:80]} {r.status_code} {elapsed * 1000:.1f}ms")
        value = None if r.status_code == 204 or not r.content else r.json()
        return r.status_code, value, elapsed

    def call(self, path, body=MISSING, role="ops", status=200, error=None, key=MISSING,
             client=None, raw=None, headers=None):
        code, value, elapsed = self.send(path, body, role, key, client, raw, headers)
        budget = 10 if path in ("/_test/reset", "/_test/import") else 1
        self.assertLessEqual(elapsed, budget, f"{path} exceeded the {budget}s spec budget")
        self.assertEqual(code, status, (path, body if body is not MISSING else None, value))
        if status == 204:
            self.assertIsNone(value)
            return None
        if status >= 400:
            message = value["error"]["message"]
            self.assertIsInstance(message, str)
            exact(value, {"error": {"code": error or ERRORS[status], "message": message}},
                  path)
        return value

    # ---- state changes, mirrored into the model ---------------------------------------
    def reset(self, config=None, client=None):
        self.config = config or fleet()
        self.call("/_test/reset", self.config, None, 204, client=client)
        self.m = Model(self.config)
        self.records = {}
        self.scanner = self.config.get("scanner_token", "scan")
        self.ticks = itertools.count(1)

    def day(self):
        return self.m.high

    def release(self, name, version=ONE, eco="plain", day=None, requires=MISSING, **kw):
        day = self.day() if day is None else day
        body = dict(ecosystem=eco, package=name, version=version, day=day)
        if requires is not MISSING:
            body["requires"] = requires
        status = kw.pop("status", 201)
        result = self.call("/releases", body, "feed", status, **kw)
        if status == 201:
            exact(result, {"release": dict(body, requires=body.get("requires", []))})
            self.m.record("release", day, eco=eco, pkg=name, version=version,
                          requires=body.get("requires", []))
        return result

    def tick(self, day):
        """Raise the highest accepted day with a request that changes no exposure."""
        self.release("tick", f"{day}.{next(self.ticks)}.0", day=day)

    def adv(self, aid, name, ranges=None, severity=90, eco="plain", day=None, likelihood=100,
            **kw):
        day = self.day() if day is None else day
        ranges = ranges if ranges is not None else [span(None, TWO)]
        body = dict(advisory_id=aid, ecosystem=eco, package=name, ranges=ranges,
                    severity=severity, likelihood=likelihood, day=day)
        status = kw.pop("status", 201)
        result = self.call("/advisories", body, "feed", status, **kw)
        if status == 201:
            record = dict(body, published_day=day, exploited_day=None, amended_day=None,
                          withdrawn_day=None)
            del record["day"]
            exact(result, {"advisory": record})
            self.records[aid] = record
            self.m.record("advisory", day, aid=aid, eco=eco, pkg=name, ranges=ranges,
                          severity=severity)
            self.advisory(aid)
        return result

    def advisory(self, aid):
        """GET the advisory and compare it with the expected current record."""
        got = self.call(f"/advisories/{aid}")
        self.assertEqual(set(got["advisory"]), ADVISORY_FIELDS)
        exact(got, {"advisory": self.records[aid]}, f"advisory {aid}")
        return got

    def amend(self, aid, day=None, ranges=MISSING, severity=MISSING, status=200, error=None,
              key=MISSING, role="feed", extra=None):
        day = self.day() if day is None else day
        body = dict(day=day)
        if ranges is not MISSING:
            body["ranges"] = ranges
        if severity is not MISSING:
            body["severity"] = severity
        body.update(extra or {})
        result = self.call(f"/advisories/{aid}/amendments", body, role, status, error, key)
        if status == 200:
            record = self.records[aid]
            if ranges is not MISSING:
                record["ranges"] = ranges
            if severity is not MISSING:
                record["severity"] = severity
            record["amended_day"] = day
            exact(result, {"advisory": record}, "amendment response")
            self.m.record("amend", day, aid=aid,
                          ranges=None if ranges is MISSING else ranges,
                          severity=None if severity is MISSING else severity)
            self.advisory(aid)
        return result

    def withdraw(self, aid, day=None, status=200, error=None, key=MISSING, role="feed",
                 body=None):
        day = self.day() if day is None else day
        result = self.call(f"/advisories/{aid}/withdrawal", body or dict(day=day), role,
                           status, error, key)
        if status == 200:
            self.records[aid]["withdrawn_day"] = day
            exact(result, {"advisory": self.records[aid]}, "withdrawal response")
            self.m.record("withdraw", day, aid=aid)
            self.advisory(aid)
        return result

    def flag(self, aid, day=None, since=MISSING, status=200, error=None, key=MISSING,
             role="feed"):
        day = self.day() if day is None else day
        body = dict(day=day)
        if since is not MISSING:
            body["since"] = since
        result = self.call(f"/advisories/{aid}/exploited", body, role, status, error, key)
        if status == 200:
            when = day if since is MISSING else since
            self.records[aid]["exploited_day"] = when
            exact(result, {"advisory": self.records[aid]}, "flag response")
            self.m.record("flag", day, aid=aid, since=when)
            self.advisory(aid)
        return result

    def scan(self, dep, packages, day=None, status=200, error=None, key=MISSING):
        day = self.day() if day is None else day
        body = dict(day=day, packages=packages)
        result = self.call(f"/deployments/{dep}/scans", body, self.scanner, status, error, key)
        if status == 200:
            self.m.record("scan", day, dep=dep,
                          packages={(p.get("ecosystem", "plain"), p["package"]): p["version"]
                                    for p in packages})
            want = {"deployment": self.m.deployment(dep)}
            exact(result, want, "scan response is the deployment record")
            exact(self.call(f"/deployments/{dep}"), want, "deployment after scan")
        return result

    def change(self, dep, day=None, criticality=None, windows=None, status=200, error=None):
        day = self.day() if day is None else day
        body = {k: v for k, v in dict(day=day, criticality=criticality,
                                       windows=windows).items() if v is not None}
        result = self.call(f"/deployments/{dep}/changes", body, "ops", status, error)
        if status == 200:
            self.m.record("change", day, dep=dep, criticality=criticality, windows=windows)
            exact(result, {"deployment": self.m.deployment(dep)})
        return result

    def accept(self, dep, aid, until, day=None, role="ops", status=201, error=None,
               key=MISSING, extra=None):
        day = self.day() if day is None else day
        body = dict(deployment_id=dep, advisory_id=aid, until=until, day=day)
        body.update(extra or {})
        result = self.call("/acceptances", body, role, status, error, key)
        if status == 201:
            exact(result, {"acceptance": dict(deployment_id=dep, advisory_id=aid, until=until,
                                              **{"from": day})})
            self.m.record("accept", day, dep=dep, aid=aid, until=until)
        return result

    def freeze(self, dep, start, until, day=None, role="ops"):
        day = self.day() if day is None else day
        body = {"deployment_id": dep, "from": start, "until": until, "day": day}
        exact(self.call("/freezes", body, role, 201), {"freeze": body})
        self.m.record("freeze", day, dep=dep, until=until, **{"from": start})

    def yank(self, name, version, eco="plain", day=None):
        day = self.day() if day is None else day
        body = dict(ecosystem=eco, package=name, version=version, day=day)
        self.call("/yanks", body, "feed", 200)
        self.m.record("yank", day, eco=eco, pkg=name, version=version)

    def plan(self, day, slots, key=MISSING, legal=True):
        result = self.call("/plans", dict(day=day, slots=slots), "ops", 201, key=key)
        moves = result["plan"]["upgrades"]
        self.assertIsInstance(moves, list)
        exact(result, {"plan": dict(day=day, slots=slots, upgrades=moves)})
        for m in moves:
            self.assertEqual(set(m), {"deployment_id", "ecosystem", "package", "version"})
            self.assertTrue(all(type(v) is str for v in m.values()), m)
        if legal:
            exact(self.m.violations(day, slots, moves), [], f"plan {day} {slots} {moves}")
        self.m.record("plan", day, slots=slots, upgrades=moves)
        return moves

    # ---- reads --------------------------------------------------------------------------
    def exposures(self, q="", role="ops", more=False):
        value = self.call("/exposures" + q, role=role)
        rows = value["exposures"]
        self.assertIsInstance(rows, list)
        exact(value, dict(exposures=rows, has_more=more), q)
        for r in rows:
            self.assertEqual(set(r), EXPOSURE_FIELDS, r)
        return rows

    def summary(self, q=""):
        value = self.call("/summary" + q)
        self.assertEqual(set(value), {"day", "open_exposures", "overdue", "exploited_open",
                                      "risk"})
        return value

    def agree(self, as_of=None, known=None, team=None):
        """The service's exposures and summary equal the reference model's."""
        q = query(as_of=as_of, known=known, limit=500)
        want = self.m.rows(as_of, known, team=team)
        exact(self.exposures(q, role=team or "ops", more=len(want) > 500), want[:500],
              f"exposures as_of={as_of} known={known} team={team}")
        if team is None:
            exact(self.summary(query(as_of=as_of, known=known)), self.m.summary(as_of, known),
                  f"summary as_of={as_of} known={known}")

    def agree_everywhere(self, knowns=True):
        high = self.day()
        self.agree()
        for as_of in range(high + 1):
            self.agree(as_of)
            if knowns:
                for known in sorted({as_of, (as_of + high) // 2, high}):
                    self.agree(as_of, known)

    def export(self):
        return self.call("/_test/export", role=None)

    def restore(self, doc):
        self.call("/_test/import", doc, None, 204)


def row(dep, aid, name, opened, severity=90, version=ONE, eco="plain", via=None,
        exploited=False, overdue=False, accepted_until=None):
    return dict(deployment_id=dep, advisory_id=aid, ecosystem=eco, package=name,
                version=version, opened_day=opened, fix_by=opened + sla(severity),
                exploited=exploited, overdue=overdue, via=[name] if via is None else via,
                accepted_until=accepted_until)
