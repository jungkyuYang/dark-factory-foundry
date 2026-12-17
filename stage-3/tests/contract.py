"""Public HTTP fixtures shared by the contract and Chromium suites."""
import itertools
import json
import os
import time
import unittest

import httpx

BASE = os.getenv("BASE_URL", "http://127.0.0.1:8080").rstrip("/")
OLD = os.getenv("STAGE1_URL", "").rstrip("/")
ECO = ("plain", "wren", "heron", "crane")
keys = itertools.count()
ERROR = {401: "unauthenticated", 403: "forbidden", 404: "not_found", 422: "validation_failed"}


def fleet(n=2, teams=2):
    return dict(teams=[dict(team_id=f"T{i}", token=f"team{i}") for i in range(teams)],
                deployments=[dict(deployment_id=f"D{i}", team_id=f"T{i % teams}",
                                  criticality=i % 5 + 1, windows=list(range(7))) for i in range(n)],
                feed_token="feed", scanner_token="scanner", ops_token="ops")


def pkg(e="plain", v="1.0.0", p="lib"):
    return dict(ecosystem=e, version=v, package=p)


def adv(a="A", e="plain", lo=None, hi="2.0.0", s=90, day=0, p="lib"):
    return dict(advisory_id=a, ecosystem=e, package=p, severity=s, likelihood=1000,
                day=day, ranges=[dict(introduced=lo, fixed=hi)])


def scan(i=0):
    return f"/deployments/D{i}/scans"


def same(actual, expected):
    # JSON type equality, including bool vs int. Object order is immaterial.
    if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise AssertionError(f"{actual!r} != {expected!r}")


class Service(unittest.TestCase):
    def setUp(self):
        self.client = httpx.Client(trust_env=False, limits=httpx.Limits(max_connections=55))
        self.addCleanup(self.client.close)
        self.reset()

    def call(self, path, body=None, token="ops", status=200, code=None, key="auto",
             url=BASE, raw=None, observe=False):
        headers = {} if token is None else {"Authorization": "Bearer " + token}
        if key == "auto":
            key = f"auto-{next(keys)}"
        if key is not None and not path.startswith("/_test/"):
            headers["Idempotency-Key"] = key
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        if data is not None:
            headers["Content-Type"] = "application/json"
        budget = 10 if path in ("/_test/reset", "/_test/import") else 1
        start = time.monotonic()
        r = self.client.request("GET" if data is None else "POST", url + path,
                                headers=headers, content=data, timeout=budget)
        self.assertLessEqual(time.monotonic() - start, budget, path)
        if path == "/health":
            self.assertEqual(r.status_code, 200)
            return
        value = r.json() if r.status_code != 204 else None
        if observe:
            return r.status_code, value
        self.assertEqual(r.status_code, status, (path, r.text[:400]))
        if status >= 400:
            message = value["error"]["message"]
            self.assertIsInstance(message, str)
            same(value, {"error": {"message": message, "code": code or ERROR[status]}})
        return value

    def reset(self, config=None, url=BASE):
        self.config = config or fleet()
        self.call("/_test/reset", self.config, None, 204, url=url)

    def release(self, item, day=0):
        body = dict(item, day=day)
        same(self.call("/releases", body, "feed", 201),
             {"release": {"ecosystem": "plain", **body}})

    def publish(self, body):
        record = {"ecosystem": "plain", **body, "exploited_day": None}
        record["published_day"] = record.pop("day")
        same(self.call("/advisories", body, "feed", 201), {"advisory": record})
        same(self.call("/advisories/" + body["advisory_id"]), {"advisory": record})

    def install(self, i, items, day=0):
        result = self.call(scan(i), dict(day=day, packages=items), "scanner")
        packages = sorted([{"ecosystem": "plain", **x} for x in items],
                          key=lambda x: (x["ecosystem"], x["package"]))
        same(result, {"deployment": dict(self.config["deployments"][i],
                                         last_scan_day=day, packages=packages)})
        same(self.call(f"/deployments/D{i}"), result)

    def plan(self, day, slots):
        result = self.call("/plans", dict(day=day, slots=slots), "ops", 201)
        rows = result["plan"]["upgrades"]
        self.assertIsInstance(rows, list)
        same(result, {"plan": dict(day=day, slots=slots, upgrades=rows)})
        for row in rows:
            self.assertEqual(set(row), {"deployment_id", "ecosystem", "package", "version"})
            self.assertTrue(all(isinstance(v, str) for v in row.values()))
        return rows

    def rows(self, query="", token="ops", more=False):
        value = self.call("/exposures" + query, token=token)
        rows = value["exposures"]
        self.assertIsInstance(rows, list)
        same(value, dict(exposures=rows, has_more=more))
        return rows

    def restore(self, doc):
        self.reset(fleet(1, 1))
        self.call("/_test/import", doc, None, 204)
