"""Materialized fleet state rebuilt from the durable request journal."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from heapq import heappop, heappush

import planner
from validation import conflict, missing, package_key
from versions import HIGHEST, LOWEST, order


def deadline(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def merged_ranges(kind, ranges):
    intervals = sorted((LOWEST if r["introduced"] is None else order(kind, r["introduced"]),
                        HIGHEST if r["fixed"] is None else order(kind, r["fixed"]))
                       for r in ranges)
    merged = []
    for start, end in intervals:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return tuple(merged)


@dataclass(slots=True)
class Advisory:
    view: dict
    ranges: tuple
    interval: int

    @classmethod
    def publish(cls, body):
        view = {key: value for key, value in body.items() if key != "day"}
        view["ecosystem"] = package_key(body)[0]
        view.update(published_day=body["day"], exploited_day=None)
        return cls(view, merged_ranges(view["ecosystem"], view["ranges"]),
                   deadline(view["severity"]))

    def covers(self, version):
        index = bisect_right(self.ranges, (version, HIGHEST)) - 1
        return index >= 0 and version < self.ranges[index][1]

    @property
    def weight(self):
        # All accepted exploitation flags take effect by the current accepted day.
        return self.view["severity"] * (10 if self.view["exploited_day"] is not None else 1)


@dataclass(slots=True)
class Deployment:
    settings: dict
    packages: dict = field(default_factory=dict)
    last_scan_day: int | None = None
    # advisory id -> (opened day, fix-by day), for each package in inventory
    open: dict = field(default_factory=dict)
    patch_targets: dict = field(default_factory=dict)
    freezes: list = field(default_factory=list)

    def view(self):
        return {**self.settings, "last_scan_day": self.last_scan_day,
                "packages": [{"ecosystem": kind, "package": package, "version": version}
                             for (kind, package), version in sorted(self.packages.items())]}

    def frozen(self, day):
        index = bisect_right(self.freezes, (day, float("inf"))) - 1
        return index >= 0 and day <= self.freezes[index][1]

    def freeze(self, start, end):
        first = bisect_left(self.freezes, (start,))
        if first and self.freezes[first - 1][1] >= start - 1:
            first -= 1
            start = self.freezes[first][0]
        stop = bisect_right(self.freezes, (end + 1, float("inf")), lo=first)
        if stop > first:
            end = max(end, self.freezes[stop - 1][1])
        self.freezes[first:stop] = [(start, end)]


class ExposureTotals:
    """Maintain risk and count deltas by the first overdue day."""

    def __init__(self):
        self.day = self.open = self.exploited = self.overdue = self.risk = 0
        self.pending = {}
        self.days = []

    def adjust(self, due, count, exploited, weight):
        self.open += count
        self.exploited += exploited
        self.risk += weight
        if due < self.day:
            self.overdue += count
            self.risk += 4 * weight
        else:
            if due not in self.pending:
                self.pending[due] = [0, 0]
                heappush(self.days, due)
            bucket = self.pending[due]
            bucket[0] += count
            bucket[1] += weight

    def advance(self, day):
        self.day = day
        while self.days and self.days[0] < day:
            count, weight = self.pending.pop(heappop(self.days))
            self.overdue += count
            self.risk += 4 * weight


class Fleet:
    def __init__(self, initial):
        self.day = 0
        self.deployments = {}
        self.advisories = {}
        self.by_package = defaultdict(dict)
        self.releases = {}
        self.yanked = defaultdict(set)
        self.planned = set()
        self.tokens = {}
        self.active_tokens = {}
        self.used_tokens = set()
        self.coverage = defaultdict(dict)
        self.coverage_sets = defaultdict(dict)
        self.verified_inventory = None
        self.totals = ExposureTotals()
        self.patch_choices = {}
        self.patch_rank = None
        if initial is not None:
            for role in ("ops", "feed", "scanner"):
                self.assign_token((role, ""), initial[f"{role}_token"])
            for team in initial["teams"]:
                self.assign_token(("team", team["team_id"]), team["token"])
            self.deployments = {row["deployment_id"]: Deployment(row)
                                for row in initial["deployments"]}
        self.deployment_ids = sorted(self.deployments)

    def assign_token(self, caller, token):
        if caller in self.active_tokens:
            del self.tokens[self.active_tokens[caller]]
        self.active_tokens[caller] = token
        self.tokens[token] = caller
        self.used_tokens.add(token)

    def deployment(self, ident, caller):
        dep = self.deployments.get(ident)
        if dep is None or (caller[0] == "team" and dep.settings["team_id"] != caller[1]):
            missing()
        return dep

    def covering(self, package, version):
        number = order(package[0], version)
        cached = self.coverage[package]
        if number not in cached:
            coverage = tuple((aid, adv.interval)
                             for aid, adv in self.by_package[package].items()
                             if adv.covers(number))
            cached[number] = self.coverage_sets[package].setdefault(coverage, coverage)
        return cached[number]

    def scan(self, ident, inventory, day):
        if day < self.day:
            conflict("stale_time", "Day precedes the latest accepted day")
        dep = self.deployments[ident]
        # Journal replay shares an immutable inventory across deployments.
        # Version existence stays true for the lifetime of this fleet.
        if inventory is not self.verified_inventory:
            for name, version in inventory.items():
                if order(name[0], version) not in self.releases.get(name, ()):
                    conflict("unknown_release", "Scanned package version is not released")
            self.verified_inventory = inventory
        criticality = dep.settings["criticality"]
        opened = {}
        for name, version in inventory.items():
            installed = dep.packages.get(name)
            previous = dep.open.get(name)
            if installed == version:
                if previous:
                    opened[name] = previous
                continue
            coverage = self.covering(name, version)
            if installed is not None and coverage is self.covering(name, installed):
                if previous:
                    opened[name] = previous
                continue
            exposures = {}
            for aid, interval in coverage:
                dates = previous.get(aid) if previous else None
                if dates is None:
                    dates = day, day + interval
                    self.exposure_delta(aid, dates[1], criticality, 1)
                exposures[aid] = dates
            if exposures:
                opened[name] = exposures
            if previous:
                for aid, (_, due) in previous.items():
                    if aid not in exposures:
                        self.exposure_delta(aid, due, criticality, -1)
        for name, previous in dep.open.items():
            if name not in inventory:
                for aid, (_, due) in previous.items():
                    self.exposure_delta(aid, due, criticality, -1)
        dep.open = opened
        dep.patch_targets = {name: target for name, target in dep.patch_targets.items()
                             if dep.packages.get(name) == inventory.get(name) and name in opened}
        dep.packages = inventory
        dep.last_scan_day = day
        self.patch_rank = None
        self.advance(day)
        return dep

    def exposure_delta(self, aid, due, criticality, count):
        advisory = self.advisories[aid]
        flagged = advisory.view["exploited_day"] is not None
        self.totals.adjust(due, count, count if flagged else 0,
                           criticality * advisory.weight * count)

    def advance(self, day):
        self.day = day
        self.totals.advance(day)

    def publish(self, body):
        ident = body["advisory_id"]
        if ident in self.advisories:
            conflict("already_exists", "Advisory already exists")
        advisory = Advisory.publish(body)
        self.advisories[ident] = advisory
        package = package_key(body)
        self.by_package[package][ident] = advisory
        self.coverage.pop(package, None)
        self.coverage_sets.pop(package, None)
        day = body["day"]
        dates = day, day + advisory.interval
        for dep in self.deployments.values():
            version = dep.packages.get(package)
            if version is not None and advisory.covers(order(package[0], version)):
                dep.open.setdefault(package, {})[ident] = dates
                self.exposure_delta(ident, dates[1], dep.settings["criticality"], 1)
        return advisory.view

    def write(self, action, ident, body, saved_plan=None, caller=None):
        day = body["day"]
        if day < self.day:
            conflict("stale_time", "Day precedes the latest accepted day")
        if action == "freeze":
            self.deployment(body["deployment_id"], caller).freeze(body["from"], body["until"])
            status, answer = 201, {"freeze": body}
        else:
            status, answer = getattr(self, f"write_{action}")(ident, body, saved_plan)
        if action in ("release", "publish", "exploit", "change", "yank"):
            self.patch_rank = None
        if action in ("release", "publish", "yank"):
            self.patch_choices.pop(package_key(body), None)
        if action == "exploit":
            self.patch_choices.pop(package_key(self.advisories[ident].view), None)
        self.advance(day)
        return status, answer

    def write_release(self, ident, body, saved_plan):
        package = package_key(body)
        versions = self.releases.setdefault(package, {})
        version = body["version"]
        number = order(package[0], version)
        if number in versions:
            conflict("already_released", "Version is already released")
        versions[number] = version
        return 201, {"release": dict(body, ecosystem=package[0])}

    def write_yank(self, ident, body, saved_plan):
        package = package_key(body)
        number = order(package[0], body["version"])
        released = self.releases.get(package, {}).get(number)
        if released is None:
            conflict("unknown_release", "Version is not released")
        if number in self.yanked[package]:
            conflict("already_yanked", "Version is already yanked")
        self.yanked[package].add(number)
        return 200, {"yank": dict(body, ecosystem=package[0], version=released)}

    def write_publish(self, ident, body, saved_plan):
        return 201, {"advisory": self.publish(body)}

    def write_exploit(self, ident, body, saved_plan):
        advisory = self.advisories[ident]
        if advisory.view["exploited_day"] is not None:
            conflict("already_exploited", "Advisory is already flagged exploited")
        package = package_key(advisory.view)
        for dep in self.deployments.values():
            dates = dep.open.get(package, {}).get(ident)
            if dates is not None:
                weight = 9 * advisory.view["severity"] * dep.settings["criticality"]
                self.totals.adjust(dates[1], 0, 1, weight)
        advisory.view = dict(advisory.view, exploited_day=body["day"])
        return 200, {"advisory": advisory.view}

    def write_scan(self, ident, body, saved_plan):
        inventory = {package_key(row): row["version"] for row in body["packages"]}
        dep = self.scan(ident, inventory, body["day"])
        return 200, {"deployment": dep.view()}

    def write_change(self, ident, body, saved_plan):
        dep = self.deployments[ident]
        delta = body.get("criticality", dep.settings["criticality"]) - dep.settings["criticality"]
        if delta:
            for held in dep.open.values():
                for aid, (_, due) in held.items():
                    self.totals.adjust(due, 0, 0, delta * self.advisories[aid].weight)
        dep.settings = {**dep.settings, **{k: v for k, v in body.items() if k != "day"}}
        return 200, {"deployment": dep.view()}

    def write_rotate(self, ident, body, saved_plan):
        if "role" in body:
            caller = body["role"], ""
            selector = "role"
        else:
            caller = "team", body["team_id"]
            selector = "team_id"
            if caller not in self.active_tokens:
                missing()
        token = body["token"]
        if token in self.used_tokens:
            conflict("token_taken", "Token has already been used")
        self.assign_token(caller, token)
        return 200, {"token": {selector: body[selector], "day": body["day"]}}

    def write_plan(self, ident, body, saved_plan):
        day, slots = body["day"], body["slots"]
        if day in self.planned:
            conflict("already_planned", "A plan exists for this day")
        upgrades = planner.upgrades(self, day, slots) if saved_plan is None else saved_plan
        self.planned.add(day)
        return 201, {"plan": {**body, "upgrades": upgrades}}

    def exposures(self, caller, deployment_id, limit, after, ecosystem):
        if deployment_id is None:
            start = bisect_right(self.deployment_ids, after[0])
            if start and self.deployment_ids[start - 1] == after[0]:
                start -= 1
            deployment_ids = self.deployment_ids[start:]
        else:
            self.deployment(deployment_id, caller)
            deployment_ids = [deployment_id]
        rows = []
        for ident in deployment_ids:
            dep = self.deployments[ident]
            if ident < after[0] or (caller[0] == "team" and dep.settings["team_id"] != caller[1]):
                continue
            entries = sorted((aid, package, dates) for package, held in dep.open.items()
                             if ecosystem is None or package[0] == ecosystem
                             for aid, dates in held.items()
                             if ident != after[0] or aid > after[1])
            for aid, package, (opened, due) in entries:
                if len(rows) == limit:
                    return {"exposures": rows, "has_more": True}
                rows.append({"deployment_id": ident, "advisory_id": aid, "package": package[1],
                             "ecosystem": package[0],
                             "version": dep.packages[package], "opened_day": opened,
                             "fix_by": due, "overdue": self.day > due,
                             "exploited": self.advisories[aid].view["exploited_day"] is not None})
        return {"exposures": rows, "has_more": False}

    def summary(self):
        totals = self.totals
        return {"day": self.day, "open_exposures": totals.open, "overdue": totals.overdue,
                "exploited_open": totals.exploited, "risk": totals.risk}
