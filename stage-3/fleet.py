"""Materialized fleet state rebuilt from the durable request journal."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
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
    scans: list = field(default_factory=list)
    changes: list = field(default_factory=list)

    def view(self, day=None):
        settings, scanned, packages = self.settings, self.last_scan_day, self.packages
        if day is not None:
            scanned, packages, _ = self.inventory(day)
            settings = self.changes[bisect_right(self.changes, day, key=lambda row: row[0]) - 1][1]
        return {**settings, "last_scan_day": scanned,
                "packages": [{"ecosystem": kind, "package": package, "version": version}
                             for (kind, package), version in sorted(packages.items())]}

    def inventory(self, day):
        index = bisect_right(self.scans, day, key=lambda row: row[0])
        return self.scans[index - 1] if index else (None, {}, {})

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

    def values(self):
        return self.open, self.overdue, self.exploited, self.risk

    def boundary(self, day):
        """Close the current day and materialize deadline changes in any gap."""
        if day <= self.day:
            return ()
        rows = [(self.day, self.values())]
        stack = [0]
        pending = []
        while stack:
            index = stack.pop()
            if index < len(self.days) and (due := self.days[index]) + 1 < day:
                pending.append(due)
                stack.extend((2 * index + 1, 2 * index + 2))
        for due in sorted(pending):
            count, weight = self.pending[due]
            if count or weight:
                opened, overdue, exploited, risk = rows[-1][1]
                rows.append((due + 1, (opened, overdue + count, exploited, risk + 4 * weight)))
        return rows


@lru_cache(maxsize=1024)
def opened_cohort(coverage, day):
    return {aid: (day, day + interval) for aid, interval in coverage}


class Fleet:
    def __init__(self, initial):
        self.day = 0
        self.deployments = {}
        self.advisories = {}
        self.by_package = defaultdict(dict)
        self.releases = {}
        self.requirements = defaultdict(dict)
        self.history_floor = 0
        self.summary_history = []
        self.attribution = lru_cache(maxsize=2048)(self.build_attribution)
        self.plan_models = {}
        self.catalog = None
        self.yanked = defaultdict(set)
        self.planned = set()
        self.tokens = {}
        self.active_tokens = {}
        self.used_tokens = set()
        self.coverage = defaultdict(dict)
        self.coverage_sets = defaultdict(dict)
        self.exposure_cohorts = {}
        self.scan_transitions = {}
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
            for dep in self.deployments.values():
                dep.changes.append((0, dep.settings))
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
        boundary = self.totals.boundary(day)
        if inventory is dep.packages:
            opened, deltas = dep.open, ()
        else:
            key = id(dep.packages) if dep.packages else 0, id(dep.open) if dep.open else 0, id(inventory), day
            cached = self.scan_transitions.get(key)
            if cached is None:
                opened, deltas = self.scan_transition(dep, inventory, day)
                # Original maps stay alive while their identities are cached.
                cached = dep.packages, dep.open, inventory, opened, deltas
                if len(self.scan_transitions) >= 128:
                    self.scan_transitions.pop(next(iter(self.scan_transitions)))
                self.scan_transitions[key] = cached
            _, _, _, opened, deltas = cached
        criticality = dep.settings["criticality"]
        for due, (count, exploited, weight) in deltas:
            self.totals.adjust(due, count, exploited, criticality * weight)
        dep.open = opened
        dep.patch_targets = {name: target for name, target in dep.patch_targets.items()
                             if dep.packages.get(name) == inventory.get(name) and name in opened}
        dep.packages = inventory
        dep.last_scan_day = day
        snapshot = (day, inventory, opened)
        if dep.scans and dep.scans[-1][0] == day:
            dep.scans[-1] = snapshot
        else:
            dep.scans.append(snapshot)
        self.patch_rank = None
        self.advance(day, boundary)
        return dep

    def scan_transition(self, dep, inventory, day):
        deltas = {}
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
            if coverage and not previous:
                exposures = opened_cohort(coverage, day)
                self.cohort_delta(deltas, exposures, 1)
                opened[name] = exposures
                continue
            if not coverage:
                if previous:
                    self.cohort_delta(deltas, previous, -1)
                continue
            exposures = {}
            for aid, interval in coverage:
                dates = previous.get(aid) if previous else None
                if dates is None:
                    dates = day, day + interval
                    self.scan_delta(deltas, aid, dates[1], 1)
                exposures[aid] = dates
            if exposures:
                opened[name] = exposures
            if previous:
                for aid, (_, due) in previous.items():
                    if aid not in exposures:
                        self.scan_delta(deltas, aid, due, -1)
        for name, previous in dep.open.items():
            if name not in inventory:
                self.cohort_delta(deltas, previous, -1)
        return opened, tuple(deltas.items())

    def exposure_delta(self, aid, due, criticality, count):
        advisory = self.advisories[aid]
        flagged = advisory.view["exploited_day"] is not None
        self.totals.adjust(due, count, count if flagged else 0,
                           criticality * advisory.weight * count)

    def scan_delta(self, deltas, aid, due, sign):
        advisory = self.advisories[aid]
        bucket = deltas.setdefault(due, [0, 0, 0])
        bucket[0] += sign
        if advisory.view["exploited_day"] is not None:
            bucket[1] += sign
        bucket[2] += sign * advisory.weight

    def cohort_delta(self, deltas, exposures, sign):
        """Account for a shared exposure cohort once per deadline bucket."""
        key = id(exposures)
        cached = self.exposure_cohorts.get(key)
        if cached is None:
            buckets = {}
            for aid, (_, due) in exposures.items():
                self.scan_delta(buckets, aid, due, 1)
            # The retained immutable map keeps its identity unique until eviction.
            cached = exposures, tuple(buckets.items())
            if len(self.exposure_cohorts) >= 1024:
                self.exposure_cohorts.pop(next(iter(self.exposure_cohorts)))
            self.exposure_cohorts[key] = cached
        for due, (count, exploited, weight) in cached[1]:
            bucket = deltas.setdefault(due, [0, 0, 0])
            bucket[0] += sign * count
            bucket[1] += sign * exploited
            bucket[2] += sign * weight

    def advance(self, day, boundary):
        self.summary_history.extend(boundary)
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
        self.scan_transitions.clear()
        day = body["day"]
        dates = day, day + advisory.interval
        for dep in self.deployments.values():
            version = dep.packages.get(package)
            if version is not None and advisory.covers(order(package[0], version)):
                if dep.scans and dep.open is dep.scans[-1][2]:
                    dep.open = dep.open.copy()
                dep.open[package] = {**dep.open.get(package, {}), ident: dates}
                self.exposure_delta(ident, dates[1], dep.settings["criticality"], 1)
        return advisory.view

    def write(self, action, ident, body, saved_plan=None, caller=None):
        day = body["day"]
        if day < self.day:
            conflict("stale_time", "Day precedes the latest accepted day")
        boundary = self.totals.boundary(day) if action != "scan" else ()
        if action == "freeze":
            self.deployment(body["deployment_id"], caller).freeze(body["from"], body["until"])
            status, answer = 201, {"freeze": body}
        else:
            status, answer = getattr(self, f"write_{action}")(ident, body, saved_plan)
        if action in ("release", "publish", "exploit", "change", "yank"):
            self.patch_rank = None
        if action in ("release", "publish", "yank"):
            self.patch_choices.pop(package_key(body), None)
        if action in ("release", "yank"):
            self.plan_models.clear()
            self.catalog = None
        if action == "exploit":
            self.patch_choices.pop(package_key(self.advisories[ident].view), None)
        if action != "scan":
            self.advance(day, boundary)
        return status, answer

    def write_release(self, ident, body, saved_plan):
        package = package_key(body)
        versions = self.releases.setdefault(package, {})
        version = body["version"]
        number = order(package[0], version)
        if number in versions:
            conflict("already_released", "Version is already released")
        versions[number] = version
        needs = body.get("requires", [])
        if needs:
            self.requirements[package][number] = tuple(sorted(
                ((package[0], item["package"]),
                 order(package[0], item["range"]["introduced"])
                 if item["range"]["introduced"] is not None else LOWEST,
                 order(package[0], item["range"]["fixed"])
                 if item["range"]["fixed"] is not None else HIGHEST)
                for item in needs))
        return 201, {"release": dict(body, ecosystem=package[0], requires=needs)}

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
        self.exposure_cohorts.clear()
        self.scan_transitions.clear()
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
        day = body["day"]
        if dep.changes[-1][0] == day:
            dep.changes[-1] = day, dep.settings
        else:
            dep.changes.append((day, dep.settings))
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

    def build_attribution(self, inventory):
        packages = dict(inventory)
        edges = {key: tuple(target for target, _, _ in self.requirements.get(key, {}).get(
            order(key[0], version), ()) if target in packages) for key, version in inventory}
        required = {target for targets in edges.values() for target in targets}
        via = {key: [] for key in packages}
        for root in sorted(packages.keys() - required):
            stack, seen = [root], set()
            while stack:
                key = stack.pop()
                if key not in seen:
                    seen.add(key)
                    via[key].append(root[1])
                    stack.extend(edges[key])
        return via

    def historical_open(self, inventory, recorded, day):
        for package, version in inventory.items():
            for aid, interval in self.covering(package, version):
                published = self.advisories[aid].view["published_day"]
                if published <= day:
                    yield aid, package, recorded.get(package, {}).get(
                        aid, (published, published + interval))

    def exposures(self, caller, deployment_id, limit, after, ecosystem, as_of=None):
        if deployment_id is None:
            start = bisect_right(self.deployment_ids, after[0])
            if start and self.deployment_ids[start - 1] == after[0]:
                start -= 1
            deployment_ids = self.deployment_ids[start:]
        else:
            self.deployment(deployment_id, caller)
            deployment_ids = [deployment_id]
        rows = []
        day = self.day if as_of is None else as_of
        for ident in deployment_ids:
            dep = self.deployments[ident]
            if ident < after[0] or (caller[0] == "team" and dep.settings["team_id"] != caller[1]):
                continue
            if day == self.day:
                inventory = dep.packages
                items = ((aid, package, dates) for package, held in dep.open.items()
                         for aid, dates in held.items())
            else:
                _, inventory, recorded = dep.inventory(day)
                items = self.historical_open(inventory, recorded, day)
            entries = sorted((aid, package, dates) for aid, package, dates in items
                             if (ecosystem is None or package[0] == ecosystem)
                             if ident != after[0] or aid > after[1])
            if not entries:
                continue
            via = self.attribution(tuple(sorted(inventory.items())))
            for aid, package, (opened, due) in entries:
                if len(rows) == limit:
                    return {"exposures": rows, "has_more": True}
                exploited = self.advisories[aid].view["exploited_day"]
                rows.append({"deployment_id": ident, "advisory_id": aid, "package": package[1],
                             "ecosystem": package[0],
                             "version": inventory[package], "opened_day": opened,
                             "fix_by": due, "overdue": day > due, "via": via[package],
                             "exploited": exploited is not None and exploited <= day})
        return {"exposures": rows, "has_more": False}

    def summary(self, as_of=None):
        day = self.day if as_of is None else as_of
        if day == self.day:
            values = self.totals.values()
        else:
            index = bisect_right(self.summary_history, day, key=lambda row: row[0])
            values = self.summary_history[index - 1][1]
        opened, overdue, exploited, risk = values
        return {"day": day, "open_exposures": opened, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}
