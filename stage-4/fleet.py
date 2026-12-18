"""Materialized fleet state rebuilt from the durable request journal (Stage 4)."""

from bisect import bisect_left, bisect_right, insort
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from operator import itemgetter

import planner
from validation import conflict, missing, package_key
from versions import HIGHEST, LOWEST, order

ITEM_DAY = itemgetter(0)
ITEM_CDAY = itemgetter(3)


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


def ranges_cover(ranges, version):
    index = bisect_right(ranges, (version, HIGHEST)) - 1
    return index >= 0 and version < ranges[index][1]


@dataclass(slots=True)
class Advisory:
    view: dict
    ranges: tuple
    interval: int
    published_day: int
    published_seq: int
    revisions: list
    range_events: list
    withdrawn_day: int | None = None
    withdrawn_seq: int | None = None
    exploited_day: int | None = None
    exploited_seq: int | None = None

    @classmethod
    def publish(cls, body, seq):
        view = {key: value for key, value in body.items() if key != "day"}
        kind = package_key(body)[0]
        view["ecosystem"] = kind
        day = body["day"]
        view.update(published_day=day, exploited_day=None, amended_day=None, withdrawn_day=None)
        merged = merged_ranges(kind, view["ranges"])
        sev = view["severity"]
        return cls(
            view=view,
            ranges=merged,
            interval=deadline(sev),
            published_day=day,
            published_seq=seq,
            revisions=[(day, seq, merged, sev)],
            range_events=[(day, seq, merged, {})],
        )

    def covers(self, version):
        return self.withdrawn_day is None and ranges_cover(self.ranges, version)

    def severity_on(self, day):
        if len(self.revisions) == 1:
            return self.revisions[0][3]
        idx = bisect_right(self.revisions, day, key=ITEM_DAY) - 1
        return self.revisions[idx][3]

    def is_exploited(self, day, seq_limit=None):
        return (self.exploited_day is not None
                and self.exploited_day <= day
                and (seq_limit is None or self.exploited_seq < seq_limit))

    @property
    def weight(self):
        return self.view["severity"] * (10 if self.exploited_day is not None else 1)


@dataclass(slots=True)
class Deployment:
    settings: dict
    packages: dict = field(default_factory=dict)
    last_scan_day: int | None = None
    # package -> {advisory_id: opened_day}
    open: dict = field(default_factory=dict)
    # [(advisory_id, package, opened_day, closed_day)] with closed_day > opened_day
    closed: list = field(default_factory=list)
    patch_targets: dict = field(default_factory=dict)
    freezes: list = field(default_factory=list)
    # sorted by (day, seq): [(day, seq, inventory)]
    scans: list = field(default_factory=list)
    # [(scan_day, scan_seq)] for scans that arrived with scan_day < fleet.day
    late_scans: list = field(default_factory=list)
    late_version: int = 0
    ran: set = field(default_factory=set)
    ecosystems: set = field(default_factory=set)
    changes: list = field(default_factory=list)
    # advisory_id -> [(from_day, until_day)]
    acceptances: dict = field(default_factory=dict)

    def view(self, day=None):
        settings, scanned, packages = self.settings, self.last_scan_day, self.packages
        if day is not None:
            scanned, packages = self.inventory_at(day)
            settings = self.changes[bisect_right(self.changes, day, key=ITEM_DAY) - 1][1]
        return {**settings, "last_scan_day": scanned,
                "packages": [{"ecosystem": kind, "package": package, "version": version}
                             for (kind, package), version in sorted(packages.items())]}

    def criticality_at(self, day):
        if len(self.changes) == 1:
            return self.changes[0][1]["criticality"]
        return self.changes[bisect_right(self.changes, day, key=ITEM_DAY) - 1][1]["criticality"]

    def inventory_at(self, day, seq_limit=None):
        index = bisect_right(self.scans, day, key=ITEM_DAY)
        if seq_limit is None:
            if index:
                row = self.scans[index - 1]
                return row[0], row[2]
            return None, {}
        while index > 0:
            row = self.scans[index - 1]
            if row[1] < seq_limit:
                return row[0], row[2]
            index -= 1
        return None, {}

    def has_late_scan_affecting(self, as_of, seq_limit):
        return any(s_day <= as_of and s_seq >= seq_limit for s_day, s_seq in self.late_scans)

    def accepted_until(self, aid, day):
        entries = self.acceptances.get(aid)
        if not entries:
            return None
        best = None
        for start, end in entries:
            if start <= day <= end and (best is None or end > best):
                best = end
        return best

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


@lru_cache(maxsize=2048)
def opened_cohort(coverage, day):
    return {aid: day for aid in coverage}


class Fleet:
    def __init__(self, initial):
        self.day = 0
        self.seq = 0
        self.day_jumps = []
        self.as_of_floor = 0
        self.known_floor = 0
        self.scan_floor = 0
        self.allow_late_scans = True
        self.deployments = {}
        self.advisories = {}
        self.by_package = defaultdict(dict)
        self.active_by_package = defaultdict(dict)
        self.releases = {}
        self.requirements = defaultdict(dict)
        self.attribution = lru_cache(maxsize=2048)(self.build_attribution)
        self.plan_models = {}
        self.catalog = None
        self.yanked = defaultdict(set)
        self.planned = set()
        self.recent_plans = []
        self.tokens = {}
        self.active_tokens = {}
        self.used_tokens = set()
        self.coverage = defaultdict(dict)
        self.coverage_sets = defaultdict(dict)
        self.scan_transitions = {}
        self.verified_inventory = None
        self.patch_choices = {}
        self.patch_rank = None
        self.summary_cache = {}
        self.known_dep_cache = {}
        self.last_range_event_day = -1
        self.pkg_last_range_day = {}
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

    def accept_day(self, day):
        self.seq += 1
        seq = self.seq
        if day > self.day:
            self.day_jumps.append((day, seq))
            self.day = day
        return seq

    def prefix_limit(self, known):
        if known is None or known == self.day:
            return None
        idx = bisect_right(self.day_jumps, (known, float("inf")))
        return self.day_jumps[idx][1] if idx < len(self.day_jumps) else None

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
            coverage = tuple(aid for aid, adv in self.active_by_package[package].items()
                             if adv.covers(number))
            cached[number] = self.coverage_sets[package].setdefault(coverage, coverage)
        return cached[number]

    def scan(self, ident, inventory, day):
        if not self.allow_late_scans:
            if day < self.day:
                conflict("stale_time", "Day precedes the latest accepted day")
        else:
            min_day = max(self.day - 14, self.scan_floor)
            if day < min_day:
                conflict("stale_time", "Scan day is too old")
        dep = self.deployments[ident]
        if inventory is not self.verified_inventory:
            for name, version in inventory.items():
                if order(name[0], version) not in self.releases.get(name, ()):
                    conflict("unknown_release", "Scanned package version is not released")
            self.verified_inventory = inventory
        is_late = day < self.day
        seq = self.accept_day(day)
        dep.ran.update(inventory)
        for pkg in inventory:
            dep.ecosystems.add(pkg[0])
        if not is_late:
            dep.scans.append((day, seq, inventory))
            if inventory is dep.packages:
                opened, closed_rows = dep.open, ()
            else:
                key = (id(dep.packages) if dep.packages else 0,
                       id(dep.open) if dep.open else 0,
                       id(inventory), day)
                cached = self.scan_transitions.get(key)
                if cached is None:
                    opened, closed_rows = self.scan_transition(dep, inventory, day)
                    cached = dep.packages, dep.open, inventory, opened, closed_rows
                    if len(self.scan_transitions) >= 128:
                        self.scan_transitions.pop(next(iter(self.scan_transitions)))
                    self.scan_transitions[key] = cached
                _, _, _, opened, closed_rows = cached
            if closed_rows:
                dep.closed.extend(closed_rows)
            dep.open = opened
            dep.patch_targets = {name: target for name, target in dep.patch_targets.items()
                                 if dep.packages.get(name) == inventory.get(name) and name in opened}
            dep.packages = inventory
            dep.last_scan_day = day
        else:
            if day == 0:
                open_before = {}
                kept_closed = []
            else:
                cut = bisect_left(dep.closed, day, key=ITEM_CDAY)
                kept_closed = dep.closed[:cut]
                open_before = self._open_at_prev_day(dep, day - 1, cut)
            dep.late_scans.append((day, seq))
            dep.late_version += 1
            insort(dep.scans, (day, seq, inventory), key=lambda row: (row[0], row[1]))
            dep.last_scan_day = dep.scans[-1][0]
            dep.packages = dep.scans[-1][2]
            dep.open, new_closed = self.replay_window(
                dep, day, end_day=None, seq_limit=None,
                open_before=open_before, record_closed=True,
            )
            if new_closed:
                kept_closed.extend(new_closed)
            dep.closed = kept_closed
            dep.patch_targets.clear()
        self.patch_rank = None
        return dep

    def scan_transition(self, dep, inventory, day):
        opened = {}
        closed_rows = []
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
                opened[name] = opened_cohort(coverage, day)
                continue
            if not coverage:
                if previous:
                    for aid, oday in previous.items():
                        if oday < day:
                            closed_rows.append((aid, name, oday, day))
                continue
            exposures = {}
            for aid in coverage:
                exposures[aid] = previous[aid] if (previous and aid in previous) else day
            if exposures:
                opened[name] = exposures
            if previous:
                for aid, oday in previous.items():
                    if aid not in exposures and oday < day:
                        closed_rows.append((aid, name, oday, day))
        for name, previous in dep.open.items():
            if name not in inventory:
                for aid, oday in previous.items():
                    if oday < day:
                        closed_rows.append((aid, name, oday, day))
        return opened, tuple(closed_rows)

    @staticmethod
    def _open_at_prev_day(dep, prev_day, cut):
        open_by_pkg = {}
        for pkg, held in dep.open.items():
            kept = {aid: oday for aid, oday in held.items() if oday <= prev_day}
            if kept:
                open_by_pkg[pkg] = kept
        closed = dep.closed
        for idx in range(cut, len(closed)):
            aid, pkg, oday, _ = closed[idx]
            if oday <= prev_day:
                bucket = open_by_pkg.get(pkg)
                if bucket is None:
                    open_by_pkg[pkg] = {aid: oday}
                else:
                    bucket[aid] = oday
        return open_by_pkg

    def replay_window(self, dep, start_day, end_day=None, seq_limit=None,
                      open_before=None, record_closed=False):
        open_by_pkg = {} if open_before is None else open_before
        idx_start = bisect_left(dep.scans, start_day, key=ITEM_DAY)
        running = dep.scans[idx_start - 1][2] if idx_start > 0 else {}
        idx_end = len(dep.scans) if end_day is None else bisect_right(dep.scans, end_day, lo=idx_start, key=ITEM_DAY)
        if seq_limit is None:
            window_scans = dep.scans[idx_start:idx_end]
        else:
            window_scans = [s for s in dep.scans[idx_start:idx_end] if s[1] < seq_limit]
        dynamic_pkgs = set()
        if self.last_range_event_day >= start_day:
            pkg_last = self.pkg_last_range_day
            for pkg in dep.ran:
                if pkg_last.get(pkg, -1) >= start_day:
                    dynamic_pkgs.add(pkg)
        if not window_scans and not dynamic_pkgs:
            return open_by_pkg, []
        adv_ranges = {}
        moments = [(s_day, s_seq, True, inv) for s_day, s_seq, inv in window_scans]
        if dynamic_pkgs:
            for pkg in dynamic_pkgs:
                pkg_advs = {}
                for aid, adv in self.by_package[pkg].items():
                    if seq_limit is not None and adv.published_seq >= seq_limit:
                        continue
                    if end_day is not None and adv.published_day > end_day:
                        continue
                    if adv.withdrawn_day is not None and adv.withdrawn_day < start_day:
                        continue
                    withdrawn_active = (
                        adv.withdrawn_seq is not None
                        and (seq_limit is None or adv.withdrawn_seq < seq_limit)
                        and (end_day is None or adv.withdrawn_day <= end_day)
                    )
                    pre_entry = None
                    for r_day, r_seq, r_ranges, r_cache in adv.range_events:
                        if seq_limit is not None and r_seq >= seq_limit:
                            break
                        if end_day is not None and r_day > end_day:
                            break
                        if r_day < start_day:
                            pre_entry = (r_ranges, r_cache)
                        else:
                            moments.append((r_day, r_seq, False, (aid, pkg, (r_ranges, r_cache))))
                    if pre_entry is not None:
                        pkg_advs[aid] = pre_entry
                    if withdrawn_active:
                        moments.append((adv.withdrawn_day, adv.withdrawn_seq, False, (aid, pkg, None)))
                adv_ranges[pkg] = pkg_advs
            if len(moments) > 1:
                moments.sort(key=lambda m: (m[0], m[1]))
        closed = []
        running_ord = {}
        for m_day, _, is_scan, payload in moments:
            if not is_scan:
                aid, pkg, entry = payload
                if entry is None:
                    adv_ranges[pkg].pop(aid, None)
                    held = open_by_pkg.get(pkg)
                    if held and aid in held:
                        oday = held.pop(aid)
                        if record_closed and oday < m_day:
                            closed.append((aid, pkg, oday, m_day))
                        if not held:
                            del open_by_pkg[pkg]
                else:
                    adv_ranges[pkg][aid] = entry
                    ver = running.get(pkg)
                    if ver is not None:
                        v_ord = running_ord.get(pkg)
                        if v_ord is None:
                            v_ord = order(pkg[0], ver)
                            running_ord[pkg] = v_ord
                        r_ranges, r_cache = entry
                        covered = r_cache.get(v_ord)
                        if covered is None:
                            covered = ranges_cover(r_ranges, v_ord)
                            r_cache[v_ord] = covered
                        held = open_by_pkg.get(pkg)
                        if covered:
                            if held is None:
                                open_by_pkg[pkg] = {aid: m_day}
                            elif aid not in held:
                                held[aid] = m_day
                        elif held and aid in held:
                            oday = held.pop(aid)
                            if record_closed and oday < m_day:
                                closed.append((aid, pkg, oday, m_day))
                            if not held:
                                del open_by_pkg[pkg]
            else:
                new_inv = payload
                if new_inv is running:
                    continue
                for pkg in list(open_by_pkg):
                    if pkg not in new_inv:
                        held = open_by_pkg.pop(pkg)
                        if record_closed:
                            for aid, oday in held.items():
                                if oday < m_day:
                                    closed.append((aid, pkg, oday, m_day))
                if running_ord:
                    running_ord = {
                        pkg: running_ord[pkg]
                        for pkg in new_inv
                        if pkg in running_ord and running.get(pkg) == new_inv[pkg]
                    }
                for pkg, ver in new_inv.items():
                    if running.get(pkg) == ver:
                        continue
                    prev_held = open_by_pkg.get(pkg)
                    if pkg not in dynamic_pkgs:
                        coverage = self.covering(pkg, ver)
                        if not coverage:
                            if prev_held:
                                del open_by_pkg[pkg]
                                if record_closed:
                                    for aid, oday in prev_held.items():
                                        if oday < m_day:
                                            closed.append((aid, pkg, oday, m_day))
                            continue
                        if prev_held:
                            next_held = {aid: prev_held[aid] if aid in prev_held else m_day for aid in coverage}
                            if record_closed:
                                for aid, oday in prev_held.items():
                                    if aid not in next_held and oday < m_day:
                                        closed.append((aid, pkg, oday, m_day))
                        else:
                            next_held = {aid: m_day for aid in coverage}
                        open_by_pkg[pkg] = next_held
                    else:
                        pkg_advs = adv_ranges[pkg]
                        if not pkg_advs:
                            if prev_held:
                                del open_by_pkg[pkg]
                                if record_closed:
                                    for aid, oday in prev_held.items():
                                        if oday < m_day:
                                            closed.append((aid, pkg, oday, m_day))
                            continue
                        v_ord = order(pkg[0], ver)
                        running_ord[pkg] = v_ord
                        next_held = {}
                        for aid, (r_ranges, r_cache) in pkg_advs.items():
                            cov = r_cache.get(v_ord)
                            if cov is None:
                                cov = ranges_cover(r_ranges, v_ord)
                                r_cache[v_ord] = cov
                            if cov:
                                next_held[aid] = prev_held[aid] if (prev_held and aid in prev_held) else m_day
                        if record_closed and prev_held:
                            for aid, oday in prev_held.items():
                                if aid not in next_held and oday < m_day:
                                    closed.append((aid, pkg, oday, m_day))
                        if next_held:
                            open_by_pkg[pkg] = next_held
                        elif prev_held:
                            del open_by_pkg[pkg]
                running = new_inv
        return open_by_pkg, closed

    def deployment_timeline(self, ident, dep, day, seq_limit):
        if seq_limit is None or not dep.late_scans:
            return dep.open, dep.closed
        d0 = None
        excl = []
        for s_day, s_seq in dep.late_scans:
            if s_day <= day and s_seq >= seq_limit:
                if d0 is None or s_day < d0:
                    d0 = s_day
                excl.append(s_seq)
        if d0 is None:
            return dep.open, dep.closed
        key = (ident, dep.late_version, day, tuple(excl))
        cached = self.known_dep_cache.get(key)
        if cached is None:
            if d0 == 0:
                open_before = {}
            else:
                cut = bisect_left(dep.closed, d0, key=ITEM_CDAY)
                open_before = self._open_at_prev_day(dep, d0 - 1, cut)
            open_at_day, _ = self.replay_window(
                dep, d0, end_day=day, seq_limit=seq_limit,
                open_before=open_before, record_closed=False,
            )
            cached = (open_at_day, ())
            if len(self.known_dep_cache) >= 4096:
                self.known_dep_cache.pop(next(iter(self.known_dep_cache)))
            self.known_dep_cache[key] = cached
        return cached

    def write(self, action, ident, body, saved_plan=None, caller=None):
        day = body["day"]
        if action != "scan" and day < self.day:
            conflict("stale_time", "Day precedes the latest accepted day")
        if action == "freeze":
            dep = self.deployment(body["deployment_id"], caller)
            self.accept_day(day)
            dep.freeze(body["from"], body["until"])
            status, answer = 201, {"freeze": body}
        elif action == "accept":
            status, answer = self.write_accept(body, caller)
        else:
            status, answer = getattr(self, f"write_{action}")(ident, body, saved_plan)
        if action in ("release", "publish", "amend", "withdraw", "exploit", "change", "yank", "accept"):
            self.patch_rank = None
        if action in ("release", "publish", "yank"):
            self.patch_choices.pop(package_key(body), None)
        if action in ("release", "yank"):
            self.plan_models.clear()
            self.catalog = None
        if action in ("exploit", "amend", "withdraw"):
            self.patch_choices.pop(package_key(self.advisories[ident].view), None)
        return status, answer

    def write_release(self, ident, body, saved_plan):
        package = package_key(body)
        versions = self.releases.setdefault(package, {})
        version = body["version"]
        number = order(package[0], version)
        if number in versions:
            conflict("already_released", "Version is already released")
        self.accept_day(body["day"])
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
        self.accept_day(body["day"])
        self.yanked[package].add(number)
        return 200, {"yank": dict(body, ecosystem=package[0], version=released)}

    def write_publish(self, ident, body, saved_plan):
        aid = body["advisory_id"]
        if aid in self.advisories:
            conflict("already_exists", "Advisory already exists")
        day = body["day"]
        seq = self.accept_day(day)
        advisory = Advisory.publish(body, seq)
        self.advisories[aid] = advisory
        package = package_key(body)
        self.by_package[package][aid] = advisory
        self.active_by_package[package][aid] = advisory
        if day > self.last_range_event_day:
            self.last_range_event_day = day
        if day > self.pkg_last_range_day.get(package, -1):
            self.pkg_last_range_day[package] = day
        self.coverage.pop(package, None)
        self.coverage_sets.pop(package, None)
        self.scan_transitions.clear()
        for dep in self.deployments.values():
            version = dep.packages.get(package)
            if version is not None and advisory.covers(order(package[0], version)):
                dep.open = {**dep.open, package: {**dep.open.get(package, {}), aid: day}}
                dep.patch_targets.pop(package, None)
        return 201, {"advisory": advisory.view}

    def write_amend(self, ident, body, saved_plan):
        advisory = self.advisories[ident]
        if advisory.withdrawn_day is not None:
            conflict("withdrawn", "Advisory is withdrawn")
        day = body["day"]
        seq = self.accept_day(day)
        package = package_key(advisory.view)
        new_ranges = merged_ranges(package[0], body["ranges"]) if "ranges" in body else advisory.ranges
        new_severity = body["severity"] if "severity" in body else advisory.view["severity"]
        updates = {"amended_day": day}
        if "ranges" in body:
            updates["ranges"] = body["ranges"]
        if "severity" in body:
            updates["severity"] = new_severity
        advisory.view = {**advisory.view, **updates}
        advisory.revisions.append((day, seq, new_ranges, new_severity))
        if "ranges" in body:
            advisory.ranges = new_ranges
            advisory.range_events.append((day, seq, new_ranges, {}))
            if day > self.last_range_event_day:
                self.last_range_event_day = day
            if day > self.pkg_last_range_day.get(package, -1):
                self.pkg_last_range_day[package] = day
            self.coverage.pop(package, None)
            self.coverage_sets.pop(package, None)
            self.scan_transitions.clear()
            for dep in self.deployments.values():
                version = dep.packages.get(package)
                if version is None:
                    continue
                covered = advisory.covers(order(package[0], version))
                held = dep.open.get(package)
                if covered:
                    if held is None or ident not in held:
                        dep.open = {**dep.open, package: {**(held or {}), ident: day}}
                        dep.patch_targets.pop(package, None)
                elif held and ident in held:
                    oday = held[ident]
                    if oday < day:
                        dep.closed.append((ident, package, oday, day))
                    next_held = {k: v for k, v in held.items() if k != ident}
                    next_open = dep.open.copy()
                    if next_held:
                        next_open[package] = next_held
                    else:
                        del next_open[package]
                    dep.open = next_open
                    dep.patch_targets.pop(package, None)
        if "severity" in body:
            advisory.interval = deadline(new_severity)
            for dep in self.deployments.values():
                if package in dep.open:
                    dep.patch_targets.pop(package, None)
        return 200, {"advisory": advisory.view}

    def write_withdraw(self, ident, body, saved_plan):
        advisory = self.advisories[ident]
        if advisory.withdrawn_day is not None:
            conflict("withdrawn", "Advisory is withdrawn")
        day = body["day"]
        seq = self.accept_day(day)
        package = package_key(advisory.view)
        advisory.withdrawn_day = day
        advisory.withdrawn_seq = seq
        advisory.view = {**advisory.view, "withdrawn_day": day}
        self.active_by_package[package].pop(ident, None)
        if day > self.last_range_event_day:
            self.last_range_event_day = day
        if day > self.pkg_last_range_day.get(package, -1):
            self.pkg_last_range_day[package] = day
        self.coverage.pop(package, None)
        self.coverage_sets.pop(package, None)
        self.scan_transitions.clear()
        for dep in self.deployments.values():
            held = dep.open.get(package)
            if held and ident in held:
                oday = held[ident]
                if oday < day:
                    dep.closed.append((ident, package, oday, day))
                next_held = {k: v for k, v in held.items() if k != ident}
                next_open = dep.open.copy()
                if next_held:
                    next_open[package] = next_held
                else:
                    del next_open[package]
                dep.open = next_open
                dep.patch_targets.pop(package, None)
        return 200, {"advisory": advisory.view}

    def write_exploit(self, ident, body, saved_plan):
        advisory = self.advisories[ident]
        if advisory.withdrawn_day is not None:
            conflict("withdrawn", "Advisory is withdrawn")
        if advisory.exploited_day is not None:
            conflict("already_exploited", "Advisory is already flagged exploited")
        since = body.get("since", body["day"])
        if since < advisory.published_day:
            conflict("before_publication", "Exploit day precedes advisory publication")
        seq = self.accept_day(body["day"])
        advisory.exploited_day = since
        advisory.exploited_seq = seq
        advisory.view = {**advisory.view, "exploited_day": since}
        return 200, {"advisory": advisory.view}

    def write_accept(self, body, caller):
        dep = self.deployment(body["deployment_id"], caller)
        aid = body["advisory_id"]
        advisory = self.advisories.get(aid)
        if advisory is None:
            conflict("not_exposed", "Deployment has no open exposure to this advisory")
        package = package_key(advisory.view)
        if aid not in dep.open.get(package, ()):
            conflict("not_exposed", "Deployment has no open exposure to this advisory")
        day, until = body["day"], body["until"]
        self.accept_day(day)
        dep.acceptances.setdefault(aid, []).append((day, until))
        dep.patch_targets.pop(package, None)
        return 201, {"acceptance": {"deployment_id": body["deployment_id"],
                                    "advisory_id": aid, "from": day, "until": until}}

    def write_scan(self, ident, body, saved_plan):
        inventory = {package_key(row): row["version"] for row in body["packages"]}
        dep = self.scan(ident, inventory, body["day"])
        return 200, {"deployment": dep.view()}

    def write_change(self, ident, body, saved_plan):
        dep = self.deployments[ident]
        day = body["day"]
        self.accept_day(day)
        dep.settings = {**dep.settings, **{k: v for k, v in body.items() if k != "day"}}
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
        self.accept_day(body["day"])
        self.assign_token(caller, token)
        return 200, {"token": {selector: body[selector], "day": body["day"]}}

    def write_plan(self, ident, body, saved_plan):
        day, slots = body["day"], body["slots"]
        if day in self.planned:
            conflict("already_planned", "A plan exists for this day")
        upgrades = planner.upgrades(self, day, slots) if saved_plan is None else saved_plan
        self.accept_day(day)
        self.planned.add(day)
        if upgrades:
            # Record compact plan targets (deployment_id, package_key, target_order)
            # for online team reliability tracking across failed/interrupted upgrades.
            targets = []
            for row in upgrades:
                if isinstance(row, dict):
                    pkg = (row["ecosystem"], row["package"])
                    targets.append((row["deployment_id"], pkg, order(pkg[0], row["version"])))
                else:
                    targets.append(row)
            self.recent_plans.append((day, tuple(targets)))
            if len(self.recent_plans) > 12:
                self.recent_plans.pop(0)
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

    def exposures(self, caller, deployment_id, limit, after, ecosystem, as_of=None, known=None):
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
        seq_limit = self.prefix_limit(known)
        live_read = day == self.day and seq_limit is None
        for ident in deployment_ids:
            dep = self.deployments[ident]
            if ident < after[0] or (caller[0] == "team" and dep.settings["team_id"] != caller[1]):
                continue
            if ecosystem is not None and ecosystem not in dep.ecosystems:
                continue
            open_by_pkg, closed_list = self.deployment_timeline(ident, dep, day, seq_limit)
            items = []
            if live_read:
                for pkg, held in open_by_pkg.items():
                    if ecosystem is not None and pkg[0] != ecosystem:
                        continue
                    for aid, oday in held.items():
                        if ident != after[0] or aid > after[1]:
                            items.append((aid, pkg, oday))
            else:
                for pkg, held in open_by_pkg.items():
                    if ecosystem is not None and pkg[0] != ecosystem:
                        continue
                    for aid, oday in held.items():
                        if oday <= day and (ident != after[0] or aid > after[1]):
                            items.append((aid, pkg, oday))
                if closed_list:
                    start = bisect_right(closed_list, day, key=ITEM_CDAY)
                    for idx in range(start, len(closed_list)):
                        aid, pkg, oday, _ = closed_list[idx]
                        if oday <= day and (ecosystem is None or pkg[0] == ecosystem):
                            if ident != after[0] or aid > after[1]:
                                items.append((aid, pkg, oday))
            if not items:
                continue
            items.sort()
            inventory = dep.packages if live_read else dep.inventory_at(day, seq_limit)[1]
            via = self.attribution(tuple(sorted(inventory.items())))
            for aid, pkg, oday in items:
                if len(rows) == limit:
                    return {"exposures": rows, "has_more": True}
                adv = self.advisories[aid]
                due = oday + (adv.interval if live_read else deadline(adv.severity_on(day)))
                until = dep.accepted_until(aid, day)
                exploited = adv.is_exploited(day, seq_limit)
                rows.append({
                    "deployment_id": ident,
                    "advisory_id": aid,
                    "ecosystem": pkg[0],
                    "package": pkg[1],
                    "version": inventory[pkg],
                    "opened_day": oday,
                    "fix_by": due,
                    "exploited": exploited,
                    "overdue": day > due and until is None,
                    "via": via[pkg],
                    "accepted_until": until,
                })
        return {"exposures": rows, "has_more": False}

    def summary(self, as_of=None, known=None):
        day = self.day if as_of is None else as_of
        seq_limit = self.prefix_limit(known)
        cache_key = (day, self.seq + 1 if seq_limit is None else seq_limit)
        cached = self.summary_cache.get(cache_key)
        if cached is not None:
            return cached
        live_read = day == self.day and seq_limit is None
        adv_info = {}
        for aid, adv in self.advisories.items():
            if adv.published_day <= day:
                sev = adv.view["severity"] if live_read else adv.severity_on(day)
                iv = adv.interval if live_read else deadline(sev)
                is_exp = adv.is_exploited(day, seq_limit)
                adv_info[aid] = (iv, is_exp, sev * (10 if is_exp else 1))
        open_count = overdue_count = exploited_count = risk = 0
        for ident, dep in self.deployments.items():
            crit = dep.settings["criticality"] if live_read else dep.criticality_at(day)
            open_by_pkg, closed_list = self.deployment_timeline(ident, dep, day, seq_limit)
            acceptances = dep.acceptances
            if live_read:
                for held in open_by_pkg.values():
                    for aid, oday in held.items():
                        iv, is_exp, base_w = adv_info[aid]
                        open_count += 1
                        if is_exp:
                            exploited_count += 1
                        if acceptances and dep.accepted_until(aid, day) is not None:
                            continue
                        if day > oday + iv:
                            overdue_count += 1
                            risk += crit * base_w * 5
                        else:
                            risk += crit * base_w
            else:
                for held in open_by_pkg.values():
                    for aid, oday in held.items():
                        if oday > day:
                            continue
                        iv, is_exp, base_w = adv_info[aid]
                        open_count += 1
                        if is_exp:
                            exploited_count += 1
                        if acceptances and dep.accepted_until(aid, day) is not None:
                            continue
                        if day > oday + iv:
                            overdue_count += 1
                            risk += crit * base_w * 5
                        else:
                            risk += crit * base_w
                if closed_list:
                    start = bisect_right(closed_list, day, key=ITEM_CDAY)
                    for idx in range(start, len(closed_list)):
                        aid, _, oday, _ = closed_list[idx]
                        if oday > day:
                            continue
                        iv, is_exp, base_w = adv_info[aid]
                        open_count += 1
                        if is_exp:
                            exploited_count += 1
                        if acceptances and dep.accepted_until(aid, day) is not None:
                            continue
                        if day > oday + iv:
                            overdue_count += 1
                            risk += crit * base_w * 5
                        else:
                            risk += crit * base_w
        result = {"day": day, "open_exposures": open_count, "overdue": overdue_count,
                  "exploited_open": exploited_count, "risk": risk}
        if len(self.summary_cache) >= 256:
            self.summary_cache.pop(next(iter(self.summary_cache)))
        self.summary_cache[cache_key] = result
        return result
