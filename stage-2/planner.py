"""Independent upgrade choices under a single fleet-wide slot cap."""

from bisect import bisect_left, bisect_right
from functools import lru_cache
from itertools import accumulate
from operator import or_

from validation import fields, require


class PackageChoices:
    def __init__(self, releases, advisories):
        self.versions = sorted(releases, key=releases.get)
        self.indices = {version: index for index, version in enumerate(self.versions)}
        numbers = [releases[version] for version in self.versions]
        self.all_versions = (1 << len(numbers)) - 1
        self.advisories = {}
        self.bits = {}
        self.deltas = [0] * (len(numbers) + 1)
        for aid, advisory in advisories.items():
            spans = []
            affected = 0
            weight = advisory.weight
            for start, end in advisory.ranges:
                left, right = bisect_left(numbers, start), bisect_left(numbers, end)
                if left < right:
                    spans.append((left, right))
                    affected |= ((1 << right) - 1) ^ ((1 << left) - 1)
                    self.deltas[left] += weight
                    self.deltas[right] -= weight
            self.bits[aid] = 1 << len(self.advisories)
            self.advisories[aid] = affected, spans, weight
        self.contributions = list(self.advisories.values())
        self.affected = set(mask for mask, _, _ in self.advisories.values())
        self.options = {}
        self.latest_profile = 0, self.deltas
        self.profile = lru_cache(maxsize=16)(self.overdue_risks)
        self.target = lru_cache(maxsize=512)(self.best_index)
        self.cohorts = lru_cache(maxsize=64)(self.deadline_cohorts)

    def closing(self, current):
        if current not in self.options:
            current_bit = 1 << current
            newer = self.all_versions ^ ((current_bit << 1) - 1)
            closes = 0
            for affected in self.affected:
                if affected & current_bit:
                    closes |= newer & ~affected
                    if closes == newer:
                        break
            self.options[current] = closes
        return self.options[current]

    def best(self, installed, overdue):
        current = self.indices[installed]
        gain, target = self.target(current, overdue)
        return gain, self.versions[target]

    def deadline_cohorts(self, exposures):
        cohorts = {}
        for aid, (_, due) in exposures:
            cohorts[due] = cohorts.get(due, 0) | self.bits[aid]
        days = sorted(cohorts)
        prefixes = list(accumulate((cohorts[due] for due in days), or_, initial=0))
        return days, prefixes

    def overdue_risks(self, mask):
        previous_mask, previous_deltas = self.latest_profile
        deltas = previous_deltas.copy()
        changed = mask ^ previous_mask
        while changed:
            bit = changed & -changed
            changed ^= bit
            _, spans, weight = self.contributions[bit.bit_length() - 1]
            premium = (4 if mask & bit else -4) * weight
            for left, right in spans:
                deltas[left] += premium
                deltas[right] -= premium
        self.latest_profile = mask, deltas

        # All versions between consecutive boundaries have equal risk. Group
        # those versions into bitsets so each installation can reuse the profile.
        boundaries, risks, masks = [0], [], {}
        risk = deltas[0]
        for stop in range(1, len(deltas)):
            if deltas[stop] or stop == len(deltas) - 1:
                start = boundaries[-1]
                versions = ((1 << stop) - 1) ^ ((1 << start) - 1)
                masks[risk] = masks.get(risk, 0) | versions
                risks.append(risk)
                boundaries.append(stop)
                risk += deltas[stop]
        return boundaries, risks, sorted(masks.items())

    def best_index(self, current, overdue):
        allowed = self.closing(current)
        boundaries, risks, ranking = self.profile(overdue)
        current_risk = risks[bisect_right(boundaries, current) - 1]
        for risk, versions in ranking:
            available = allowed & versions
            if available:
                return current_risk - risk, available.bit_length() - 1


def eligible_pairs(fleet, weekday=None):
    for ident in fleet.deployment_ids:
        deployment = fleet.deployments[ident]
        if weekday is not None and weekday not in deployment.settings["windows"]:
            continue
        for name, opened in deployment.open.items():
            if name not in fleet.patch_choices:
                fleet.patch_choices[name] = PackageChoices(fleet.releases[name], fleet.by_package[name])
            yield ident, deployment, name, opened, fleet.patch_choices[name]


def upgrades(fleet, day, slots):
    if slots == 0:
        return []

    cached = fleet.patch_rank
    if cached is None or not cached[0] <= day <= cached[1]:
        candidates = []
        valid_through = float("inf")
        for ident, dep, name, opened, choices in eligible_pairs(fleet):
            installed = dep.packages[name]
            if not choices.closing(choices.indices[installed]):
                continue
            previous = dep.patch_targets.get(name)
            if previous is None or previous[0] is not choices:
                deadlines, prefixes = choices.cohorts(tuple(opened.items()))
                previous = dep.patch_targets[name] = choices, deadlines, prefixes
            _, deadlines, prefixes = previous
            age = bisect_left(deadlines, day)
            next_deadline = deadlines[age] if age < len(deadlines) else float("inf")
            gain, target = choices.best(installed, prefixes[age])
            valid_through = min(valid_through, next_deadline)
            candidates.append((-gain * dep.settings["criticality"], ident, name, target))
        candidates.sort()
        by_weekday = [[] for _ in range(7)]
        for _, ident, name, target in candidates:
            row = ident, name, target
            for weekday in fleet.deployments[ident].settings["windows"]:
                by_weekday[weekday].append(row)
        cached = fleet.patch_rank = day, valid_through, by_weekday

    return [{"deployment_id": ident, "package": name, "version": target}
            for ident, name, target in cached[2][day % 7][:slots]]


def validate_saved(fleet, day, slots, saved):
    require(type(saved) is list and len(saved) <= slots, "Invalid stored upgrades")
    selected = set()
    for upgrade in saved:
        fields(upgrade, ("deployment_id", "package", "version"))
        ident, package, version = (upgrade[k] for k in ("deployment_id", "package", "version"))
        require(all(type(item) is str for item in (ident, package, version)),
                "Invalid stored upgrade")
        dep = fleet.deployments.get(ident)
        require(dep is not None and day % 7 in dep.settings["windows"], "Invalid stored window")
        release = fleet.releases.get(package, {})
        installed = dep.packages.get(package)
        require(installed is not None and version in release and release[version] > release[installed],
                "Invalid stored target")
        require((ident, package) not in selected, "Duplicate stored upgrade")
        selected.add((ident, package))
    if len(saved) < slots:
        for ident, dep, name, _, choices in eligible_pairs(fleet, day % 7):
            if (ident, name) not in selected:
                require(not choices.closing(choices.indices[dep.packages[name]]),
                        "Stored plan has an unfilled actionable slot")
    return saved
