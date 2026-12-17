"""Independent upgrade choices under a single fleet-wide slot cap."""

from bisect import bisect_left
from itertools import accumulate
from functools import lru_cache

from validation import fields, require


class PackageChoices:
    def __init__(self, releases, advisories):
        self.versions = sorted(releases, key=releases.get)
        self.indices = {version: index for index, version in enumerate(self.versions)}
        numbers = [releases[version] for version in self.versions]
        self.all_versions = (1 << len(numbers)) - 1
        self.advisories = {}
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
            self.advisories[aid] = affected, spans, weight
        self.risks = list(accumulate(self.deltas))
        self.ranking = sorted(range(len(numbers)), key=lambda i: (self.risks[i], -i))
        self.affected = set(mask for mask, _, _ in self.advisories.values())
        self.options = {}
        self.profile = lru_cache(maxsize=16)(self.overdue_risks)
        self.target = lru_cache(maxsize=512)(self.best_index)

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

    def overdue_risks(self, overdue):
        deltas = self.deltas.copy()
        for aid in overdue:
            _, spans, weight = self.advisories[aid]
            premium = 4 * weight
            for left, right in spans:
                deltas[left] += premium
                deltas[right] -= premium
        deltas.pop()
        return list(accumulate(deltas))

    def best_index(self, current, overdue):
        allowed = self.closing(current)
        if not overdue:
            target = next(i for i in self.ranking if allowed & (1 << i))
            return self.risks[current] - self.risks[target], target
        risks = self.profile(overdue)
        available = allowed.to_bytes((len(risks) + 7) // 8, "little")
        best_risk, target = None, None
        for i, risk in enumerate(risks):
            if available[i >> 3] & (1 << (i & 7)) and (best_risk is None or risk <= best_risk):
                best_risk, target = risk, i
        return risks[current] - best_risk, target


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
            if previous is None or previous[0] is not choices or not previous[1] <= day <= previous[2]:
                overdue = []
                next_deadline = float("inf")
                for aid, (_, due) in opened.items():
                    if day > due:
                        overdue.append(aid)
                    elif due < next_deadline:
                        next_deadline = due
                gain, target = choices.best(installed, tuple(sorted(overdue)))
                previous = dep.patch_targets[name] = choices, day, next_deadline, gain, target
            _, _, next_deadline, gain, target = previous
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
