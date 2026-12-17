"""Independent upgrade choices under a single fleet-wide slot cap."""

from bisect import bisect_left
from heapq import nsmallest
from itertools import accumulate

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
        self.targets = {}
        self.options = {}

    def closing(self, current):
        if current not in self.options:
            current_bit = 1 << current
            newer = self.all_versions ^ ((current_bit << 1) - 1)
            closes = 0
            for affected, _, _ in self.advisories.values():
                if affected & current_bit:
                    closes |= newer & ~affected
                    if closes == newer:
                        break
            self.options[current] = closes
        return self.options[current]

    def best(self, installed, overdue):
        current = self.indices[installed]
        allowed = self.closing(current)
        if not allowed:
            return None
        key = current, overdue
        if key not in self.targets:
            if not overdue:
                target = next(i for i in self.ranking if allowed & (1 << i))
                gain = self.risks[current] - self.risks[target]
            else:
                deltas = self.deltas.copy()
                for aid in overdue:
                    _, spans, weight = self.advisories[aid]
                    premium = 4 * weight
                    for left, right in spans:
                        deltas[left] += premium
                        deltas[right] -= premium
                best_risk, target, present_risk = None, None, 0
                for i, risk in enumerate(accumulate(deltas)):
                    if i == current:
                        present_risk = risk
                    if allowed & (1 << i) and (best_risk is None or risk <= best_risk):
                        best_risk, target = risk, i
                gain = present_risk - best_risk
            self.targets[key] = gain, self.versions[target]
        return self.targets[key]


def eligible_pairs(fleet, day, packages):
    weekday = day % 7
    for ident in fleet.deployment_ids:
        deployment = fleet.deployments[ident]
        if weekday not in deployment.settings["windows"]:
            continue
        for name, opened in deployment.open.items():
            if name not in packages:
                packages[name] = PackageChoices(fleet.releases[name], fleet.by_package[name])
            yield ident, deployment, name, opened, packages[name]


def upgrades(fleet, day, slots):
    if slots == 0:
        return []

    def candidates():
        for ident, dep, name, opened, choices in eligible_pairs(fleet, day, {}):
            installed = dep.packages[name]
            if not choices.closing(choices.indices[installed]):
                continue
            overdue = tuple(sorted(aid for aid, (_, due) in opened.items() if day > due))
            gain, target = choices.best(installed, overdue)
            yield -gain * dep.settings["criticality"], ident, name, target

    # Each pair costs one slot and affects only its own exposures. Keep the
    # highest net risk reductions, including any newly introduced exposures.
    return [{"deployment_id": ident, "package": name, "version": target}
            for _, ident, name, target in nsmallest(slots, candidates())]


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
        for ident, dep, name, _, choices in eligible_pairs(fleet, day, {}):
            if (ident, name) not in selected:
                require(not choices.closing(choices.indices[dep.packages[name]]),
                        "Stored plan has an unfilled actionable slot")
    return saved
