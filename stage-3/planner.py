"""Rank plain upgrades and allocate shared release slots by fleet risk reduction."""

from bisect import bisect_left
from functools import lru_cache
from heapq import heappop, heappush
from itertools import accumulate
from operator import or_
from struct import Struct

from validation import require, version
from versions import order


class PackageChoices:
    def __init__(self, releases, advisories, yanked):
        numbers = sorted(releases)
        self.versions = [releases[number] for number in numbers]
        self.indices = {number: index for index, number in enumerate(numbers)}
        self.available = ((1 << len(numbers)) - 1) ^ sum(
            1 << self.indices[number] for number in yanked)
        self.advisories = {}
        self.bits = {}
        self.deltas = [0] * len(numbers)
        for aid, advisory in sorted(advisories.items()):
            spans = []
            affected = 0
            weight = advisory.weight
            for start, end in advisory.ranges:
                left, right = bisect_left(numbers, start), bisect_left(numbers, end)
                if left < right:
                    spans.append((left, right))
                    affected |= ((1 << right) - 1) ^ ((1 << left) - 1)
                    self.deltas[left] += weight
                    if right < len(numbers):
                        self.deltas[right] -= weight
            self.bits[aid] = 1 << len(self.advisories)
            self.advisories[aid] = affected, spans, weight
        self.contributions = list(self.advisories.values())
        self.affected = set(mask for mask, _, _ in self.advisories.values())
        self.options = {}
        self.cohorts = lru_cache(maxsize=64)(self.deadline_cohorts)

    def closing(self, current):
        if current not in self.options:
            current_bit = 1 << current
            newer = self.available & -((current_bit << 1))
            closes = 0
            for affected in self.affected:
                if affected & current_bit:
                    closes |= newer & ~affected
                    if closes == newer:
                        break
            self.options[current] = closes
        return self.options[current]

    def deadline_cohorts(self, exposures):
        cohorts = {}
        for aid, (_, due) in exposures:
            cohorts[due] = cohorts.get(due, 0) | self.bits[aid]
        days = sorted(cohorts)
        prefixes = list(accumulate((cohorts[due] for due in days), or_, initial=0))
        return days, prefixes

    def sample(self):
        released = [index for index in range(len(self.versions)) if self.available & (1 << index)]
        if len(released) <= 64:
            return released
        drops = sorted(released, key=lambda index: (self.deltas[index], -index))[:24]
        spread = [released[step * (len(released) - 1) // 23] for step in range(24)]
        return sorted(set(released[-16:] + drops + spread))

    def score(self, profiles):
        """Score at most 65 targets per profile, including one guaranteed closer."""
        sample = self.sample()
        fallback = {current: self.closing(current).bit_length() - 1 for current, _ in profiles}
        points = sorted(set(sample) | fallback.keys() | set(fallback.values()))
        columns = {point: index for index, point in enumerate(points)}
        sample_bits = [(point, 1 << point, columns[point]) for point in sample]

        # Pack one risk per 32-bit field. Within the supported volume,
        # a package's risk before deployment criticality is at most 3,000,000.
        # This lets Python sum whole vectors of advisory contributions at once.
        ones = [((1 << (32 * i)) - 1) // ((1 << 32) - 1) for i in range(len(points) + 1)]
        base, premiums = 0, []
        for _, spans, weight in self.contributions:
            pattern = 0
            for left, right in spans:
                first = bisect_left(points, left)
                last = bisect_left(points, right, lo=first)
                pattern |= ones[last] ^ ones[first]
            contribution = pattern * weight
            base += contribution
            premiums.append(4 * contribution)

        size = 4 * len(points)
        unpack = Struct(f"<{len(points)}I").unpack
        previous, packed = 0, base
        for current, overdue in sorted(profiles, key=lambda key: (key[1], key[0])):
            changed = overdue ^ previous
            while changed:
                bit = changed & -changed
                changed ^= bit
                premium = premiums[bit.bit_length() - 1]
                packed += premium if overdue & bit else -premium
            previous = overdue
            risks = unpack(packed.to_bytes(size, "little"))
            current_risk = risks[columns[current]]
            allowed = self.closing(current)
            gains = {point: current_risk - risks[column]
                     for point, bit, column in sample_bits if allowed & bit}
            target = fallback[current]
            gains[target] = current_risk - risks[columns[target]]
            yield (current, overdue), gains


def eligible_pairs(fleet, weekday=None):
    for ident in fleet.deployment_ids:
        deployment = fleet.deployments[ident]
        if weekday is not None and weekday not in deployment.settings["windows"]:
            continue
        for name, opened in deployment.open.items():
            if name not in fleet.patch_choices:
                fleet.patch_choices[name] = PackageChoices(
                    fleet.releases[name], fleet.by_package[name], fleet.yanked[name])
            yield ident, deployment, name, opened, fleet.patch_choices[name]


def plain_candidates(fleet, day):
    cached = fleet.patch_rank
    if cached is None or not cached[0] <= day <= cached[1]:
        candidates = []
        profiles = {}
        valid_through = float("inf")
        for ident, dep, name, opened, choices in eligible_pairs(fleet):
            if name[0] != "plain":
                continue
            current, overdue, next_deadline = profile(dep, name, opened, choices, day)
            if not choices.closing(current):
                continue
            valid_through = min(valid_through, next_deadline)
            members = profiles.setdefault(name, {}).setdefault((current, overdue), [])
            members.append((ident, dep.settings["criticality"]))
        for name, rows in profiles.items():
            choices = fleet.patch_choices[name]
            for key, gains in choices.score(rows):
                gain, index = max((gain, index) for index, gain in gains.items())
                candidates.extend((-gain * criticality, ident, name, choices.versions[index])
                                  for ident, criticality in rows[key])
        candidates.sort()
        by_weekday = [[] for _ in range(7)]
        for loss, ident, name, target in candidates:
            row = loss, ident, name, target
            for weekday in fleet.deployments[ident].settings["windows"]:
                by_weekday[weekday].append(row)
        cached = fleet.patch_rank = day, valid_through, by_weekday

    return (row for row in cached[2][day % 7] if not fleet.deployments[row[1]].frozen(day))


def profile(dep, name, opened, choices, day):
    previous = dep.patch_targets.get(name)
    if previous is None or previous[0] is not choices:
        deadlines, prefixes = choices.cohorts(tuple(opened.items()))
        previous = dep.patch_targets[name] = choices, deadlines, prefixes
    _, deadlines, prefixes = previous
    age = bisect_left(deadlines, day)
    following = deadlines[age] if age < len(deadlines) else float("inf")
    return choices.indices[order(name[0], dep.packages[name])], prefixes[age], following


class SharedChoices:
    def __init__(self, choices, profiles):
        self.choices = choices
        self.remaining = {}
        self.purchased = set()
        self.targets = {}
        self.fallbacks = {}
        for key, gains in choices.score(profiles):
            members = profiles[key]
            weight = sum(criticality for _, criticality in members)
            benefits = {index: gain * weight for index, gain in gains.items() if gain >= 0}
            self.remaining[key] = members, benefits
            for index, gain in benefits.items():
                target = self.targets.setdefault(index, [0, 0, set()])
                target[0] += gain
                target[1] += len(members)
                target[2].add(key)
            if not benefits:
                self.fallbacks[key] = max((gain * weight, index) for index, gain in gains.items())

    def next(self):
        if self.targets:
            gain, _, index = max((gain, count, index)
                                 for index, (gain, count, _) in self.targets.items())
            return -gain, index, None
        if self.fallbacks:
            (gain, index), key = max((option, key) for key, option in self.fallbacks.items())
            return -gain, index, key

    def choose(self, index, fallback):
        selected = []
        if fallback is None:
            keys = tuple(self.targets[index][2])
        else:
            keys = (fallback,)
            del self.fallbacks[fallback]
        for key in keys:
            members, benefits = self.remaining.pop(key)
            selected.extend(ident for ident, _ in members)
            for index, gain in benefits.items():
                target = self.targets[index]
                target[0] -= gain
                target[1] -= len(members)
                target[2].remove(key)
                if not target[2]:
                    del self.targets[index]
        return sorted(selected)


def upgrades(fleet, day, slots):
    if slots == 0:
        return []
    plain = iter(plain_candidates(fleet, day))
    candidate = next(plain, None)
    profiles = {}
    for ident, dep, name, opened, choices in eligible_pairs(fleet, day % 7):
        if name[0] == "plain" or dep.frozen(day):
            continue
        current, overdue, _ = profile(dep, name, opened, choices, day)
        if choices.closing(current):
            members = profiles.setdefault(name, {}).setdefault((current, overdue), [])
            members.append((ident, dep.settings["criticality"]))
    groups = {name: SharedChoices(fleet.patch_choices[name], rows) for name, rows in profiles.items()}
    heap = []

    def enqueue(name):
        option = groups[name].next()
        if option is not None:
            loss, index, fallback = option
            heappush(heap, (loss, name, index, fallback))

    for name in groups:
        enqueue(name)
    result = []
    while slots:
        if candidate is not None and (not heap or candidate[0] < heap[0][0]):
            _, ident, name, target = candidate
            deployments = [ident]
            candidate = next(plain, None)
            slots -= 1
        elif heap:
            _, name, index, fallback = heappop(heap)
            group = groups[name]
            target = group.choices.versions[index]
            deployments = group.choose(index, fallback)
            if index not in group.purchased:
                slots -= 1
                group.purchased.add(index)
            if slots:
                enqueue(name)
        else:
            break
        result.extend({"deployment_id": ident, "ecosystem": name[0], "package": name[1],
                       "version": target} for ident in deployments)
    return result


def validate_targets(fleet, day, slots, groups):
    """Validate a stored plan's canonical target groups against live replay state."""
    selected = {}
    charged = set()
    plain_slots = 0
    weekday = day % 7
    for package, spelling, deployments in groups:
        target = version(package[0], spelling)
        require(target in fleet.releases.get(package, ()) and target not in fleet.yanked[package],
                "Invalid stored target")
        plain = package[0] == "plain"
        if not plain:
            charged.add((package, target))
        older = set()
        for ident in deployments:
            installation = selected.get(ident)
            if installation is None:
                dep = fleet.deployments.get(ident)
                require(dep is not None and weekday in dep.settings["windows"] and not dep.frozen(day),
                        "Invalid stored window")
                installation = selected[ident] = dep, set()
            dep, chosen = installation
            require(package not in chosen, "Duplicate stored upgrade")
            chosen.add(package)
            installed = dep.packages.get(package)
            if installed not in older:
                require(installed is not None and target > order(package[0], installed),
                        "Invalid stored target")
                older.add(installed)
            if plain:
                plain_slots += 1
    used = plain_slots + len(charged)
    require(used <= slots, "Invalid stored slot count")
    if used < slots:
        for ident, dep, name, _, choices in eligible_pairs(fleet, weekday):
            if (ident not in selected or name not in selected[ident][1]) and not dep.frozen(day):
                require(not choices.closing(choices.indices[order(name[0], dep.packages[name])]),
                        "Stored plan has an unfilled actionable slot")
