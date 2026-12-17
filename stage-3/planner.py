"""Rank plain upgrades and allocate shared release slots by fleet risk reduction."""

from bisect import bisect_left
from collections import defaultdict
from functools import lru_cache
from heapq import heappop, heappush
from itertools import accumulate
from operator import or_
from struct import Struct

from dependencies import Model, bits, index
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
        self.risks = lru_cache(maxsize=64)(self.risk_vector)

    def risk_vector(self, overdue):
        deltas = self.deltas.copy()
        for bit in bits(overdue):
            _, spans, weight = self.contributions[index(bit)]
            for left, right in spans:
                deltas[left] += 4 * weight
                if right < len(deltas):
                    deltas[right] -= 4 * weight
        return tuple(accumulate(deltas))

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


def choices_for(fleet, name):
    if name not in fleet.patch_choices:
        fleet.patch_choices[name] = PackageChoices(
            fleet.releases[name], fleet.by_package[name], fleet.yanked[name])
    return fleet.patch_choices[name]


def eligible_pairs(fleet, weekday=None):
    for ident in fleet.deployment_ids:
        deployment = fleet.deployments[ident]
        if weekday is not None and weekday not in deployment.settings["windows"]:
            continue
        for name, opened in deployment.open.items():
            yield ident, deployment, name, opened, choices_for(fleet, name)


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


def independent_upgrades(fleet, day, slots):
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


def model_for(fleet, dep):
    return inventory_model(fleet, tuple(sorted(dep.packages.items())))


def inventory_model(fleet, inventory):
    model = fleet.plan_models.get(inventory)
    if model is None:
        model = Model(fleet, inventory)
        if len(fleet.plan_models) >= 512:
            fleet.plan_models.pop(next(iter(fleet.plan_models)))
        fleet.plan_models[inventory] = model
    return model


class DayPlanner:
    """Choose coordinated risk reductions, then exhaust legal extensions."""

    def __init__(self, fleet, day, slots):
        self.fleet = fleet
        self.day = day
        self.room = slots
        self.selected = defaultdict(dict)
        self.purchased = set()
        self.purchased_masks = {}
        self.models = {}
        self.closers = {}
        self.scores = {}
        self.bundles = {}
        self.relaxed_models = {}
        self.relaxed_results = {}
        for ident in fleet.deployment_ids:
            dep = fleet.deployments[ident]
            if not dep.open or day % 7 not in dep.settings["windows"] or dep.frozen(day):
                continue
            actionable = {}
            for name, opened in dep.open.items():
                choices = choices_for(fleet, name)
                version = order(name[0], dep.packages[name])
                installed = choices.indices[version]
                closes = choices.closing(installed)
                if closes:
                    actionable[name] = (opened, choices, closes)
            if not actionable:
                continue
            model = model_for(fleet, dep)
            closers = {}
            for name, (opened, choices, closes) in sorted(actionable.items()):
                i = model.positions[name]
                closes &= model.domains[i]
                if closes:
                    closers[i] = closes
                    self.scores[ident, i] = self.evaluate(dep, name, opened, choices)
            if closers:
                self.models[ident] = model
                self.closers[ident] = closers

    def evaluate(self, dep, name, opened, choices):
        current, overdue, _ = profile(dep, name, opened, choices, self.day)
        risks = choices.risks(overdue)
        return risks[current], risks

    def free(self, model, group):
        if model.names[group[0]][0] == "plain":
            return {}
        return {i: self.purchased_masks[model.names[i]] for i in group
                if model.names[i] in self.purchased_masks}

    def buy(self, moves):
        for name, number in moves:
            if (name, number) not in self.purchased:
                i = self.fleet.catalog.lookup[name][number]
                self.purchased_masks[name] = self.purchased_masks.get(name, 0) | (1 << i)
                self.purchased.add((name, number))

    def gain(self, ident, model, i, target):
        score = self.scores.get((ident, i))
        if score is None:
            dep = self.fleet.deployments[ident]
            name = model.names[i]
            score = self.evaluate(dep, name, dep.open.get(name, {}), choices_for(self.fleet, name))
            self.scores[ident, i] = score
        current, risks = score
        return current - risks[target]

    def offers(self):
        buckets = defaultdict(list)
        ranked_direct = {}
        # Bound only discretionary scoring. The final feasibility pass
        # considers every closing value, including alternatives to these offers.
        bundle_budget = 160
        for ident, model in self.models.items():
            dep = self.fleet.deployments[ident]
            closing = self.closers[ident]
            for i in closing:
                mask = closing[i]
                _, risks = self.scores[ident, i]
                private = model.names[i][0] == "plain"
                direct = mask & model.direct[i]
                ranked_key = direct, id(risks), private
                if ranked_key not in ranked_direct:
                    ranked_direct[ranked_key] = sorted(
                        (index(b) for b in bits(direct)), key=lambda j: (risks[j], -j))[:1 if private else 4]
                offers = [{i: j} for j in ranked_direct[ranked_key]]
                coordinated = mask & ~model.direct[i]
                cache_key = model, i, coordinated, risks
                if coordinated and (bundle_budget or cache_key in self.bundles):
                    if cache_key not in self.bundles:
                        bundle_budget -= 1
                        targets = sorted(bits(coordinated), key=lambda b: (risks[index(b)], -b))
                        self.bundles[cache_key] = model.search(
                            i, coordinated, {}, {}, self.room, {i: targets}, branch_limit=20)
                    if self.bundles[cache_key]:
                        offers.append(self.bundles[cache_key])
                for offer in offers:
                    moves = tuple(sorted((model.names[k], model.numbers[k][j])
                                         for k, j in offer.items()))
                    gain = sum(self.gain(ident, model, k, j) for k, j in offer.items())
                    key = moves, ident if private else ""
                    buckets[key].append((ident, offer, gain * dep.settings["criticality"]))
        return buckets

    def choose(self, buckets):
        queue = []
        for (moves, private), members in buckets.items():
            unique = {}
            for ident, offer, gain in members:
                unique[ident] = offer, gain
            # Shared targets benefit from installing on all profitable members.
            gain = sum(max(0, gain) for _, gain in unique.values())
            nonnegative = {ident: pair for ident, pair in unique.items() if pair[1] >= 0}
            if nonnegative:
                unique = nonnegative
            else:
                ident = max(unique, key=lambda ident: (unique[ident][1], ident))
                gain = unique[ident][1]
                unique = {ident: unique[ident]}
            heappush(queue, (-gain / len(moves), -gain, moves, private, unique))
        while queue:
            _, _, moves, private, members = heappop(queue)
            cost = len(moves) if private else sum(move not in self.purchased for move in moves)
            if cost > self.room:
                continue
            applied = False
            for ident, (offer, _) in members.items():
                fixed = self.selected[ident]
                if any(i in fixed and fixed[i] != j for i, j in offer.items()):
                    continue
                added = {i: j for i, j in offer.items() if i not in fixed}
                if not added:
                    continue
                model = self.models[ident]
                if not model.legal(fixed | added):
                    continue
                if private:
                    cost = len(added)
                self.selected[ident].update(added)
                applied = True
            if applied:
                if not private:
                    self.buy(moves)
                self.room -= cost

    def extension(self, ident, i, allowed):
        model = self.models[ident]
        fixed = self.selected[ident]
        group = model.components[i]
        free = self.free(model, group)
        relevant = tuple((j, fixed[j]) for j in group if j in fixed)
        key = i, allowed, relevant, tuple(free.items()), self.room
        blocked = model.infeasible
        if key in blocked:
            return None
        if not relevant:
            direct = allowed & model.direct[i]
            if not self.room:
                direct &= free.get(i, 0)
            if direct:
                return {i: index(direct)}
            if len(group) > 1:
                infeasible, witness = self.relaxed_extension(model, group, i, allowed, free)
                if infeasible or witness is not None:
                    return witness
        result = model.search(i, allowed, fixed, free, self.room)
        if result is None and len(blocked) < 128:
            blocked.add(key)
        return result

    def relaxed_extension(self, model, group, seed, allowed, free):
        """Reuse a proof or witness across equivalent installed versions.

        Replacing an unchanged version with its oldest equivalent preserves
        every dependency check and can only add upgrade options. A witness
        from the larger domain must still pass the original deployment's checks.
        """
        key = model, group
        if key not in self.relaxed_models:
            inventory = tuple((model.names[i], model.earliest_equivalent(i)) for i in group)
            self.relaxed_models[key] = inventory_model(self.fleet, inventory)
        relaxed = self.relaxed_models[key]
        local_seed = relaxed.positions[model.names[seed]]
        local_free = {relaxed.positions[model.names[i]]: mask for i, mask in free.items()}
        proof_key = relaxed, local_seed, allowed, tuple(local_free.items()), self.room
        cached = self.relaxed_results.get(proof_key)
        if cached is None:
            possible = relaxed.capacity_possible(local_seed, allowed, local_free, self.room)
            witness = relaxed.search(local_seed, allowed, {}, local_free, self.room,
                                     branch_limit=16) if possible else None
            cached = not possible, witness
            if len(self.relaxed_results) < 4096:
                self.relaxed_results[proof_key] = cached
        infeasible, witness = cached
        if witness is not None:
            mapped = {group[i]: target for i, target in witness.items()}
            if model.legal(mapped):
                return False, mapped
        return infeasible, None

    def saturate(self):
        # A new shared purchase can make an earlier, previously unaffordable
        # deployment feasible. A complete unchanged sweep proves Rule 4.
        while self.room:
            purchased = len(self.purchased)
            for ident, closers in self.closers.items():
                model, fixed = self.models[ident], self.selected[ident]
                changed = True
                while changed and self.room:
                    changed = False
                    for i, allowed in closers.items():
                        if i in fixed:
                            continue
                        extra = self.extension(ident, i, allowed)
                        if extra is None:
                            continue
                        if model.names[i][0] == "plain":
                            self.room -= len(extra)
                        else:
                            moves = {(model.names[k], model.numbers[k][j]) for k, j in extra.items()}
                            self.room -= len(moves - self.purchased)
                            self.buy(moves)
                        fixed.update(extra)
                        changed = True
                        if not self.room:
                            break
                if not self.room:
                    break
            if len(self.purchased) == purchased:
                break

    def result(self):
        # Group identical releases to keep replay compact.
        groups = defaultdict(list)
        for ident, selected in self.selected.items():
            if not selected:
                continue
            model = self.models[ident]
            for i, j in selected.items():
                groups[model.names[i], model.spellings[i][j]].append(ident)
        return [{"deployment_id": ident, "ecosystem": kind, "package": name, "version": target}
                for ((kind, name), target), deployments in sorted(groups.items())
                for ident in sorted(deployments)]


def upgrades(fleet, day, slots):
    if not slots:
        return []
    if not fleet.requirements:
        return independent_upgrades(fleet, day, slots)
    plan = DayPlanner(fleet, day, slots)
    plan.choose(plan.offers())
    plan.saturate()
    return plan.result()


def validate_targets(fleet, day, slots, groups, prior=False):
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
                installation = selected[ident] = dep, {}
            dep, chosen = installation
            require(package not in chosen, "Duplicate stored upgrade")
            chosen[package] = target
            installed = dep.packages.get(package)
            if installed not in older:
                require(installed is not None and target > order(package[0], installed),
                        "Invalid stored target")
                older.add(installed)
            if plain:
                plain_slots += 1
    used = plain_slots + len(charged)
    require(used <= slots, "Invalid stored slot count")
    if not prior and fleet.requirements:
        coordinated = DayPlanner(fleet, day, slots - used) if used < slots else None
        for ident, (dep, chosen) in selected.items():
            model = model_for(fleet, dep)
            values = {model.positions[name]: model.lookup[model.positions[name]][target]
                      for name, target in chosen.items()}
            require(model.legal(values), "Invalid stored dependency upgrades")
            if coordinated is not None:
                coordinated.selected[ident].update(values)
        if coordinated is not None:
            if charged:
                coordinated.buy(charged)
            for ident, closers in coordinated.closers.items():
                for i, allowed in closers.items():
                    if i not in coordinated.selected[ident]:
                        require(coordinated.extension(ident, i, allowed) is None,
                                "Stored plan has an unfilled actionable slot")
    elif used < slots:
        for ident, dep, name, _, choices in eligible_pairs(fleet, weekday):
            if (ident not in selected or name not in selected[ident][1]) and not dep.frozen(day):
                require(not choices.closing(choices.indices[order(name[0], dep.packages[name])]),
                        "Stored plan has an unfilled actionable slot")
