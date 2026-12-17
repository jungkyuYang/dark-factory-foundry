"""Multi-day risk-minimizing planner with shared slots, dependencies, acceptances, and team reliability."""

from bisect import bisect_left
from collections import defaultdict
from heapq import heappop, heappush
from itertools import accumulate

from dependencies import Model, bits, index
from validation import require, version
from versions import order

GAMMA = 0.90
INV_ONE_MINUS_GAMMA = 1.0 / (1.0 - GAMMA)
GAMMA_POW = tuple(GAMMA ** k for k in range(64))


def geometric_sum(start, end):
    """Exact sum of GAMMA**k for k in [start, end) with 0 <= start <= end < 64."""
    if start >= end:
        return 0.0
    return (GAMMA_POW[start] - GAMMA_POW[end]) * INV_ONE_MINUS_GAMMA


def next_window_gap(dep, day, cap=35):
    """Days until deployment's next unfrozen maintenance window after `day`."""
    windows = dep.settings["windows"]
    for step in range(1, cap + 1):
        t = day + step
        if t % 7 in windows and not dep.frozen(t):
            return step
    return cap


def team_reliability(fleet, day):
    """Estimate per-team probability of carrying out today's upgrades from recent plans."""
    if not fleet.recent_plans:
        return {}
    stats = {}  # team_id -> [w_att, w_ok, y_att, y_ok, recent2_att, recent2_ok]
    for plan_day, targets in fleet.recent_plans:
        age = day - plan_day
        if age <= 0 or age > 3:
            continue
        decay = 1.0 if age == 1 else (0.5 if age == 2 else 0.2)
        for dep_id, pkg, target_ord in targets:
            dep = fleet.deployments.get(dep_id)
            if dep is None:
                continue
            team = dep.settings["team_id"]
            row = stats.get(team)
            if row is None:
                row = stats[team] = [0.0, 0.0, 0, 0, 0, 0]
            current_ver = dep.packages.get(pkg)
            succeeded = current_ver is not None and order(pkg[0], current_ver) >= target_ord
            row[0] += decay
            if succeeded:
                row[1] += decay
            if age == 1:
                row[2] += 1
                if succeeded:
                    row[3] += 1
            if age <= 2:
                row[4] += 1
                if succeeded:
                    row[5] += 1
    total_ok = sum(row[1] for row in stats.values())
    if total_ok == 0.0:
        # No fleet-wide scan observations yet for recent plans; stay neutral.
        return {}
    probs = {}
    for team, (w_att, w_ok, y_att, y_ok, r2_att, r2_ok) in stats.items():
        if y_att > 0 and y_ok > 0:
            probs[team] = max(0.85, (1.8 + w_ok) / (2.0 + w_att))
        elif y_att >= 2 and y_ok == 0:
            probs[team] = max(0.08, 0.5 / (1.0 + 2.0 * y_att))
        elif r2_att >= 3 and r2_ok == 0:
            probs[team] = max(0.10, 0.6 / (1.0 + 1.5 * r2_att))
        else:
            probs[team] = max(0.25, min(0.95, (1.8 + w_ok) / (2.0 + w_att)))
    return probs


def exposure_horizon_weight(adv, opened_day, day, gap, extra, until):
    """Expected criticality-normalized risk over [day, day + gap + extra) for one exposure."""
    sev = adv.view["severity"]
    if adv.exploited_day is not None:
        base = 10.0 * sev
    else:
        # Factor exploitation likelihood (per mille) into expected multi-day risk
        # (including latent risk of late-flagged exploits).
        base = sev * (1.0 + 5.5 * (adv.view["likelihood"] / 1000.0))
    due = opened_day + adv.interval
    active_start = day if until is None else max(day, until + 1)

    # Full weight during unavoidable wait [day, day + gap)
    end1 = day + gap
    if active_start < end1:
        ok1 = max(0, min(end1, due + 1) - active_start)
        over1 = (end1 - active_start) - ok1
        total = ok1 + 5.0 * over1
    else:
        total = 0.0

    # Geometrically discounted continuation over [day + gap, day + gap + extra)
    if extra > 0:
        s2 = max(end1, active_start)
        end2 = end1 + extra
        if s2 < end2:
            split = max(s2, min(end2, due + 1))
            ok_sum = geometric_sum(s2 - end1, split - end1)
            over_sum = geometric_sum(split - end1, end2 - end1)
            total += 0.70 * (ok_sum + 5.0 * over_sum)
    return base * total


class PackageChoices:
    def __init__(self, releases, advisories, yanked):
        numbers = sorted(releases)
        self.versions = [releases[number] for number in numbers]
        self.indices = {number: idx for idx, number in enumerate(numbers)}
        self.available = ((1 << len(numbers)) - 1) ^ sum(
            1 << self.indices[number] for number in yanked)
        self.advisories = {}  # aid -> (affected_mask, spans, adv_obj)
        for aid, adv in sorted(advisories.items()):
            spans = []
            affected = 0
            for start, end in adv.ranges:
                left, right = bisect_left(numbers, start), bisect_left(numbers, end)
                if left < right:
                    spans.append((left, right))
                    affected |= ((1 << right) - 1) ^ ((1 << left) - 1)
            self.advisories[aid] = (affected, spans, adv)
        self.affected_all = set(mask for mask, _, _ in self.advisories.values())
        self.options = {}
        self.count = len(numbers)

    def closing(self, current):
        if current not in self.options:
            current_bit = 1 << current
            newer = self.available & -(current_bit << 1)
            closes = 0
            for affected in self.affected_all:
                if affected & current_bit:
                    closes |= newer & ~affected
                    if closes == newer:
                        break
            self.options[current] = closes
        return self.options[current]

    def closing_for(self, current, aids):
        current_bit = 1 << current
        newer = self.available & -(current_bit << 1)
        closes = 0
        for aid in aids:
            affected = self.advisories[aid][0]
            if affected & current_bit:
                closes |= newer & ~affected
                if closes == newer:
                    break
        return closes

    def horizon_risks(self, dep, opened, day, gap, extra=18):
        """Compute expected multi-day risk at every release index for (dep, package)."""
        deltas = [0.0] * self.count
        for aid, (_, spans, adv) in self.advisories.items():
            if not spans:
                continue
            oday = opened[aid] if aid in opened else day
            until = dep.accepted_until(aid, day)
            w = exposure_horizon_weight(adv, oday, day, gap, extra, until)
            if w == 0.0:
                continue
            for left, right in spans:
                deltas[left] += w
                if right < self.count:
                    deltas[right] -= w
        return tuple(accumulate(deltas))


def choices_for(fleet, name):
    if name not in fleet.patch_choices:
        fleet.patch_choices[name] = PackageChoices(
            fleet.releases[name], fleet.active_by_package[name], fleet.yanked[name])
    return fleet.patch_choices[name]


def unaccepted_open(dep, opened, day):
    if not dep.acceptances:
        return None
    return [aid for aid in opened if dep.accepted_until(aid, day) is None]


def closing_mask(dep, opened, choices, installed, day):
    unacc = unaccepted_open(dep, opened, day)
    if unacc is None:
        return choices.closing(installed)
    if not unacc:
        return 0
    if len(unacc) == len(opened):
        return choices.closing(installed)
    return choices.closing_for(installed, unacc)


def independent_upgrades(fleet, day, slots):
    """Fast multi-day optimizer when no package requirements exist."""
    if slots == 0:
        return []
    weekday = day % 7
    reliability = team_reliability(fleet, day)
    plain_items = []
    shared_members = defaultdict(list)

    for ident in fleet.deployment_ids:
        dep = fleet.deployments[ident]
        if not dep.open or weekday not in dep.settings["windows"] or dep.frozen(day):
            continue
        gap = next_window_gap(dep, day)
        scale = dep.settings["criticality"] * reliability.get(dep.settings["team_id"], 0.90)
        for name, opened in dep.open.items():
            choices = choices_for(fleet, name)
            installed = choices.indices[order(name[0], dep.packages[name])]
            allowed = closing_mask(dep, opened, choices, installed, day)
            if not allowed:
                continue
            risks = choices.horizon_risks(dep, opened, day, gap)
            cur_risk = risks[installed]
            if name[0] == "plain":
                best_j = max((index(b) for b in bits(allowed)),
                             key=lambda j: (cur_risk - risks[j], j))
                gain = (cur_risk - risks[best_j]) * scale
                plain_items.append((-gain, ident, name, choices.versions[best_j]))
            else:
                shared_members[name].append((ident, scale, installed, allowed, risks, cur_risk))

    plain_items.sort()
    plain_iter = iter(plain_items)
    next_plain = next(plain_iter, None)

    shared_state = {}
    heap = []
    for name, members in shared_members.items():
        choices = fleet.patch_choices[name]
        remaining = {}
        targets = {}
        fallbacks = {}
        for ident, scale, installed, allowed, risks, cur_risk in members:
            benefits = {}
            best_all = None
            for b in bits(allowed):
                j = index(b)
                g = (cur_risk - risks[j]) * scale
                if best_all is None or (g, j) > best_all:
                    best_all = (g, j)
                if g >= 0.0:
                    benefits[j] = g
            remaining[ident] = benefits
            if benefits:
                for j, g in benefits.items():
                    t = targets.get(j)
                    if t is None:
                        targets[j] = [g, 1, {ident}]
                    else:
                        t[0] += g
                        t[1] += 1
                        t[2].add(ident)
            else:
                fallbacks[ident] = best_all
        shared_state[name] = (choices, remaining, targets, fallbacks, set())

        if targets:
            best_j = max(targets, key=lambda j: (targets[j][0], targets[j][1], j))
            heappush(heap, (-targets[best_j][0], name, best_j, None))
        elif fallbacks:
            best_dep = max(fallbacks, key=lambda d: (fallbacks[d][0], d))
            heappush(heap, (-fallbacks[best_dep][0], name, fallbacks[best_dep][1], best_dep))

    result = []
    while slots:
        if next_plain is not None and (not heap or next_plain[0] < heap[0][0]):
            _, ident, name, target = next_plain
            next_plain = next(plain_iter, None)
            slots -= 1
            result.append({"deployment_id": ident, "ecosystem": name[0],
                           "package": name[1], "version": target})
        elif heap:
            _, name, j, fb_dep = heappop(heap)
            choices, remaining, targets, fallbacks, purchased = shared_state[name]
            if fb_dep is None:
                if j not in targets:
                    if targets:
                        bj = max(targets, key=lambda k: (targets[k][0], targets[k][1], k))
                        heappush(heap, (-targets[bj][0], name, bj, None))
                    elif fallbacks:
                        bd = max(fallbacks, key=lambda d: (fallbacks[d][0], d))
                        heappush(heap, (-fallbacks[bd][0], name, fallbacks[bd][1], bd))
                    continue
                chosen_deps = sorted(targets[j][2])
            else:
                if fb_dep not in fallbacks:
                    continue
                chosen_deps = [fb_dep]
                del fallbacks[fb_dep]
            for dep_id in chosen_deps:
                benefits = remaining.pop(dep_id)
                for tj, tg in benefits.items():
                    t = targets[tj]
                    t[0] -= tg
                    t[1] -= 1
                    t[2].remove(dep_id)
                    if not t[2]:
                        del targets[tj]
            if j not in purchased:
                slots -= 1
                purchased.add(j)
            target = choices.versions[j]
            result.extend({"deployment_id": dep_id, "ecosystem": name[0],
                           "package": name[1], "version": target} for dep_id in chosen_deps)
            if slots:
                if targets:
                    bj = max(targets, key=lambda k: (targets[k][0], targets[k][1], k))
                    heappush(heap, (-targets[bj][0], name, bj, None))
                elif fallbacks:
                    bd = max(fallbacks, key=lambda d: (fallbacks[d][0], d))
                    heappush(heap, (-fallbacks[bd][0], name, fallbacks[bd][1], bd))
        else:
            break

    for name, (choices, remaining, _, _, purchased) in shared_state.items():
        if not purchased or not remaining:
            continue
        for dep_id, benefits in list(remaining.items()):
            best = max(((benefits[j], j) for j in purchased if j in benefits), default=None)
            if best is not None and best[0] > 0.0:
                result.append({"deployment_id": dep_id, "ecosystem": name[0],
                               "package": name[1], "version": choices.versions[best[1]]})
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
    """Choose coordinated multi-day risk reductions, piggyback free shared slots, then prove Rule 4."""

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
        self.scales = {}
        self.gaps = {}
        self.bundles = {}
        self.relaxed_models = {}
        self.relaxed_results = {}
        reliability = team_reliability(fleet, day)
        weekday = day % 7
        for ident in fleet.deployment_ids:
            dep = fleet.deployments[ident]
            if not dep.open or weekday not in dep.settings["windows"] or dep.frozen(day):
                continue
            actionable = {}
            for name, opened in dep.open.items():
                choices = choices_for(fleet, name)
                ver = order(name[0], dep.packages[name])
                installed = choices.indices[ver]
                closes = closing_mask(dep, opened, choices, installed, day)
                if closes:
                    actionable[name] = (opened, choices, closes, installed)
            if not actionable:
                continue
            model = model_for(fleet, dep)
            gap = next_window_gap(dep, day)
            self.gaps[ident] = gap
            self.scales[ident] = dep.settings["criticality"] * reliability.get(dep.settings["team_id"], 0.90)
            closers = {}
            for name, (opened, choices, closes, installed) in sorted(actionable.items()):
                i = model.positions[name]
                closes &= model.domains[i]
                if closes:
                    closers[i] = closes
                    risks = choices.horizon_risks(dep, opened, day, gap)
                    self.scores[ident, i] = (risks[installed], risks)
            if closers:
                self.models[ident] = model
                self.closers[ident] = closers

    def evaluate(self, ident, dep, name, opened, choices):
        gap = self.gaps.get(ident)
        if gap is None:
            gap = self.gaps[ident] = next_window_gap(dep, self.day)
        installed = choices.indices[order(name[0], dep.packages[name])]
        risks = choices.horizon_risks(dep, opened, self.day, gap)
        return risks[installed], risks

    def free(self, model, group):
        if model.names[group[0]][0] == "plain":
            return {}
        return {i: self.purchased_masks[model.names[i]] for i in group
                if model.names[i] in self.purchased_masks}

    def buy(self, moves):
        bought = []
        for name, number in moves:
            if (name, number) not in self.purchased:
                i = self.fleet.catalog.lookup[name][number]
                self.purchased_masks[name] = self.purchased_masks.get(name, 0) | (1 << i)
                self.purchased.add((name, number))
                bought.append((name, number))
        return bought

    def gain(self, ident, model, i, target):
        score = self.scores.get((ident, i))
        if score is None:
            dep = self.fleet.deployments[ident]
            name = model.names[i]
            score = self.evaluate(ident, dep, name, dep.open.get(name, {}), choices_for(self.fleet, name))
            self.scores[ident, i] = score
        current, risks = score
        return current - risks[target]

    def offers(self):
        buckets = defaultdict(list)
        bundle_budget = 220
        for ident, model in self.models.items():
            scale = self.scales[ident]
            closing = self.closers[ident]
            for i in closing:
                mask = closing[i]
                _, risks = self.scores[ident, i]
                private = model.names[i][0] == "plain"
                direct = mask & model.direct[i]
                if direct:
                    if private:
                        best_j = min((index(b) for b in bits(direct)), key=lambda j: (risks[j], -j))
                        offers = [{i: best_j}]
                    else:
                        top_js = sorted((index(b) for b in bits(direct)),
                                        key=lambda j: (risks[j], -j))[:6]
                        offers = [{i: j} for j in top_js]
                else:
                    offers = []
                coordinated = mask & ~model.direct[i]
                if coordinated:
                    best_target = min((index(b) for b in bits(coordinated)), key=lambda j: (risks[j], -j))
                    cache_key = model, i, coordinated, best_target
                    if bundle_budget or cache_key in self.bundles:
                        if cache_key not in self.bundles:
                            bundle_budget -= 1
                            targets = sorted(bits(coordinated), key=lambda b: (risks[index(b)], -b))
                            self.bundles[cache_key] = model.search(
                                i, coordinated, {}, {}, self.room, {i: targets}, branch_limit=24)
                        if self.bundles[cache_key]:
                            offers.append(self.bundles[cache_key])
                for offer in offers:
                    moves = tuple(sorted((model.names[k], model.numbers[k][j])
                                         for k, j in offer.items()))
                    raw_gain = sum(self.gain(ident, model, k, j) for k, j in offer.items())
                    key = moves, ident if private else ""
                    buckets[key].append((ident, offer, raw_gain * scale))
        return buckets

    def choose(self, buckets):
        """Lazy-greedy marginal allocation with dynamic re-promotion on shared cost drops."""
        queue = []
        entries = {}  # id -> [moves, private, members, active_bool, gen]
        move_index = defaultdict(list)  # move -> [entry_id, ...]
        seq_id = 0

        for (moves, private), members in buckets.items():
            unique = {}
            for ident, offer, g in members:
                if ident not in unique or g > unique[ident][1]:
                    unique[ident] = (offer, g)
            nonnegative = {ident: pair for ident, pair in unique.items() if pair[1] >= 0.0}
            if nonnegative:
                unique = nonnegative
                total_gain = sum(pair[1] for pair in unique.values())
            else:
                best_id = max(unique, key=lambda d: (unique[d][1], d))
                total_gain = unique[best_id][1]
                unique = {best_id: unique[best_id]}
            eid = seq_id
            seq_id += 1
            entries[eid] = [moves, private, unique, True, 0]
            if not private and len(moves) > 1:
                for m in moves:
                    move_index[m].append(eid)
            heappush(queue, (-total_gain / len(moves), -total_gain, eid, 0))

        while queue:
            neg_rate, _, eid, gen = heappop(queue)
            entry = entries[eid]
            if not entry[3] or entry[4] != gen:
                continue
            moves, private, members, _, _ = entry

            if private:
                ident, (offer, _) = next(iter(members.items()))
                fixed = self.selected[ident]
                if any(i in fixed and fixed[i] != j for i, j in offer.items()):
                    entry[3] = False
                    continue
                added = {i: j for i, j in offer.items() if i not in fixed}
                if not added:
                    entry[3] = False
                    continue
                cost = len(added)
                if cost > self.room:
                    entry[3] = False
                    continue
                model = self.models[ident]
                if fixed and any(nb in fixed for k in added for nb in model.arcs[k]):
                    if not model.legal(fixed | added):
                        entry[3] = False
                        continue
                live_gain = sum(self.gain(ident, model, k, j) for k, j in added.items()) * self.scales[ident]
                new_neg_rate = -live_gain / cost
                if queue and new_neg_rate > queue[0][0] + 1e-9:
                    entry[2] = {ident: (added, live_gain)}
                    entry[4] += 1
                    heappush(queue, (new_neg_rate, -live_gain, eid, entry[4]))
                    continue
                fixed.update(added)
                self.room -= cost
                entry[3] = False
                continue

            # Shared (non-plain) offer
            cost = sum(move not in self.purchased for move in moves)
            if cost > self.room:
                continue
            applicable = {}
            live_gain = 0.0
            for ident, (offer, orig_g) in members.items():
                fixed = self.selected[ident]
                if any(i in fixed and fixed[i] != j for i, j in offer.items()):
                    continue
                added = {i: j for i, j in offer.items() if i not in fixed}
                if not added:
                    continue
                model = self.models[ident]
                if fixed and any(nb in fixed for k in added for nb in model.arcs[k]):
                    if not model.legal(fixed | added):
                        continue
                g = orig_g if len(added) == len(offer) else (
                    sum(self.gain(ident, model, k, j) for k, j in added.items()) * self.scales[ident])
                if g >= 0.0 or len(members) == 1:
                    applicable[ident] = (added, g)
                    live_gain += g
            if not applicable:
                entry[3] = False
                continue
            if cost > 0:
                new_neg_rate = -live_gain / cost
                if queue and new_neg_rate > queue[0][0] + 1e-9:
                    entry[2] = applicable
                    entry[4] += 1
                    heappush(queue, (new_neg_rate, -live_gain, eid, entry[4]))
                    continue
            for ident, (added, _) in applicable.items():
                self.selected[ident].update(added)
            entry[3] = False
            if cost > 0:
                bought = self.buy(moves)
                self.room -= cost
                # Promote multi-move shared bundles whose marginal slot cost just decreased!
                promoted = set()
                for m in bought:
                    for other_id in move_index.get(m, ()):
                        if other_id in promoted:
                            continue
                        other = entries[other_id]
                        if not other[3]:
                            continue
                        promoted.add(other_id)
                        o_moves, _, o_members, _, _ = other
                        o_cost = sum(x not in self.purchased for x in o_moves)
                        if o_cost <= self.room:
                            o_gain = sum(pair[1] for pair in o_members.values())
                            other[4] += 1
                            rate = -1e18 if o_cost == 0 else (-o_gain / o_cost)
                            heappush(queue, (rate, -o_gain, other_id, other[4]))

    def piggyback(self):
        """Apply zero-cost positive-gain upgrades (direct or coordinated) on purchased shared releases."""
        if not self.purchased_masks:
            return
        for ident, model in self.models.items():
            fixed = self.selected[ident]
            scale = self.scales[ident]
            for i in self.closers[ident]:
                if i in fixed:
                    continue
                name = model.names[i]
                if name[0] == "plain":
                    continue
                free_mask = self.purchased_masks.get(name, 0) & model.domains[i] & ~model.current[i]
                if not free_mask:
                    continue
                # Try direct 1-package free upgrade first
                best = None
                for b in bits(free_mask):
                    j = index(b)
                    g = self.gain(ident, model, i, j) * scale
                    if g > 0.0 and (best is None or (g, j) > best):
                        if model.legal(fixed | {i: j}):
                            best = (g, j)
                if best is not None:
                    fixed[i] = best[1]
                    continue
                # Try 0-cost coordinated bundle using already-purchased shared releases
                group = model.components[i]
                if len(group) > 1:
                    free = self.free(model, group)
                    extra = model.search(i, free_mask, fixed, free, 0, branch_limit=12)
                    if extra is not None:
                        bundle_gain = sum(self.gain(ident, model, k, j) for k, j in extra.items()) * scale
                        if bundle_gain > 0.0:
                            fixed.update(extra)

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
                _, risks = self.scores[ident, i]
                best_j = min((index(b) for b in bits(direct)), key=lambda j: (risks[j], -j))
                return {i: best_j}
            if len(group) > 1:
                infeasible, witness = self.relaxed_extension(model, group, i, allowed, free)
                if infeasible or witness is not None:
                    return witness
        result = model.search(i, allowed, fixed, free, self.room)
        if result is None and len(blocked) < 128:
            blocked.add(key)
        return result

    def relaxed_extension(self, model, group, seed, allowed, free):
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
        ordered_ids = sorted(
            self.closers,
            key=lambda ident: (
                -max(self.scores[ident, i][0] for i in self.closers[ident]) * self.scales[ident],
                ident,
            ),
        )
        while self.room:
            purchased = len(self.purchased)
            for ident in ordered_ids:
                closers = self.closers[ident]
                model, fixed = self.models[ident], self.selected[ident]
                changed = True
                while changed and self.room:
                    changed = False
                    for i in sorted(closers, key=lambda idx: -self.scores[ident, idx][0]):
                        if i in fixed:
                            continue
                        extra = self.extension(ident, i, closers[i])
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
    plan.piggyback()
    plan.saturate()
    plan.piggyback()
    return plan.result()


def validate_targets(fleet, day, slots, groups, prior=False):
    """Validate a stored plan's canonical target groups against live replay state."""
    selected = {}
    charged = set()
    plain_slots = 0
    weekday = day % 7
    recorded = []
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
            recorded.append((ident, package, target))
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
        for ident in fleet.deployment_ids:
            dep = fleet.deployments[ident]
            if not dep.open or weekday not in dep.settings["windows"] or dep.frozen(day):
                continue
            for name, opened in dep.open.items():
                if ident not in selected or name not in selected[ident][1]:
                    choices = choices_for(fleet, name)
                    installed = choices.indices[order(name[0], dep.packages[name])]
                    require(not closing_mask(dep, opened, choices, installed, day),
                            "Stored plan has an unfilled actionable slot")
    return recorded
