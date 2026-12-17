"""Finite domains for simultaneous upgrades of one deployment."""

from bisect import bisect_left
from collections import deque
from itertools import accumulate
from operator import xor

from versions import order


def bits(mask):
    while mask:
        bit = mask & -mask
        yield bit
        mask ^= bit


def index(bit):
    return bit.bit_length() - 1


def directional(versions, rules, target, target_versions):
    """Build both directions of an interval relation as bit sets."""
    limit = len(target_versions)
    outgoing = []
    switches = [0] * (limit + 1)
    for i, number in enumerate(versions):
        bounds = rules.get(number, {}).get(target)
        if bounds is None:
            left, right = 0, limit
        else:
            left, right = (bisect_left(target_versions, bound) for bound in bounds)
        bit = 1 << i
        switches[left] ^= bit
        switches[right] ^= bit
        mask = ((1 << right) - 1) ^ ((1 << left) - 1)
        outgoing.append(mask)
    return outgoing, list(accumulate(switches[:-1], xor))


class Arc:
    def __init__(self, supports):
        self.supports = supports
        groups = {}
        for i, support in enumerate(supports):
            groups[support] = groups.get(support, 0) | (1 << i)
        self.groups = tuple(groups.items())
        self.equivalents = tuple(groups[support] for support in supports)


class Catalog:
    """Version indices and compatibility matrices shared across the fleet."""

    def __init__(self, fleet):
        self.numbers = {}
        self.spellings = {}
        self.lookup = {}
        self.available = {}
        self.arcs = {}
        self.requires = {}
        relations = {}
        connects = set()
        for name, releases in fleet.releases.items():
            numbers = self.numbers[name] = tuple(sorted(releases))
            self.spellings[name] = tuple(releases[number] for number in numbers)
            self.lookup[name] = {number: j for j, number in enumerate(numbers)}
            self.available[name] = sum(1 << j for j, number in enumerate(numbers)
                                       if number not in fleet.yanked[name])
            self.arcs[name] = {}
            required = self.requires[name] = {}
            rules = {}
            for j, number in enumerate(numbers):
                needs = fleet.requirements.get(name, {}).get(number, ())
                if needs:
                    rules[number] = {target: (lo, hi) for target, lo, hi in needs}
                for target, _, _ in needs:
                    required[target] = required.get(target, 0) | (1 << j)
                    if target in fleet.releases:
                        connects.add(tuple(sorted((name, target))))
            relations[name] = rules

        for i, j in sorted(connects):
            left, reverse = directional(self.numbers[i], relations[i], j, self.numbers[j])
            forward, right = directional(self.numbers[j], relations[j], i, self.numbers[i])
            self.arcs[i][j] = Arc(tuple(a & b for a, b in zip(left, right)))
            self.arcs[j][i] = Arc(tuple(a & b for a, b in zip(forward, reverse)))


class Model:
    def __init__(self, fleet, inventory):
        if fleet.catalog is None:
            fleet.catalog = Catalog(fleet)
        catalog = fleet.catalog
        self.names = tuple(name for name, _ in inventory)
        self.positions = {name: i for i, name in enumerate(self.names)}
        self.numbers = [catalog.numbers[name] for name in self.names]
        self.spellings = [catalog.spellings[name] for name in self.names]
        self.lookup = [catalog.lookup[name] for name in self.names]
        self.installed = [self.lookup[i][order(name[0], version)]
                          for i, (name, version) in enumerate(inventory)]
        self.current = [1 << value for value in self.installed]
        self.infeasible = set()
        self.domains = []
        self.arcs = []
        for i, name in enumerate(self.names):
            current = self.current[i]
            domain = catalog.available[name] & -(current << 1)
            for target, needs in catalog.requires[name].items():
                if target not in self.positions:
                    domain &= ~needs
            self.domains.append(domain | current)
            self.arcs.append({self.positions[name]: arc for name, arc in catalog.arcs[name].items()
                              if name in self.positions})
        self.propagate(self.domains, range(len(inventory)))

        self.components = {}
        for i in range(len(inventory)):
            if i in self.components:
                continue
            pending, reached = [i], {i}
            while pending:
                for j in self.arcs[pending.pop()]:
                    if j not in reached:
                        reached.add(j)
                        pending.append(j)
            group = tuple(sorted(reached))
            for j in group:
                self.components[j] = group
        self.direct = []
        for i, domain in enumerate(self.domains):
            direct = domain & ~self.current[i]
            for j in self.arcs[i]:
                direct &= self.arcs[j][i].supports[self.installed[j]]
            self.direct.append(direct)

    def propagate(self, domains, changed):
        queue = deque(changed)
        queued = set(queue)
        while queue:
            j = queue.popleft()
            queued.remove(j)
            available = domains[j]
            for i in self.arcs[j]:
                old = domains[i]
                if available & (available - 1):
                    new = 0
                    for support, values in self.arcs[i][j].groups:
                        if support & available:
                            new |= values
                else:
                    new = self.arcs[j][i].supports[index(available)]
                if available & self.current[j]:
                    new |= self.current[i]
                new &= old
                if not new:
                    return False
                if new != old:
                    domains[i] = new
                    if i not in queued:
                        queue.append(i)
                        queued.add(i)
        return True

    def legal(self, chosen):
        for i, target in chosen.items():
            bit = 1 << target
            if target <= self.installed[i] or not self.domains[i] & bit:
                return False
            for j, arc in self.arcs[i].items():
                value = chosen.get(j, self.installed[j])
                if not arc.supports[target] & (1 << value):
                    return False
        return True

    def earliest_equivalent(self, i):
        """Oldest installed version with identical dependency supports."""
        equivalent = (1 << (self.installed[i] + 1)) - 1
        for arc in self.arcs[i].values():
            equivalent &= arc.equivalents[self.installed[i]]
        return self.spellings[i][index(equivalent & -equivalent)]

    def capacity_possible(self, seed, allowed, free, room):
        """Inexpensive necessary test with no fixed upgrades."""
        domains = self.domains.copy()
        domains[seed] &= allowed
        return bool(domains[seed] and self.propagate(domains, (seed,)) and
                    sum(not (domains[i] & (self.current[i] | free.get(i, 0)))
                        for i in self.components[seed]) <= room)

    def search(self, seed, allowed, fixed, free, room, preference=None, branch_limit=None):
        """Find a legal extension rooted at a specified closing package.

        Every branch partitions domains. Arc consistency, an incremental slot
        lower bound and unchanged defaults prune impossible or irrelevant moves.
        Optional branching limits are for scoring candidates only.
        """
        group = self.components[seed]
        domains = self.domains.copy()
        domains[seed] &= allowed
        if not domains[seed] or seed in fixed:
            return None
        pinned = set()
        for i in group:
            if i in fixed:
                domains[i] &= 1 << fixed[i]
                pinned.add(i)
        if not self.propagate(domains, (*sorted(pinned), seed)):
            return None
        cheapest = {i: self.current[i] | free.get(i, 0) for i in group}
        cheapest.update((i, domains[i]) for i in pinned)
        stack = [domains]
        branches = 0
        while stack:
            if branch_limit is not None and branches >= branch_limit:
                break
            branches += 1
            active = stack.pop()
            lower = sum(not (active[i] & cheapest[i]) for i in group)
            if lower > room:
                continue
            if lower == room:
                trimmed = []
                for i in group:
                    affordable = active[i] & cheapest[i]
                    if affordable and affordable != active[i]:
                        active[i] = affordable
                        trimmed.append(i)
                if trimmed and not self.propagate(active, trimmed):
                    continue
            assignment = {}
            selected = {}
            for i in group:
                domain = active[i]
                preferred = preference.get(i, ()) if preference is not None else ()
                if domain & self.current[i]:
                    bit = self.current[i]
                else:
                    options = domain & cheapest[i] or domain
                    bit = next((bit for bit in preferred if options & bit), 0)
                    if not bit:
                        bit = 1 << index(options)
                assignment[i] = bit
                if bit != self.current[i] and i not in pinned:
                    selected[i] = index(bit)
            broken = next(((i, j) for i in group for j, arc in self.arcs[i].items()
                           if j > i and (i in selected or j in selected or i in pinned or j in pinned)
                           and not arc.supports[index(assignment[i])] & assignment[j]), None)
            if broken is None:
                return selected

            # Keep the chosen value at one end or discard it. The kept
            # branch propagates directly into the opposite endpoint.
            i = min((i for i in broken if active[i] != assignment[i]),
                    key=lambda i: (active[i].bit_count(), -len(self.arcs[i]), i))
            bit = assignment[i]
            equivalent = bit
            if bit != self.current[i]:
                equivalent = active[i] & ~self.current[i]
                equivalent &= cheapest[i] if bit & cheapest[i] else ~cheapest[i]
                for arc in self.arcs[i].values():
                    equivalent &= arc.equivalents[index(bit)]
            # The kept branch represents all values with the same supports,
            # changed status and marginal slot charge.
            alternatives = active[i] & ~equivalent
            for domain in (alternatives, bit) if alternatives else (bit,):
                child = active.copy()
                child[i] = domain
                if self.propagate(child, (i,)):
                    stack.append(child)
        return None
