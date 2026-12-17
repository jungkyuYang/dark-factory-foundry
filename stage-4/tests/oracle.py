"""Independent reference model of the Exposure Stage 4 specification.

Pure Python, no HTTP and no production code. It replays the requests a service accepted,
moment by moment (ordered by day, ties by acceptance order), and answers what the
specification says the service must show: exposures, the summary and deployments for any
`as_of` and `known`, whether an acceptance is valid, and whether a plan keeps rules 3 and 4.

Versions used by the suites are canonical: plain `X.Y.Z` and heron release-only numbers,
so one numeric key orders both ecosystems.
"""
import itertools

SLA = ((90, 7), (70, 30), (40, 90), (0, 180))
SHARED = ("wren", "heron", "crane")


def sla(severity):
    for floor, days in SLA:
        if severity >= floor:
            return days
    raise ValueError(severity)


def vkey(text):
    """Order key for plain `X.Y.Z`, heron release-only numbers and wren `X.Y.Z[-pre][+build]`
    (build metadata ignored; a pre-release sorts before its release)."""
    core = text.split("+", 1)[0]
    core, _, pre = core.partition("-")
    parts = [int(x) for x in core.split(".")]
    return tuple(parts + [0] * (5 - len(parts))) + ((0, pre) if pre else (1, ""))


def inside(version, rng):
    k = vkey(version)
    lo, hi = rng["introduced"], rng["fixed"]
    return (lo is None or k >= vkey(lo)) and (hi is None or k < vkey(hi))


def covered(version, ranges):
    return any(inside(version, r) for r in ranges)


def weight(criticality, severity, exploited, overdue):
    return criticality * severity * (10 if exploited else 1) * (5 if overdue else 1)


class State:
    """What the fleet looks like after replaying a timeline of accepted requests."""

    def __init__(self, model):
        self.model = model
        deps = model.deps
        self.running = {d: None for d in deps}
        self.last_scan = {d: None for d in deps}
        self.crit = {d: deps[d]["criticality"] for d in deps}
        self.windows = {d: list(deps[d]["windows"]) for d in deps}
        self.adv = {}
        self.open = {}
        self.releases = {}      # (eco, pkg) -> {vkey: (text, requires)}
        self.yanked = set()     # (eco, pkg, vkey)
        self.freezes = []       # (dep, from, until)

    def apply(self, e):
        kind = e["kind"]
        if kind == "release":
            self.releases.setdefault((e["eco"], e["pkg"]), {})[vkey(e["version"])] = (
                e["version"], e.get("requires", []))
            return
        if kind == "yank":
            self.yanked.add((e["eco"], e["pkg"], vkey(e["version"])))
            return
        if kind == "freeze":
            self.freezes.append((e["dep"], e["from"], e["until"]))
            return
        if kind == "change":
            if e.get("criticality") is not None:
                self.crit[e["dep"]] = e["criticality"]
            if e.get("windows") is not None:
                self.windows[e["dep"]] = list(e["windows"])
            return
        if kind == "scan":
            self.running[e["dep"]] = dict(e["packages"])
            self.last_scan[e["dep"]] = e["day"]
        elif kind == "advisory":
            self.adv[e["aid"]] = dict(eco=e["eco"], pkg=e["pkg"], ranges=e["ranges"],
                                      severity=e["severity"], live=True,
                                      published=e["day"])
        elif kind == "amend":
            a = self.adv[e["aid"]]
            if e.get("ranges") is not None:
                a["ranges"] = e["ranges"]
            if e.get("severity") is not None:
                a["severity"] = e["severity"]
        elif kind == "withdraw":
            self.adv[e["aid"]]["live"] = False
        else:
            return
        self.recompute(e["day"])

    def recompute(self, day):
        for dep, run in self.running.items():
            for aid, a in self.adv.items():
                pair = (dep, aid)
                key = (a["eco"], a["pkg"])
                holds = a["live"] and run is not None and key in run and \
                    covered(run[key], a["ranges"])
                if holds:
                    record = self.open.setdefault(pair, {"opened": day})
                    record["version"] = run[key]
                else:
                    self.open.pop(pair, None)

    def requires(self, eco, pkg, version):
        found = self.releases.get((eco, pkg), {}).get(vkey(version))
        return found[1] if found else []

    def via(self, dep, key):
        run = self.running[dep] or {}
        edges = {}
        for (e2, p2), v in run.items():
            edges[(e2, p2)] = [(e2, r["package"]) for r in self.requires(e2, p2, v)
                               if (e2, r["package"]) in run]
        targets = {t for src, ts in edges.items() for t in ts if t != src}
        tops = [k for k in run if k not in targets]
        names = set()
        for top in tops:
            seen, stack = set(), [top]
            while stack:
                node = stack.pop()
                if node in seen:
                    continue
                seen.add(node)
                stack.extend(edges.get(node, ()))
            if key in seen:
                names.add(top[1])
        return sorted(names)


class Model:
    def __init__(self, config):
        self.config = config
        self.deps = {d["deployment_id"]: d for d in config["deployments"]}
        self.teams = {d["deployment_id"]: d["team_id"] for d in config["deployments"]}
        self.events = []
        self.cutoff = 0

    # ---- bookkeeping ------------------------------------------------------------------
    @property
    def high(self):
        return max([self.cutoff] + [e["day"] for e in self.events])

    def record(self, kind, day, **data):
        event = dict(kind=kind, day=day, seq=len(self.events), **data)
        self.events.append(event)
        return event

    def scan_status(self, day):
        if day < self.high - 14 or day < self.cutoff:
            return 409
        return 200

    def stale(self, day):
        return day < self.high

    # ---- replay -----------------------------------------------------------------------
    def prefix(self, known=None):
        if known is None:
            return self.events
        for i, e in enumerate(self.events):
            if e["day"] > known:
                return self.events[:i]
        return self.events

    def replay(self, as_of=None, known=None):
        as_of = self.high if as_of is None else as_of
        events = self.prefix(known)
        st = State(self)
        for e in sorted((e for e in events if e["day"] <= as_of),
                        key=lambda e: (e["day"], e["seq"])):
            st.apply(e)
        st.as_of = as_of
        st.flags = {}
        st.accepts = []
        for e in events:
            if e["kind"] == "flag":
                st.flags[e["aid"]] = e["since"]
            elif e["kind"] == "accept":
                st.accepts.append((e["dep"], e["aid"], e["day"], e["until"]))
        return st

    @staticmethod
    def accepted_until(st, dep, aid, day):
        return max((u for d, a, f, u in st.accepts if d == dep and a == aid and f <= day <= u),
                   default=None)

    def rows(self, as_of=None, known=None, team=None, eco=None, dep=None):
        st = self.replay(as_of, known)
        day = st.as_of
        rows = []
        for (d, aid), record in sorted(st.open.items()):
            if team is not None and self.teams[d] != team:
                continue
            if dep is not None and d != dep:
                continue
            a = st.adv[aid]
            if eco is not None and a["eco"] != eco:
                continue
            due = record["opened"] + sla(a["severity"])
            until = self.accepted_until(st, d, aid, day)
            since = st.flags.get(aid)
            rows.append(dict(deployment_id=d, advisory_id=aid, ecosystem=a["eco"],
                             package=a["pkg"], version=record["version"],
                             opened_day=record["opened"], fix_by=due,
                             exploited=since is not None and since <= day,
                             overdue=day > due and until is None,
                             via=st.via(d, (a["eco"], a["pkg"])), accepted_until=until))
        return rows

    def summary(self, as_of=None, known=None):
        st = self.replay(as_of, known)
        day = st.as_of
        rows = self.rows(as_of, known)
        risk = 0
        for r in rows:
            if r["accepted_until"] is None:
                sev = st.adv[r["advisory_id"]]["severity"]
                risk += weight(st.crit[r["deployment_id"]], sev, r["exploited"],
                               day > r["fix_by"])
        return dict(day=day, open_exposures=len(rows), overdue=sum(r["overdue"] for r in rows),
                    exploited_open=sum(r["exploited"] for r in rows), risk=risk)

    def deployment(self, dep, as_of=None):
        st = self.replay(as_of)
        base = self.deps[dep]
        run = st.running[dep] or {}
        return dict(deployment_id=dep, team_id=base["team_id"], criticality=st.crit[dep],
                    windows=st.windows[dep],
                    packages=[dict(ecosystem=e, package=p, version=v)
                              for (e, p), v in sorted(run.items())],
                    last_scan_day=st.last_scan[dep])

    def holds_now(self, dep, aid):
        return (dep, aid) in self.replay().open

    # ---- plans ------------------------------------------------------------------------
    @staticmethod
    def frozen(st, dep, day):
        return any(d == dep and f <= day <= u for d, f, u in st.freezes)

    @staticmethod
    def candidates(st, eco, pkg, running):
        """Released, not yanked versions newer than `running`, oldest first."""
        out = []
        for k, (text, _) in sorted(st.releases.get((eco, pkg), {}).items()):
            if k > vkey(running) and (eco, pkg, k) not in st.yanked:
                out.append(text)
        return out

    @staticmethod
    def slots_used(upgrades):
        plain = sum(1 for u in upgrades if u["ecosystem"] == "plain")
        groups = {(u["ecosystem"], u["package"], vkey(u["version"]))
                  for u in upgrades if u["ecosystem"] != "plain"}
        return plain + len(groups)

    @staticmethod
    def requirements_hold(st, dep, moves):
        """Rule 3, third sentence, for one deployment's upgrades `moves` {(eco,pkg): v}."""
        run = dict(st.running[dep] or {})
        run.update(moves)
        for (eco, pkg), version in run.items():
            for r in st.requires(eco, pkg, version):
                target = (eco, r["package"])
                if (eco, pkg) in moves or target in moves:
                    if target not in run or not inside(run[target], r["range"]):
                        return False
        return True

    def violations(self, day, slots, upgrades):
        """Problems with a plan for `day` with `slots`, judged on the current state."""
        st = self.replay()
        problems = []
        seen = set()
        per_dep = {}
        for u in upgrades:
            dep, key = u["deployment_id"], (u["ecosystem"], u["package"])
            if dep not in self.deps:
                problems.append(f"unknown deployment {u}")
                continue
            if day % 7 not in st.windows[dep]:
                problems.append(f"outside window {u}")
            if self.frozen(st, dep, day):
                problems.append(f"frozen {u}")
            run = st.running[dep] or {}
            if key not in run:
                problems.append(f"not run {u}")
                continue
            released = st.releases.get(key, {}).get(vkey(u["version"]))
            if released is None or released[0] != u["version"]:
                problems.append(f"not a release as released {u}")
            if (*key, vkey(u["version"])) in st.yanked:
                problems.append(f"yanked {u}")
            if vkey(u["version"]) <= vkey(run[key]):
                problems.append(f"not newer {u}")
            if (dep, key) in seen:
                problems.append(f"duplicate {u}")
            seen.add((dep, key))
            per_dep.setdefault(dep, {})[key] = u["version"]
        used = self.slots_used(upgrades)
        if used > slots:
            problems.append(f"{used} slots > {slots}")
        for dep, moves in per_dep.items():
            if not self.requirements_hold(st, dep, moves):
                problems.append(f"requirements broken on {dep}: {moves}")
        if not problems and used < slots:
            missed = self.closable(st, day, slots, upgrades)
            if missed:
                problems.append(f"rule 4: {used} < {slots} slots but could add {missed}")
        return problems

    def owed(self, st, day):
        """Open exposures not accepted on `day`, by deployment."""
        owed = {}
        for (dep, aid), record in st.open.items():
            if self.accepted_until(st, dep, aid, day) is None:
                owed.setdefault(dep, []).append(aid)
        return owed

    def closable(self, st, day, slots, upgrades, limit=4096):
        """A set of upgrades of one deployment that rule 3 allows to be added together and
        that closes an open, unaccepted exposure; None when there is none."""
        owed = self.owed(st, day)
        for dep in sorted(owed):
            if day % 7 not in st.windows[dep] or self.frozen(st, dep, day):
                continue
            run = st.running[dep] or {}
            mine = {(u["ecosystem"], u["package"]): u["version"]
                    for u in upgrades if u["deployment_id"] == dep}
            free = [k for k in sorted(run) if k not in mine]
            choices = [[None] + self.candidates(st, k[0], k[1], run[k]) for k in free]
            for n, combo in enumerate(itertools.product(*choices)):
                if n > limit:
                    break
                added = {k: v for k, v in zip(free, combo) if v is not None}
                if not added:
                    continue
                extra = [dict(deployment_id=dep, ecosystem=k[0], package=k[1], version=v)
                         for k, v in added.items()]
                if self.slots_used(list(upgrades) + extra) > slots:
                    continue
                if not self.requirements_hold(st, dep, {**mine, **added}):
                    continue
                for aid in owed[dep]:
                    a = st.adv[aid]
                    key = (a["eco"], a["pkg"])
                    if key in added and not covered(added[key], a["ranges"]):
                        return dict(deployment=dep, upgrades=added, closes=aid)
        return None

    def policy(self, day, slots):
        """The starting policy for plans without requirements (stage 2 walk, walked again
        while it adds, accepted exposures left off)."""
        st = self.replay()
        listed = []
        for dep, aids in self.owed(st, day).items():
            if day % 7 not in st.windows[dep] or self.frozen(st, dep, day):
                continue
            for aid in aids:
                a = st.adv[aid]
                key = (a["eco"], a["pkg"])
                closing = [v for v in self.candidates(st, *key, st.running[dep][key])
                           if not covered(v, a["ranges"])]
                if closing:
                    listed.append((-self.weight_on(st, dep, aid, day), dep, aid, key, closing))
        listed.sort()
        plan = []
        while True:
            added = False
            for _, dep, aid, key, closing in listed:
                if any(u["deployment_id"] == dep and (u["ecosystem"], u["package"]) == key
                       for u in plan):
                    continue
                for v in closing:
                    move = dict(deployment_id=dep, ecosystem=key[0], package=key[1], version=v)
                    if self.slots_used(plan + [move]) <= slots:
                        plan.append(move)
                        added = True
                        break
                if added:
                    break
            if not added:
                return plan

    def weight_on(self, st, dep, aid, day):
        if self.accepted_until(st, dep, aid, day) is not None:
            return 0
        record, a = st.open[(dep, aid)], st.adv[aid]
        due = record["opened"] + sla(a["severity"])
        since = st.flags.get(aid)
        return weight(st.crit[dep], a["severity"], since is not None and since <= day, day > due)

    def loss_after(self, day, upgrades):
        """Weight on `day` of the exposures still holding once `upgrades` are carried out."""
        st = self.replay()
        moved = {(u["deployment_id"], u["ecosystem"], u["package"]): u["version"]
                 for u in upgrades}
        total = 0
        for (dep, aid), record in st.open.items():
            a = st.adv[aid]
            version = moved.get((dep, a["eco"], a["pkg"]), record["version"])
            if covered(version, a["ranges"]):
                total += self.weight_on(st, dep, aid, day)
        return total
