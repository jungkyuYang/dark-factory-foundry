"""Deterministic scenario generators for the Stage 4 order-independence checks (no HTTP).

`timeline(seed)` draws one quarter of always-valid requests and two delivery orders:
  on_time: every request is sent on its own day.
  late:    the same requests, but some scans reach the service up to 14 days after the
           day they report (dated as reported), as Stage 4 "Late scans" allows.
Within a day, scans come after the other requests in both orders, so each late scan keeps
its moment relative to the day's other requests. Read without `known`, every day must then
look the same in both orders ("Reading the past" shows each day as it is known now).
"""
import random

VERSIONS = ("1.0.0", "1.2.0", "1.5.0", "2.0.0", "3.0.0")
PACKAGES = ("app", "lib", "net")
SEVERITIES = (15, 45, 72, 91)


def config(deployments=4):
    teams = ("red", "blue")
    return dict(teams=[dict(team_id=t, token=t) for t in teams],
                deployments=[dict(deployment_id=f"d{i}", team_id=teams[(i + 1) % 2],
                                  criticality=1 + i % 3, windows=list(range(7)))
                             for i in range(1, deployments + 1)],
                ops_token="ops", feed_token="feed", scanner_token="scan")


def random_range(rng):
    lo, hi = sorted(rng.sample(range(len(VERSIONS) + 1), 2))
    return dict(introduced=None if lo == 0 else VERSIONS[lo - 1],
                fixed=None if hi == len(VERSIONS) else VERSIONS[hi])


def random_packages(rng):
    names = sorted(rng.sample(PACKAGES, rng.randrange(len(PACKAGES) + 1)))
    return [dict(ecosystem="plain", package=n, version=rng.choice(VERSIONS)) for n in names]


def timeline(seed, days=24, deployments=4, advisories=6):
    rng = random.Random(seed)
    deps = [f"d{i}" for i in range(1, deployments + 1)]
    setup = [dict(kind="release", day=0, package=p, version=v)
             for p in PACKAGES for v in VERSIONS]
    per_day = {d: ([], []) for d in range(days + 1)}     # day -> (other requests, scans)
    live, flagged, published, made = [], set(), {}, 0
    for dep in deps:                                      # everyone starts scanned on day 0
        per_day[0][1].append(dict(kind="scan", day=0, dep=dep,
                                  packages=random_packages(rng)))
    for d in range(1, days + 1):
        other, scans = per_day[d]
        other.append(dict(kind="tick", day=d))
        if made < advisories and rng.random() < 0.35:
            aid = f"A{made}"
            made += 1
            other.append(dict(kind="advisory", day=d, aid=aid, package=rng.choice(PACKAGES),
                              ranges=[random_range(rng) for _ in range(rng.randint(1, 2))],
                              severity=rng.choice(SEVERITIES)))
            live.append(aid)
            published[aid] = d
        for aid in list(live):
            if published[aid] < d and rng.random() < 0.15:
                change = dict(kind="amend", day=d, aid=aid)
                roll = rng.random()
                if roll < 0.4 or roll > 0.8:
                    change["ranges"] = [random_range(rng)]
                if roll >= 0.4:
                    change["severity"] = rng.choice(SEVERITIES)
                other.append(change)
        for aid in list(live):
            if aid not in flagged and rng.random() < 0.08:
                flag = dict(kind="flag", day=d, aid=aid)
                if rng.random() < 0.7:
                    flag["since"] = rng.randint(published[aid], d)
                other.append(flag)
                flagged.add(aid)
        if live and rng.random() < 0.05:
            aid = rng.choice(live)
            other.append(dict(kind="withdraw", day=d, aid=aid))
            live.remove(aid)
        if rng.random() < 0.15:
            other.append(dict(kind="change", day=d, dep=rng.choice(deps),
                              criticality=rng.randint(1, 5)))
        for dep in deps:
            if rng.random() < 0.35:
                scans.append(dict(kind="scan", day=d, dep=dep, packages=random_packages(rng)))
    on_time, late, delayed = list(setup), list(setup), {}
    for d in range(days + 1):
        other, scans = per_day[d]
        on_time += other + scans
        late += other
        for scan in scans:
            delay = rng.randint(1, 14) if d and rng.random() < 0.4 else 0
            if delay:
                delayed.setdefault(min(d + delay, days), []).append(scan)
            else:
                late.append(scan)
        late += delayed.pop(d, [])
    assert not delayed
    return dict(config=config(deployments), days=days, on_time=on_time, late=late)
