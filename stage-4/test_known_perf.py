"""Focused builder regression tests for Stage 4 `known`/`as_of` exactness and cold latency."""

import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import journal
from fleet import Fleet, deadline, merged_ranges, ranges_cover
from service import State, execute
from versions import order


def oracle_summary_and_exposures(initial, ops, as_of, known, ecosystem=None):
    """Independent from-scratch oracle: replays only requests before first day > known."""
    # Find cutoff: all ops strictly before the first accepted op with day > known.
    fleet = Fleet(initial)
    cutoff_reached = False
    for action, ident, body, caller in ops:
        # Check if this op would be accepted and push day > known
        if cutoff_reached:
            break
        day = body["day"]
        if day > known:
            # Verify whether it's accepted by trying on a probe? No: in our generator
            # all recorded ops were accepted, so the first accepted op with day > known
            # defines the exact prefix!
            cutoff_reached = True
            break
        status, _ = execute(fleet, action, ident, body, caller)
        assert status in (200, 201), (action, status, body)

    # Now compute day=as_of from scratch on this prefix fleet by replaying ALL moments <= as_of
    # using a completely independent naive moment-by-moment simulator.
    all_exposures = []
    open_count = overdue_count = exploited_count = risk = 0
    for ident in sorted(fleet.deployments):
        dep = fleet.deployments[ident]
        crit = dep.criticality_at(as_of)
        # Collect all scans <= as_of and all advisory range/withdraw events <= as_of
        moments = [(s_day, s_seq, "scan", inv) for s_day, s_seq, inv in dep.scans if s_day <= as_of]
        for aid, adv in fleet.advisories.items():
            pkg = (adv.view["ecosystem"], adv.view["package"])
            if adv.published_day > as_of:
                continue
            for r_day, r_seq, r_ranges, _ in adv.range_events:
                if r_day <= as_of:
                    moments.append((r_day, r_seq, "range", (aid, pkg, r_ranges)))
            if adv.withdrawn_day is not None and adv.withdrawn_day <= as_of:
                moments.append((adv.withdrawn_day, adv.withdrawn_seq, "withdraw", (aid, pkg)))
        moments.sort(key=lambda m: (m[0], m[1]))
        running = {}
        active_ranges = {}  # (pkg, aid) -> ranges
        open_map = {}  # (pkg, aid) -> opened_day
        for m_day, _, kind, payload in moments:
            if kind == "scan":
                running = payload
                # Re-evaluate all active advisories against running
                for (pkg, aid), r_ranges in list(active_ranges.items()):
                    ver = running.get(pkg)
                    cov = ver is not None and ranges_cover(r_ranges, order(pkg[0], ver))
                    if cov:
                        if (pkg, aid) not in open_map:
                            open_map[(pkg, aid)] = m_day
                    else:
                        open_map.pop((pkg, aid), None)
            elif kind == "range":
                aid, pkg, r_ranges = payload
                active_ranges[(pkg, aid)] = r_ranges
                ver = running.get(pkg)
                cov = ver is not None and ranges_cover(r_ranges, order(pkg[0], ver))
                if cov:
                    if (pkg, aid) not in open_map:
                        open_map[(pkg, aid)] = m_day
                else:
                    open_map.pop((pkg, aid), None)
            elif kind == "withdraw":
                aid, pkg = payload
                active_ranges.pop((pkg, aid), None)
                open_map.pop((pkg, aid), None)

        inv = dep.inventory_at(as_of)[1]
        via = fleet.attribution(tuple(sorted(inv.items())))
        items = sorted((aid, pkg, oday) for (pkg, aid), oday in open_map.items())
        for aid, pkg, oday in items:
            adv = fleet.advisories[aid]
            sev = adv.severity_on(as_of)
            due = oday + deadline(sev)
            until = dep.accepted_until(aid, as_of)
            is_exp = adv.exploited_day is not None and adv.exploited_day <= as_of
            open_count += 1
            if is_exp:
                exploited_count += 1
            if until is None:
                base_w = sev * (10 if is_exp else 1)
                if as_of > due:
                    overdue_count += 1
                    risk += crit * base_w * 5
                else:
                    risk += crit * base_w
            if ecosystem is None or pkg[0] == ecosystem:
                all_exposures.append({
                    "deployment_id": ident,
                    "advisory_id": aid,
                    "ecosystem": pkg[0],
                    "package": pkg[1],
                    "version": inv[pkg],
                    "opened_day": oday,
                    "fix_by": due,
                    "exploited": is_exp,
                    "overdue": as_of > due and until is None,
                    "via": via[pkg],
                    "accepted_until": until,
                })
    summary = {
        "day": as_of,
        "open_exposures": open_count,
        "overdue": overdue_count,
        "exploited_open": exploited_count,
        "risk": risk,
    }
    return summary, all_exposures


def test_randomized_known_equivalence():
    """Compare Fleet.summary and Fleet.exposures against independent naive oracle across tricky histories."""
    for seed in range(1, 9):
        rng = random.Random(seed * 131 + 17)
        ecosystems = ["plain", "wren", "heron", "crane"]
        initial = {
            "teams": [{"team_id": "t1", "token": "t1"}, {"team_id": "t2", "token": "t2"}],
            "deployments": [
                {"deployment_id": f"d{i}", "team_id": f"t{1 + i % 2}",
                 "criticality": 1 + i % 5, "windows": [0, 1, 2, 3, 4, 5, 6]}
                for i in range(4)
            ],
            "ops_token": "ops",
            "feed_token": "feed",
            "scanner_token": "scan",
        }
        fleet = Fleet(initial)
        accepted_ops = []

        def apply_op(action, ident, body, caller):
            status, _ = execute(fleet, action, ident, body, caller)
            if status in (200, 201):
                accepted_ops.append((action, ident, body, caller))
            return status

        pkgs = [(ecosystems[i % 4], f"p{i}") for i in range(6)]
        for eco, pkg in pkgs:
            for v in range(1, 9):
                apply_op("release", None, {"ecosystem": eco, "package": pkg, "version": f"{v}.0.0", "day": 0}, ("feed", ""))

        adv_ids = []
        adv_counter = 0

        def rand_ranges():
            lo = rng.randint(1, 6)
            hi = rng.randint(lo + 1, 9)
            return [{"introduced": f"{lo}.0.0", "fixed": f"{hi}.0.0"}]

        def rand_inv():
            chosen = rng.sample(pkgs, rng.randint(0, len(pkgs)))
            return [{"ecosystem": eco, "package": pkg, "version": f"{rng.randint(1, 8)}.0.0"} for eco, pkg in chosen]

        for day in range(0, 36):
            # Possibly publish new advisory
            if rng.random() < 0.45 or (day == 0 and adv_counter < 3):
                eco, pkg = rng.choice(pkgs)
                aid = f"A{adv_counter}"
                adv_counter += 1
                if apply_op("publish", None, {
                    "advisory_id": aid, "ecosystem": eco, "package": pkg,
                    "ranges": rand_ranges(), "severity": rng.randint(0, 100),
                    "likelihood": 10, "day": day,
                }, ("feed", "")) == 201:
                    adv_ids.append(aid)

            # Possibly normal scan
            for d_idx in range(4):
                if rng.random() < 0.6:
                    apply_op("scan", f"d{d_idx}", {"day": day, "packages": rand_inv()}, ("scanner", ""))

            # Possibly amend ranges and/or severity
            if adv_ids and rng.random() < 0.45:
                aid = rng.choice(adv_ids)
                body = {"day": day}
                mode = rng.choice(["ranges", "severity", "both"])
                if mode in ("ranges", "both"):
                    body["ranges"] = rand_ranges()
                if mode in ("severity", "both"):
                    body["severity"] = rng.randint(0, 100)
                apply_op("amend", aid, body, ("feed", ""))

            # Possibly withdraw
            if adv_ids and rng.random() < 0.12:
                aid = rng.choice(adv_ids)
                apply_op("withdraw", aid, {"day": day}, ("feed", ""))

            # Possibly exploit (with or without late `since`)
            if adv_ids and rng.random() < 0.25:
                aid = rng.choice(adv_ids)
                adv = fleet.advisories[aid]
                body = {"day": day}
                if rng.random() < 0.6 and adv.published_day < day:
                    body["since"] = rng.randint(adv.published_day, day)
                apply_op("exploit", aid, body, ("feed", ""))

            # Possibly change criticality
            if rng.random() < 0.15:
                d_idx = rng.randrange(4)
                apply_op("change", f"d{d_idx}", {"day": day, "criticality": rng.randint(1, 5)}, ("ops", ""))

            # Possibly accept an open exposure
            if adv_ids and rng.random() < 0.35:
                d_idx = rng.randrange(4)
                aid = rng.choice(adv_ids)
                apply_op("accept", None, {
                    "deployment_id": f"d{d_idx}", "advisory_id": aid,
                    "day": day, "until": day + rng.randint(0, 10),
                }, ("ops", ""))

            # Possibly inject 1-2 late scans (including day=0 when day <= 14!)
            if day > 0 and rng.random() < 0.55:
                for _ in range(rng.randint(1, 2)):
                    d_idx = rng.randrange(4)
                    late_day = rng.randint(max(0, day - 14), day - 1)
                    apply_op("scan", f"d{d_idx}", {"day": late_day, "packages": rand_inv()}, ("scanner", ""))

            # Also test same-day ordering: another normal scan after amend/late scan
            if rng.random() < 0.3:
                d_idx = rng.randrange(4)
                apply_op("scan", f"d{d_idx}", {"day": day, "packages": rand_inv()}, ("scanner", ""))

        check_days = sorted({0, 1, 5, 10, 14, 15, 20, 21, 25, 30, 33, 34, 35})
        for dep in fleet.deployments.values():
            cdays = [row[3] for row in dep.closed]
            assert cdays == sorted(cdays), "dep.closed must stay sorted by closed_day"

        # Also verify exactness after full State export -> import roundtrip!
        if seed <= 2:
            state = State(initial)
            for idx, (action, ident, body, caller) in enumerate(accepted_ops):
                status, answer = execute(state.fleet, action, ident, body, caller)
                assert status in (200, 201)
                import validation as check
                from service import encode_event
                path_map = {
                    "release": "/releases",
                    "publish": "/advisories",
                    "amend": f"/advisories/{ident}/amendments",
                    "withdraw": f"/advisories/{ident}/withdrawal",
                    "exploit": f"/advisories/{ident}/exploited",
                    "scan": f"/deployments/{ident}/scans",
                    "change": f"/deployments/{ident}/changes",
                    "accept": "/acceptances",
                }
                path = path_map[action]
                body_bytes = check.encode(body)
                resp_bytes = check.encode(answer)
                event = encode_event(list(caller), f"k{idx}", path, body_bytes, status, resp_bytes)
                state.remember(caller, f"k{idx}", path, body_bytes, status, resp_bytes, event)
            doc = journal.document(state.initial, state.journal.snapshot(), state.migration)
            imported = State.import_document(doc).fleet
            for known in check_days:
                if known > imported.day:
                    continue
                for as_of in check_days:
                    if as_of > known:
                        continue
                    exp_sum, exp_rows = oracle_summary_and_exposures(initial, accepted_ops, as_of, known)
                    assert imported.summary(as_of=as_of, known=known) == exp_sum
                    got_rows = imported.exposures(("ops", ""), None, 500, ("", ""), None, as_of=as_of, known=known)["exposures"]
                    assert got_rows == exp_rows
            for dep in imported.deployments.values():
                cdays = [row[3] for row in dep.closed]
                assert cdays == sorted(cdays), "dep.closed must stay sorted by closed_day"

        # Exhaustively verify ALL (as_of, known) combinations on sampled days + boundary days!
        for known in check_days:
            if known > fleet.day:
                continue
            for as_of in check_days:
                if as_of > known:
                    continue
                exp_sum, exp_rows = oracle_summary_and_exposures(initial, accepted_ops, as_of, known)
                got_sum = fleet.summary(as_of=as_of, known=known)
                assert got_sum == exp_sum, f"seed={seed} as_of={as_of} known={known} sum mismatch: {got_sum} != {exp_sum}"
                got_rows = fleet.exposures(("ops", ""), None, 500, ("", ""), None, as_of=as_of, known=known)["exposures"]
                assert got_rows == exp_rows, f"seed={seed} as_of={as_of} known={known} exposures mismatch"
                for eco in ecosystems:
                    _, eco_rows = oracle_summary_and_exposures(initial, accepted_ops, as_of, known, ecosystem=eco)
                    got_eco = fleet.exposures(("ops", ""), None, 500, ("", ""), eco, as_of=as_of, known=known)["exposures"]
                    assert got_eco == eco_rows, f"seed={seed} as_of={as_of} known={known} eco={eco} mismatch"


def test_cold_latency_in_process():
    """Verify cold `known` queries stay well below 500ms at max spec volume, including 14-day + range-amendment worst case."""
    rng = random.Random(7)
    deps, pkgs, days = 300, 100, 180
    initial = {
        "teams": [{"team_id": f"t{i}", "token": f"t{i}"} for i in range(20)],
        "deployments": [
            {"deployment_id": f"dep{i:03d}", "team_id": f"t{i % 20}",
             "criticality": 1 + i % 5, "windows": list(range(7))}
            for i in range(deps)
        ],
        "ops_token": "ops",
        "feed_token": "feed",
        "scanner_token": "scan",
    }
    fleet = Fleet(initial)
    for p in range(pkgs):
        for v in range(1, 31):
            fleet.write("release", None, {"ecosystem": "plain", "package": f"pkg{p:03d}", "version": f"{v}.0.0", "day": 0})
    for a in range(600):
        p = a % pkgs
        lo = rng.randint(1, 20)
        fleet.write("publish", None, {
            "advisory_id": f"ADV{a:04d}", "ecosystem": "plain", "package": f"pkg{p:03d}",
            "ranges": [{"introduced": f"{lo}.0.0", "fixed": f"{lo + rng.randint(2, 9)}.0.0"}],
            "severity": rng.randint(0, 100), "likelihood": 10, "day": 0,
        })
    owned = {i: rng.sample(range(pkgs), 30) for i in range(deps)}

    def inv(i, d):
        return {("plain", f"pkg{p:03d}"): f"{1 + (p + i + d) % 30}.0.0" for p in sorted(owned[i])}

    for d in range(1, days):
        if d % 20 == 0:
            a = rng.randrange(600)
            fleet.write("amend", f"ADV{a:04d}", {"day": d, "severity": rng.randint(0, 100)})
        if d == 172:
            # Alternative case: range amendments and withdrawals inside the 14-day late window
            for a in range(0, 100, 2):
                fleet.write("amend", f"ADV{a:04d}", {
                    "day": d, "ranges": [{"introduced": "1.0.0", "fixed": "15.0.0"}], "severity": 85
                })
            for a in range(101, 121, 2):
                fleet.write("withdraw", f"ADV{a:04d}", {"day": d})
        for i in range(deps):
            if (i + d) % 3 == 0:
                fleet.scan(f"dep{i:03d}", inv(i, d), d)

    fleet.write("release", None, {"ecosystem": "plain", "package": "tick", "version": "180.0.0", "day": days})
    # Inject 300 late scans at day 166 (maximum 14-day lateness!)
    t_late = time.perf_counter()
    for i in range(deps):
        fleet.scan(f"dep{i:03d}", inv(i, 999), days - 14)
    late_ms = (time.perf_counter() - t_late) * 1000

    # Cold queries (clear caches before each measurement to test worst-case cold path)
    timings = {"300_late_scans_total_ms": round(late_ms, 1)}
    cases = [
        ("cold_exposures_heron_170_176", lambda: fleet.exposures(("ops", ""), None, 500, ("", ""), "heron", as_of=170, known=176)),
        ("cold_summary_170_179", lambda: fleet.summary(as_of=170, known=179)),
        ("cold_summary_179_179_full_14d_window", lambda: fleet.summary(as_of=179, known=179)),
        ("cold_summary_166_178", lambda: fleet.summary(as_of=166, known=178)),
        ("cold_exposures_179_179", lambda: fleet.exposures(("ops", ""), None, 500, ("", ""), None, as_of=179, known=179)),
    ]
    for label, fn in cases:
        fleet.summary_cache.clear()
        fleet.known_dep_cache.clear()
        t0 = time.perf_counter()
        fn()
        el_ms = (time.perf_counter() - t0) * 1000
        timings[label] = round(el_ms, 1)
        assert el_ms < 500.0, f"{label} took {el_ms:.1f} ms (>= 500 ms)"
    print("IN_PROCESS_PERF:", timings)


if __name__ == "__main__":
    t0 = time.perf_counter()
    test_randomized_known_equivalence()
    print(f"test_randomized_known_equivalence PASSED in {time.perf_counter() - t0:.2f}s")
    test_cold_latency_in_process()
    print("test_cold_latency_in_process PASSED")
