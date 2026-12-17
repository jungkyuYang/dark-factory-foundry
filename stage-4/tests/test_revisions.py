"""Stage 4: amendments, withdrawals and exploits found late. Disposable server only."""
from contract import API, ONE, TWO, VALID, exact, main, pkg, query, row, span

LIB = (ONE, "1.2.0", "1.5.0", "1.8.0", TWO)


class Base(API):
    def basics(self):
        for v in LIB:
            self.release("lib", v, day=0)
        for v in ("1", "2"):
            self.release("lib", v, "heron", day=0)


class Amendments(Base):
    def test_auth_order_and_validation(self):
        self.basics()
        self.adv("A", "lib", day=0)
        self.adv("H", "lib", [span(None, "2.0")], eco="heron", day=0)
        path, good = "/advisories/A/amendments", dict(day=1, severity=50)
        for role, status in ((None, 401), ("nobody", 401), ("scan", 403), ("red", 403),
                             ("ops", 403)):
            self.call(path, good, role, status)
        self.call(path, {"day": "x"}, "nobody", 401)
        self.call("/advisories/missing/amendments", {"day": "x"}, "scan", 403)
        self.call("/advisories/missing/amendments", {"day": "x"}, "feed", 404)
        self.call("/advisories/missing/amendments", good, "feed", 404)
        ranges = [span(None, TWO)]
        bad = [{}, dict(day=1), dict(severity=50), dict(ranges=ranges),
               dict(day=-1, severity=50), dict(day="1", severity=50), dict(day=1.5, severity=5),
               dict(day=True, severity=5), dict(day=None, severity=5),
               dict(day=1, severity=101), dict(day=1, severity=-1), dict(day=1, severity=True),
               dict(day=1, severity=50.5), dict(day=1, severity="50"), dict(day=1, severity=None),
               dict(day=1, ranges=None), dict(day=1, ranges=[]), dict(day=1, ranges=ranges * 11),
               dict(day=1, ranges=span(None, TWO)), dict(day=1, ranges=[None]),
               dict(day=1, ranges=[{}]), dict(day=1, ranges=[dict(introduced=None)]),
               dict(day=1, ranges=[dict(fixed=TWO)]), dict(day=1, ranges=[span(TWO, ONE)]),
               dict(day=1, ranges=[span(ONE, ONE)]), dict(day=1, ranges=[span(None, "1.0")]),
               dict(day=1, ranges=[span("01.0.0", None)]),
               dict(day=1, ranges=[dict(span(None, TWO), extra=1)]),
               dict(day=1, severity=5, likelihood=10), dict(day=1, severity=5, package="lib"),
               dict(day=1, severity=5, advisory_id="A"), dict(day=1, severity=5,
                                                              ecosystem="plain"),
               dict(day=1, severity=5, withdrawn=True), dict(day=1, severity=5, since=0),
               [dict(day=1, severity=5)], "x", 5, None]
        for i, body in enumerate(bad):
            with self.subTest(i=i, body=body):
                self.call(path, body, "feed", 422, VALID)
        for heron in ([span(None, "1.0.0-rc1")], [span("x", None)], [span(None, "1" * 65)]):
            self.call("/advisories/H/amendments", dict(day=1, ranges=heron), "feed", 422, VALID)
        self.call(path, role="feed", status=422, error=VALID, raw=b'{"day": 1, "severity":')
        for key in (None, "", "k" * 201):
            self.call(path, good, "feed", 422, VALID, key=key)
        self.advisory("A")
        self.advisory("H")
        self.assertEqual(self.summary()["day"], 0)
        self.amend("A", 1, severity=50, key="k" * 200)
        self.amend("H", 1, ranges=[span("1", "2.0"), span(None, "0.5")])

    def test_values_follow_last_amendment(self):
        self.basics()
        self.adv("A", "lib", [span(ONE, TWO)], severity=75, likelihood=321, day=0)
        self.flag("A", 1)
        self.amend("A", 2, severity=50)                       # ranges kept
        self.amend("A", 4, ranges=[span(None, "1.5.0")])      # severity kept
        self.amend("A", 4, ranges=[span("1.2.0", None)], severity=95)   # same day again
        exact(self.records["A"], dict(advisory_id="A", ecosystem="plain", package="lib",
                                      ranges=[span("1.2.0", None)], severity=95,
                                      likelihood=321, published_day=0, exploited_day=1,
                                      amended_day=4, withdrawn_day=None))
        self.adv("H", "lib", [span(None, "2.0")], eco="heron", day=4)
        self.amend("H", 5, severity=10)
        self.assertEqual(self.advisory("H")["advisory"]["ranges"], [span(None, "2.0")])

    def test_stale_idempotency_and_refusal_replay(self):
        self.basics()
        self.adv("A", "lib", day=0)
        self.adv("B", "lib", day=0)
        self.tick(5)
        self.amend("A", 4, severity=10, status=409, error="stale_time")
        first = self.amend("A", 5, severity=60, key="amend-1")
        self.amend("A", 6, severity=70)
        self.tick(8)
        path = "/advisories/A/amendments"
        exact(self.call(path, dict(day=5, severity=60), "feed", key="amend-1"), first)
        self.call(path, dict(day=5, severity=61), "feed", 409, "idempotency_key_reuse", "amend-1")
        self.call(path, dict(day=1, severity=61), "feed", 409, "idempotency_key_reuse", "amend-1")
        self.call("/advisories/B/amendments", dict(day=5, severity=60), "feed", 409,
                  "idempotency_key_reuse", "amend-1")
        self.call("/advisories/A/withdrawal", dict(day=8), "feed", 409, "idempotency_key_reuse",
                  "amend-1")
        self.call(path, dict(day=5, severity="x"), "feed", 422, VALID, "amend-1")
        self.call("/tokens", dict(day=8, role="feed", token="feed2"))
        self.call(path, dict(day=5, severity=60), "feed", 401, key="amend-1")
        exact(self.call(path, dict(day=5, severity=60), "feed2", key="amend-1"), first)
        self.withdraw("B", 8, role="feed2")
        refused = self.call("/advisories/B/amendments", dict(day=8, severity=1), "feed2", 409,
                            "withdrawn", key="refused")
        self.tick(9)
        exact(self.call("/advisories/B/amendments", dict(day=8, severity=1), "feed2", 409,
                        "withdrawn", key="refused"), refused)
        self.call("/advisories/B/amendments", dict(day=8, severity=1), "feed2", 409, "stale_time")
        self.call("/advisories/B/amendments", dict(day=9, severity=1), "feed2", 409, "withdrawn")
        self.advisory("A")

    def test_ranges_open_close_reopen(self):
        self.basics()
        self.adv("A", "lib", day=0)
        self.scan("d1", [pkg("lib", "1.5.0")], 1)
        self.scan("d2", [pkg("lib", ONE)], 1)
        self.tick(2)
        self.amend("A", 3, ranges=[span(None, "1.2.0")])     # d1 closes, d2 stays
        exact(self.exposures(), [row("d2", "A", "lib", 1)])
        exact(self.exposures(query(as_of=2)), [row("d1", "A", "lib", 1, version="1.5.0"),
                                               row("d2", "A", "lib", 1)])
        self.amend("A", 6, ranges=[span(None, "1.8.0")])     # d1 reopens: a new exposure
        exact(self.exposures(), [row("d1", "A", "lib", 6, version="1.5.0"),
                                 row("d2", "A", "lib", 1)])
        self.amend("A", 8, ranges=[span(ONE, TWO)])          # still held: unchanged
        self.amend("A", 9, ranges=[span("1.2.0", TWO)])      # d2 closes
        exact(self.exposures(), [row("d1", "A", "lib", 6, version="1.5.0")])
        exact(self.exposures(query(as_of=5)), [row("d2", "A", "lib", 1)])
        self.agree_everywhere()

    def test_severity_moves_fix_by(self):
        self.basics()
        self.adv("A", "lib", severity=50, day=0)
        self.scan("d1", [pkg("lib")], 2)                     # criticality 2
        self.tick(4)
        exact(self.exposures(), [row("d1", "A", "lib", 2, 50)])          # fix_by 92
        self.amend("A", 5, severity=95)
        exact(self.exposures(), [row("d1", "A", "lib", 2, 95)])          # fix_by 9
        self.tick(10)
        exact(self.exposures(), [row("d1", "A", "lib", 2, 95, overdue=True)])
        exact(self.summary(), dict(day=10, open_exposures=1, overdue=1, exploited_open=0,
                                   risk=2 * 95 * 5))
        for as_of, sev, overdue in ((4, 50, False), (9, 95, False), (10, 95, True)):
            exact(self.exposures(query(as_of=as_of)),
                  [row("d1", "A", "lib", 2, sev, overdue=overdue)], as_of)
            exact(self.summary(query(as_of=as_of)),
                  dict(day=as_of, open_exposures=1, overdue=int(overdue), exploited_open=0,
                       risk=2 * sev * (5 if overdue else 1)))
        self.amend("A", 12, severity=30)
        exact(self.exposures(), [row("d1", "A", "lib", 2, 30)])          # fix_by 182
        exact(self.summary(), dict(day=12, open_exposures=1, overdue=0, exploited_open=0,
                                   risk=60))
        exact(self.exposures(query(as_of=11)), [row("d1", "A", "lib", 2, 95, overdue=True)])
        exact(self.exposures(query(as_of=11, known=12)),
              [row("d1", "A", "lib", 2, 95, overdue=True)])
        self.agree_everywhere()

    def test_new_records_carry_null_revisions(self):
        self.basics()
        self.adv("A", "lib", day=0)
        self.flag("A", 0)
        self.scan("d1", [pkg("lib")], 0)
        self.accept("d1", "A", 3, 0)
        self.withdraw("A", 1)
        exact(self.call("/advisories/A")["advisory"]["amended_day"], None)


class Withdrawals(Base):
    def test_auth_and_validation(self):
        self.basics()
        self.adv("A", "lib", day=0)
        path = "/advisories/A/withdrawal"
        for role, status in ((None, 401), ("nobody", 401), ("scan", 403), ("blue", 403),
                             ("ops", 403)):
            self.call(path, dict(day=1), role, status)
        self.call("/advisories/none/withdrawal", {"x": 1}, "feed", 404)
        for body in ({}, dict(day=1, severity=5), dict(day=1, ranges=[span(None, TWO)]),
                     dict(day=1, since=1), dict(day=-1), dict(day="1"), dict(day=True),
                     dict(day=None), dict(day=1.5), [dict(day=1)], None):
            with self.subTest(body=body):
                self.call(path, body, "feed", 422, VALID)
        for key in (None, "k" * 201):
            self.call(path, dict(day=1), "feed", 422, VALID, key=key)
        self.advisory("A")
        self.withdraw("A", 1)

    def test_withdrawal_closes_from_then_on(self):
        self.basics()
        self.adv("A", "lib", day=0)
        self.adv("B", "lib", severity=40, day=0)
        self.scan("d1", [pkg("lib")], 1)
        self.scan("d2", [pkg("lib", "1.5.0")], 1)
        self.tick(3)
        first = self.withdraw("A", 4, key="gone")
        exact(self.exposures(), [row("d1", "B", "lib", 1, 40),
                                 row("d2", "B", "lib", 1, 40, version="1.5.0")])
        exact([r["advisory_id"] for r in self.exposures(query(as_of=3))], ["A", "B", "A", "B"])
        exact([r["advisory_id"] for r in self.exposures(query(as_of=4))], ["B", "B"])
        self.tick(5)
        exact(self.call("/advisories/A/withdrawal", dict(day=4), "feed", key="gone"), first)
        self.withdraw("A", 5, status=409, error="withdrawn")
        self.withdraw("A", 4, status=409, error="stale_time")
        self.amend("A", 5, severity=1, status=409, error="withdrawn")
        self.amend("A", 5, ranges=[span(None, "9.0.0")], status=409, error="withdrawn")
        self.flag("A", 5, status=409, error="withdrawn")
        self.flag("A", 5, since=2, status=409, error="withdrawn")
        self.accept("d1", "A", 9, 5, status=409, error="not_exposed")
        self.scan("d3", [pkg("lib")], 2)                     # late, before the withdrawal
        exact(self.exposures(query(as_of=3, deployment_id="d3")),
              [row("d3", "A", "lib", 2), row("d3", "B", "lib", 2, 40)])
        exact(self.exposures(query(deployment_id="d3")), [row("d3", "B", "lib", 2, 40)])
        self.scan("d1", [pkg("lib", "1.2.0")], 5)            # a new scan never reopens it
        self.assertNotIn("A", {r["advisory_id"] for r in self.exposures()})
        self.agree_everywhere()


class LateExploits(Base):
    def test_since_validation_and_conflicts(self):
        self.basics()
        self.adv("A", "lib", day=0)
        self.tick(3)
        self.adv("B", "lib", day=3)
        self.tick(6)
        path = "/advisories/A/exploited"
        for since in (-1, 7, True, False, 1.5, "1", None, [], {}):
            with self.subTest(since=since):
                self.call(path, dict(day=6, since=since), "feed", 422, VALID)
        self.call(path, dict(day=6, since=1, extra=0), "feed", 422, VALID)
        self.call(path, dict(since=1), "feed", 422, VALID)
        self.call("/advisories/none/exploited", dict(day=6, since=9), "feed", 404)
        self.call(path, dict(day=6, since=9), "scan", 403)
        self.call(path, dict(day=6, since=9), "ops", 403)
        refused = self.call("/advisories/B/exploited", dict(day=6, since=2), "feed", 409,
                            "before_publication", key="early")
        self.call("/advisories/B/exploited", dict(day=5, since=2), "feed", 409, "stale_time")
        self.flag("A", 6, since=0)
        self.flag("A", 6, status=409, error="already_exploited")
        self.flag("A", 6, since=6, status=409, error="already_exploited")
        self.flag("A", 5, status=409, error="stale_time")
        self.tick(7)
        exact(self.call("/advisories/B/exploited", dict(day=6, since=2), "feed", 409,
                        "before_publication", key="early"), refused)
        replay = self.flag("B", 7, since=3, key="late")       # since == published_day
        exact(self.call("/advisories/B/exploited", dict(day=7, since=3), "feed", key="late"),
              replay)
        self.adv("C", "lib", day=7)
        self.flag("C", 7, since=7)
        self.adv("D", "lib", day=7)
        self.flag("D", 7)                                     # without since: the flag's day

    def test_retroactive_and_known(self):
        self.basics()
        self.adv("A", "lib", day=0)
        self.scan("d1", [pkg("lib")], 2)                     # red, criticality 2
        self.tick(10)
        self.flag("A", 10, since=4)
        exact(self.exposures(), [row("d1", "A", "lib", 2, exploited=True, overdue=True)])
        for as_of, exploited, overdue in ((3, False, False), (4, True, False),
                                          (9, True, False), (10, True, True)):
            exact(self.exposures(query(as_of=as_of)),
                  [row("d1", "A", "lib", 2, exploited=exploited, overdue=overdue)])
            exact(self.summary(query(as_of=as_of)),
                  dict(day=as_of, open_exposures=1, overdue=int(overdue),
                       exploited_open=int(exploited),
                       risk=180 * (10 if exploited else 1) * (5 if overdue else 1)))
        for known, exploited in ((5, False), (9, False), (10, True)):
            exact(self.exposures(query(as_of=5, known=known)),
                  [row("d1", "A", "lib", 2, exploited=exploited)])
            exact(self.exposures(query(as_of=5, known=known), role="red"),
                  [row("d1", "A", "lib", 2, exploited=exploited)])
            exact(self.summary(query(as_of=5, known=known))["risk"], 1800 if exploited else 180)
        self.agree_everywhere()


if __name__ == "__main__":
    main()
