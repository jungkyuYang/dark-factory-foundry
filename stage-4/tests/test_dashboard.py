"""Stage 4 dashboard in real Chromium (opt-in: BROWSER=1). Stage 2 selectors with Stage 4
data: accepted, exploited-and-accepted, overdue, amended and withdrawn advisories; 375 px and
1440 px; loading, empty, error and retry; keyboard; long ids; no request to any other host.
Disposable server only."""
import os
import re
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from contract import API, ECOSYSTEMS, ONE, TWO, base_url, exact, fleet, pkg, span

LONG_DEP = "D" * 64
LONG_PKG = "p" * 64
LONG_VER = ONE + "+" + "z" * 58


def dashboard_fleet():
    config = fleet(3)
    config["deployments"][0]["deployment_id"] = LONG_DEP
    return config


def fillers():
    return [f"{i:03}" + "a" * 61 for i in range(56)]


@unittest.skipUnless(os.getenv("BROWSER"), "opt-in Chromium: set BROWSER=1")
class Dashboard(API):
    def populate(self):
        self.reset(dashboard_fleet())
        for v in (ONE, TWO):
            self.release("lib", v, day=0)
        self.release(LONG_PKG, LONG_VER, "wren", day=0)
        self.release("lib", "1", "heron", day=0)
        self.adv("OV", "lib", severity=95, day=0)
        self.adv("AC", "lib", severity=95, day=0)
        self.adv("EX", "lib", severity=40, day=0)
        self.adv("WD", "lib", day=0)
        self.adv("AM", "lib", severity=50, day=0)
        self.adv("HE", "lib", [span(None, "2")], eco="heron", day=0)
        for aid in fillers():
            self.adv(aid, LONG_PKG, [span(None, TWO)], severity=99, eco="wren", day=0)
        packages = [pkg("lib"), pkg(LONG_PKG, LONG_VER, "wren"), pkg("lib", "1", "heron")]
        self.scan(LONG_DEP, packages, 1)
        self.scan("d2", [pkg("lib")], 1)
        self.tick(12)
        self.accept(LONG_DEP, "AC", 30, 12)
        self.accept(LONG_DEP, "EX", 30, 12)
        self.flag("EX", 12, since=3)
        self.withdraw("WD", 12)
        self.amend("AM", 12, severity=95)
        rows = {r["advisory_id"]: r for r in self.exposures("?deployment_id=" + LONG_DEP)}
        exact((rows["AC"]["overdue"], rows["AC"]["accepted_until"]), (False, 30))
        exact((rows["EX"]["exploited"], rows["EX"]["accepted_until"]), (True, 30))
        exact((rows["OV"]["overdue"], rows["AM"]["fix_by"]), (True, 8))
        self.assertNotIn("WD", rows)

    def test_browser(self):
        try:
            from playwright.sync_api import expect, sync_playwright
        except ImportError:
            self.skipTest("playwright is not installed")
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            try:
                for width in (375, 1440):
                    with self.subTest(width=width):
                        self.reset(dashboard_fleet())
                        context = browser.new_context(viewport={"width": width, "height": 860},
                                                      service_workers="block")
                        try:
                            self.exercise(context, width, expect)
                        finally:
                            context.close()
            finally:
                browser.close()

    def exercise(self, context, width, expect):
        page = context.new_page()
        page.set_default_timeout(5000)
        origin = urlsplit(base_url())
        external, held = [], []
        hold = {"on": False}

        def intercept(route):
            url = urlsplit(route.request.url)
            if url.scheme in ("http", "https", "ws", "wss") and url.netloc != origin.netloc:
                external.append(route.request.url)
                return route.abort()
            if hold["on"] and route.request.resource_type in ("fetch", "xhr"):
                held.append(route)
                return None
            return route.continue_()
        context.route("**/*", intercept)
        page.on("websocket", lambda ws: external.append(ws.url)
                if urlsplit(ws.url).netloc != origin.netloc else None)
        get = page.get_by_test_id
        token, enter, refresh, error, select, container = map(get, (
            "dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
            "exposures-ecosystem", "exposures"))

        def capture(state):
            exact(external, [], "requests to other hosts")
            exact(page.evaluate("document.documentElement.scrollWidth - innerWidth"), 0,
                  f"horizontal overflow at {width}px ({state})")
            for src in page.evaluate("""[...document.querySelectorAll(
                    'script[src],link[href],img[src],iframe[src]')].map(e=>e.src||e.href)"""):
                self.assertIn(urlsplit(src).netloc, ("", origin.netloc), src)
            if os.getenv("SHOTS"):
                page.screenshot(path=str(Path(os.environ["SHOTS"]) / f"{width}-{state}.png"),
                                full_page=True)

        def private():
            expect(page.locator('[data-testid^="summary-"]:visible,'
                                '[data-testid^="exposure-"]:visible')).to_have_count(0)

        def press(target, key):
            target.focus()
            expect(target).to_be_focused()
            page.keyboard.press(key)

        def check(eco, state):
            summary = self.summary()
            for k, v in summary.items():
                cell = get("summary-" + k.replace("_", "-"))
                expect(cell).to_be_visible()
                expect(cell).to_have_text(str(v))
            expect(error).to_be_hidden()
            expect(select).to_have_value(eco)
            rows = self.exposures("?limit=50" + ("&ecosystem=" + eco if eco else ""),
                                  more=self.more(eco))
            children = container.locator(":scope > *")
            expect(children).to_have_count(len(rows))
            for i, r in enumerate(rows):
                prefix = "exposure-" + r["deployment_id"] + "/" + r["advisory_id"]
                child = children.nth(i)
                expect(child).to_have_attribute("data-testid", prefix)
                if i < 8:
                    expect(child).to_be_visible()
                state_text = "exploited" if r["exploited"] else \
                    "overdue" if r["overdue"] else "open"
                for name, value in (("package", r["ecosystem"] + " " + r["package"]),
                                    ("version", r["version"]), ("due", str(r["fix_by"])),
                                    ("state", state_text)):
                    expect(child.get_by_test_id(prefix + "-" + name)).to_have_text(value)
            capture(state)

        self.assertEqual(page.goto(base_url() + "/dashboard").status, 200)
        expect(token).to_be_visible()
        expect(enter).to_be_visible()
        expect(error).to_be_hidden()
        private()
        capture("initial")
        token.fill("red")                                # a team token is not the ops token
        press(enter, "Enter")
        expect(error).to_be_visible()
        expect(error).to_have_text(re.compile(r"\S"))
        private()
        capture("invalid")
        # Loading: hold the client's reads, then fail them; nothing of the fleet may show.
        token.fill("ops")
        hold["on"] = True
        press(enter, "Enter")
        page.wait_for_timeout(300)
        private()
        hold["on"] = False
        for route in held:
            route.abort()
        page.wait_for_timeout(200)
        private()
        capture("loading-failed")
        # Retry: the same token opens the (empty) fleet.
        if not token.is_visible():
            page.goto(base_url() + "/dashboard")
        token.fill("ops")
        press(enter, "Space")
        check("", "empty")
        options = select.locator("option").evaluate_all("els => els.map(x => x.value)")
        self.assertCountEqual(options, ["", *ECOSYSTEMS])
        self.populate()
        press(refresh, "Enter")
        check("", "populated")                           # first 50: the long wren rows
        for eco in ("wren", "heron", "crane", "plain"):
            press(select, "Home")
            for _ in range(options.index(eco)):
                page.keyboard.press("ArrowDown")
            page.keyboard.press("Enter")
            if select.input_value() != eco:
                select.select_option(eco)
            check(eco, eco)
        texts = {r: get(f"exposure-{LONG_DEP}/{r}-state").inner_text().strip()
                 for r in ("OV", "AC", "EX", "AM")}
        exact(texts, dict(OV="overdue", AC="open", EX="exploited", AM="overdue"))
        expect(page.locator(f'[data-testid="exposure-{LONG_DEP}/WD"]')).to_have_count(0)
        self.amend("OV", 12, severity=30)                # no longer overdue: fix_by 181
        press(refresh, "Space")
        check("plain", "refreshed")
        expect(get(f"exposure-{LONG_DEP}/OV-state")).to_have_text("open")
        token.fill("bad")
        press(enter, "Enter")
        expect(error).to_be_visible()
        private()
        self.assertNotIn(LONG_DEP, page.locator("body").inner_text())
        capture("error")
        token.fill("ops")
        press(enter, "Enter")
        expect(error).to_be_hidden()
        check(select.input_value(), "recovered")

    def more(self, eco):
        total = len(self.call("/exposures?limit=500" + ("&ecosystem=" + eco if eco else ""))
                    ["exposures"])
        return total > 50


class DashboardFixtures(unittest.TestCase):
    def test_fixture_shapes(self):
        exact(len(LONG_DEP), 64)
        exact(len(LONG_VER), 64)
        exact(len(set(fillers())), 56)
        self.assertTrue(all(len(a) == 64 for a in fillers()))
        exact(dashboard_fleet()["deployments"][0]["deployment_id"], LONG_DEP)


if __name__ == "__main__":
    from contract import main
    main()
