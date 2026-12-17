import os
import re
import time
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from contract import BASE, ECO, Service, adv, fleet, pkg, same


def dashboard_data():
    config = fleet()
    config["deployments"][0]["deployment_id"] = "D"*64
    packages = [pkg(e, "1.0.0", "p"*64) for e in ECO]
    packages[1]["version"] += "+" + "z"*58
    advisories = [adv(f"{i:03}"+"a"*61, ECO[i%4], s=99 if i%3 else 10, p="p"*64)
                  for i in range(60)]
    return config, packages, advisories


class Dashboard(Service):
    def test_browser(self):
        with sync_playwright() as pw:
            browser = pw.chromium.launch(channel="chromium")
            try:
                for width in [375,1440]:
                    with self.subTest(width=width):
                        self.reset()
                        context = browser.new_context(viewport={"width":width,"height":850},
                                                      service_workers="block")
                        try:
                            self.exercise(context,width)
                        finally:
                            context.close()
            finally:
                browser.close()

    def exercise(self,context,width):
        page = context.new_page()
        external, delayed = [], []
        origin = urlsplit(BASE)
        def intercept(route):
            url = urlsplit(route.request.url)
            if url.scheme in ("http","https") and url.netloc != origin.netloc:
                external.append(url.netloc)
                return route.abort()
            if delayed and route.request.resource_type in ("fetch","xhr"):
                delayed.clear()
                time.sleep(.25)
            route.continue_()
        context.route("**/*",intercept)
        page.on("websocket",lambda ws: external.append(ws.url) if
                urlsplit(ws.url).netloc != origin.netloc else None)
        get = page.get_by_test_id
        token, enter, refresh, error, select, container = map(get,[
            "dashboard-token","dashboard-open","dashboard-refresh","dashboard-error",
            "exposures-ecosystem","exposures"])
        def capture(state):
            self.assertEqual(external,[])
            self.assertEqual(page.evaluate("document.documentElement.scrollWidth - innerWidth"),0)
            if os.getenv("SHOTS"):
                path = Path(os.environ["SHOTS"])/f"{width}-{state}.png"
                page.screenshot(path=str(path),full_page=True)
        def private():
            expect(page.locator('[data-testid^="summary-"]:visible,[data-testid^="exposure-"]:visible')).to_have_count(0)
        def keyboard(target,key):
            target.focus()
            expect(target).to_be_focused()
            page.keyboard.press(key)
        def check(e,state):
            summary = self.call("/summary")
            for k,v in summary.items():
                element = get("summary-"+k.replace("_","-"))
                expect(element).to_be_visible()
                expect(element).to_have_text(str(v))
            expect(error).to_be_hidden()
            expect(select).to_have_value(e)
            expect(container).to_be_attached()
            rows = self.rows("?limit=500"+("&ecosystem="+e if e else ""))[:50]
            children = container.locator(":scope > *")
            expect(children).to_have_count(len(rows))
            for i,row in enumerate(rows):
                prefix = "exposure-"+row["deployment_id"]+"/"+row["advisory_id"]
                child = children.nth(i)
                expect(child).to_have_attribute("data-testid",prefix)
                expect(child).to_be_visible()
                fields = {"package":row["ecosystem"]+" "+row["package"],"version":row["version"],
                          "due":str(row["fix_by"]),"state":"exploited" if row["exploited"]
                          else "overdue" if row["overdue"] else "open"}
                for name,value in fields.items():
                    cell = child.get_by_test_id(prefix+"-"+name)
                    expect(cell).to_be_visible()
                    expect(cell).to_have_text(value)
            capture(state)
        response = page.goto(BASE+"/dashboard")
        self.assertEqual(response.status,200)
        expect(token).to_be_visible()
        expect(enter).to_be_visible()
        expect(error).to_be_hidden()
        private()
        capture("initial")
        token.fill("team0")
        keyboard(enter,"Enter")
        expect(error).to_be_visible()
        expect(error).to_have_text(re.compile(r"\S"))
        private()
        capture("invalid")
        token.fill("ops")
        delayed.append(True)
        keyboard(enter,"Space")
        check("","empty")
        expect(select.locator("option")).to_have_count(5)
        options = select.locator("option").evaluate_all("els=>els.map(x=>x.value)")
        same(sorted(options),sorted(["",*ECO]))
        config, packages, advisories = dashboard_data()
        self.reset(config)
        for item in packages:
            self.release(item)
        for a in reversed(advisories):
            self.publish(a)
        for deployment in config["deployments"]:
            self.call("/deployments/"+deployment["deployment_id"]+"/scans",
                      dict(day=0,packages=packages),"scanner")
        for a in advisories[:3]:
            self.call("/advisories/"+a["advisory_id"]+"/exploited",dict(day=8),"feed")
        keyboard(refresh,"Enter")
        check("","full")
        for e in ECO:
            keyboard(select,"Home")
            for _ in range(options.index(e)):
                page.keyboard.press("ArrowDown")
            page.keyboard.press("Enter")
            check(e,e)
        self.call("/advisories/"+advisories[3]["advisory_id"]+"/exploited",dict(day=9),"feed")
        keyboard(refresh,"Space")
        check("crane","refresh")
        token.fill("invalid")
        keyboard(enter,"Enter")
        expect(error).to_be_visible()
        expect(error).to_have_text(re.compile(r"\S"))
        private()
        self.assertNotIn("p"*64,page.locator("body").inner_text())
        capture("error")
        token.fill("ops")
        keyboard(enter,"Enter")
        expect(error).to_be_hidden()
        expect(get("summary-day")).to_have_text("9")
        select.select_option("")
        check("","retry")


class BrowserFixtures(unittest.TestCase):
    def test_data(self):
        config,items,advisories = dashboard_data()
        same(len(items[1]["version"]),64)
        same(len(config["deployments"][0]["deployment_id"]),64)
        same(len({a["advisory_id"] for a in advisories}),60)
        for e in ECO:
            same(sum(a["ecosystem"]==e for a in advisories)*2,30)
