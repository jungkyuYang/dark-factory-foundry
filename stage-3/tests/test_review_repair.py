"""Restore provenance, atomic validation, and browser refresh regressions."""

import base64
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import unittest
import zlib

from playwright.sync_api import expect, sync_playwright

from contract import BASE, OLD, Service, adv, pkg, same, scan


def canonical(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()


def transfer_document(document, entries, format_name, packed=False):
    if packed:
        block = zlib.compress(b"\n".join(map(canonical, entries)), level=1)
        entries = [base64.b64encode(block).decode("ascii")]
    digest = hashlib.sha256(canonical(document["initial"]) + b"\n" + canonical(entries))
    return {**document, "format": format_name, "journal": entries, "sha256": digest.hexdigest()}


class RestoreRepair(Service):
    def export(self, url=BASE):
        return self.call("/_test/export", token=None, url=url)

    def test_retag_refusal_preserves_state_and_receipts(self):
        release = dict(pkg("heron", "1"), day=1)
        self.call("/releases", release, "feed", 201, key="heron-one")
        doc = self.export()
        retagged = dict(doc, format="exposure-stage-1-journal")
        packed = transfer_document(doc, doc["journal"], "exposure-stage-1-journal-zlib", True)

        yank = dict(release, version="1.0", day=2)
        receipt = self.call("/yanks", yank, "feed", key="yank-one")
        before = self.export()
        for candidate in (retagged, packed):
            self.call("/_test/import", candidate, None, 422)
            same(self.export(), before)
            same(self.call("/yanks", yank, "feed", key="yank-one"), receipt)
        self.call("/yanks", yank, "feed", 409, "already_yanked")

        self.call("/_test/import", doc, None, 204)
        same(self.call("/summary")["day"], 1)
        same(self.call("/yanks", yank, "feed", key="yank-one"), receipt)

    @unittest.skipUnless(OLD and OLD != BASE, "requires a separate Stage 1 service")
    def test_legacy_and_mixed_histories_keep_exact_replay(self):
        self.reset(url=OLD)
        body = {"package": "lib", "version": "1.0.0", "day": 1}
        headers = {"Authorization": "Bearer feed", "Idempotency-Key": "original-release"}
        original = self.client.post(OLD + "/releases", headers=headers, json=body)
        self.assertEqual(original.status_code, 201)
        self.call("/releases", dict(body, version="2.0.0"), "feed", 201, url=OLD)
        scan_body = dict(day=2, packages=[{"package": "lib", "version": "1.0.0"}])
        scanned = self.call(scan(), scan_body, "scanner", key="original-scan", url=OLD)
        advisory = adv(day=2)
        advisory.pop("ecosystem")
        self.call("/advisories", advisory, "feed", 201, url=OLD)
        plan_body = dict(day=2, slots=1)
        planned = self.call("/plans", plan_body, "ops", 201, key="original-plan", url=OLD)
        self.assertEqual(len(planned["plan"]["upgrades"]), 1)
        legacy = self.export(OLD)
        packed = transfer_document(legacy, legacy["journal"], "exposure-stage-1-journal-zlib", True)
        for source in (legacy, packed):
            self.call("/_test/import", source, None, 204)
            same(self.call(scan(), scan_body, "scanner", key="original-scan"), scanned)
            self.release(pkg("wren", "1.0.0+build"), day=3)
            mixed = self.export()
            self.reset()
            self.call("/_test/import", mixed, None, 204)
            retry = self.client.post(BASE + "/releases", headers=headers, json=body)
            self.assertEqual((retry.status_code, retry.content),
                             (original.status_code, original.content))
            same(self.call("/plans", plan_body, "ops", 201, key="original-plan"), planned)
            same(self.call("/deployments/D0")["deployment"]["packages"], [pkg()])
            self.call("/releases", dict(pkg("wren"), day=4), "feed", 409, "already_released")

    def test_late_plan_corruption_is_atomic(self):
        for version in ("1", "2"):
            self.release(pkg("heron", version))
        self.publish(adv(e="heron", hi="2"))
        for deployment in range(2):
            self.install(deployment, [pkg("heron", "1.0")])
        plan_body = dict(day=1, slots=1)
        receipt = self.call("/plans", plan_body, "ops", 201, key="saved-plan")
        self.assertEqual(len(receipt["plan"]["upgrades"]), 2)
        original = self.export()
        self.call("/yanks", dict(pkg("heron", "2"), day=2), "feed")
        before = self.export()
        for defect in ("duplicate", "boolean-day", "malformed", "unfilled"):
            entries = deepcopy(original["journal"])
            plan = entries[-1][4][1]["plan"]
            if defect == "duplicate":
                plan["upgrades"].append(plan["upgrades"][0])
            elif defect == "boolean-day":
                plan["day"] = True
            elif defect == "malformed":
                plan["upgrades"][0] = []
            else:
                plan["upgrades"].clear()
            for packed in (False, True):
                with self.subTest(defect=defect, packed=packed):
                    fmt = original["format"] + ("-zlib" if packed else "")
                    bad = transfer_document(original, entries, fmt, packed)
                    self.call("/_test/import", bad, None, 422)
                    same(self.export(), before)
        self.call("/_test/import", original, None, 204)
        same(self.call("/plans", plan_body, "ops", 201, key="saved-plan"), receipt)
        self.call("/yanks", dict(pkg("heron", "2.0"), day=2), "feed")


class RefreshRepair(Service):
    def test_latest_filter_keeps_refresh_summary_in_both_response_orders(self):
        with sync_playwright() as pw, pw.chromium.launch(channel="chromium") as browser:
            for width in (375, 1440):
                for summary_first in (True, False):
                    with self.subTest(width=width, summary_first=summary_first):
                        self.exercise(browser, width, summary_first)

    def exercise(self, browser, width, summary_first):
        self.reset()
        items = [pkg("wren"), pkg("heron", "1")]
        for item in items:
            self.release(item)
        self.publish(adv("W", "wren"))
        self.publish(adv("H", "heron", hi="2"))
        self.install(0, items)
        with browser.new_context(viewport={"width": width, "height": 900}) as context:
            page = context.new_page()
            page.goto(BASE + "/dashboard")
            get = page.get_by_test_id
            get("dashboard-token").fill("ops")
            get("dashboard-open").press("Enter")
            expect(get("summary-day")).to_have_text("0")
            get("exposures-ecosystem").select_option("wren")
            expect(get("exposure-D0/W")).to_be_visible()
            self.call("/advisories/W/exploited", dict(day=10), "feed")

            held = {"summary": [], "heron": []}
            def hold(which, route):
                held[which].append(route)
                page.evaluate("which => document.documentElement.dataset[which] = 'held'", which)

            page.route("**/summary", lambda route: hold("summary", route))
            page.route("**/exposures?*ecosystem=heron", lambda route: hold("heron", route))
            get("dashboard-refresh").press("Enter")
            expect(page.locator("html")).to_have_attribute("data-summary", "held")
            get("exposures-ecosystem").select_option("heron")
            expect(page.locator("html")).to_have_attribute("data-heron", "held")
            first, second = ("summary", "heron") if summary_first else ("heron", "summary")
            urls = {"summary": "**/summary", "heron": "**/exposures?*ecosystem=heron"}
            for which in (first, second):
                with page.expect_response(urls[which]):
                    held[which].pop().continue_()

            for key, value in self.call("/summary").items():
                expect(get("summary-" + key.replace("_", "-"))).to_have_text(str(value))
            expect(get("exposure-D0/H-state")).to_have_text("overdue")
            expect(get("exposure-D0/W")).to_have_count(0)
            expect(get("exposures-ecosystem")).to_have_value("heron")
            self.assertEqual(page.evaluate("document.documentElement.scrollWidth"), width)
            if os.getenv("SHOTS"):
                order = "summary-first" if summary_first else "rows-first"
                page.screenshot(path=Path(os.environ["SHOTS"]) / f"{width}-refresh-{order}.png")
