# Exposure Stage 4 black-box checks

Written from `stage-4.md` (plus stages 1-3) before any Stage 4 production code. The suites
talk to a live service over HTTP and real Chromium only. They import no production module and
no organizer code. `oracle.py` is an independent reference model of the specification. Every
successful request is mirrored into it, and the service's exposures, summary, deployments,
`as_of`/`known` reads and plans are compared with it.

**Every target must be disposable.** Each test resets the service, and the upgrade tests also
reset the earlier-stage services. Never point two URLs at the same state. Run groups one after
another with an overall bound per group (for example 600 s). The per-request bound is the
specification's own: 1 s, or 10 s for `/_test/reset` and `/_test/import`. Latency is logged
(`[timing]` lines and a final slowest-request line). No tighter latency target is asserted.

## Requirements

Python 3.10+, `httpx==0.28.1`, and `pytest` (optional; plain `unittest` works). The browser
group also needs Playwright with its Chromium. Run from `stage-4/tests`.

## Commands (PowerShell, local harness venv; substitute ports and container names)

```powershell
$py="$env:LOCALAPPDATA/df-harness/venv/Scripts/python.exe"
$env:PLAYWRIGHT_BROWSERS_PATH="$env:LOCALAPPDATA/df-harness/browsers"
& $py -B offline.py                                    # no HTTP: collection + model self-checks
$env:BASE_URL="http://127.0.0.1:8304"                  # or: pytest --base-url URL
& $py -B -m pytest -p no:cacheprovider -v test_revisions.py test_history.py test_acceptance.py
& $py -B -m pytest -p no:cacheprovider -v test_transfer.py::Roundtrip test_scale.py::Dependencies
# upgrades: three disposable earlier-stage services (stage-1/2/3 Dockerfiles of this repo)
$env:STAGE1_URL="http://127.0.0.1:8301"; $env:STAGE2_URL="http://127.0.0.1:8302"; $env:STAGE3_URL="http://127.0.0.1:8303"
& $py -B -m pytest -p no:cacheprovider -v test_transfer.py::Upgrade
# restart: kill -9 and start the dedicated container of BASE_URL, then verify
$env:RESTART_CONTAINER="disposable-stage4"
& $py -B -m pytest -p no:cacheprovider -v test_transfer.py::Roundtrip::test_restart_keeps_state_and_replies
& $py -B restart.py --container disposable-stage4      # same probe as a script; or: seed / verify --state FILE
$env:SCALE="1";   & $py -B -m pytest -p no:cacheprovider -v -s test_scale.py::Volume
$env:BROWSER="1"; & $py -B -m pytest -p no:cacheprovider -v test_dashboard.py   # SHOTS=dir saves screenshots
$env:QUALITY="1"; & $py -B -m pytest -p no:cacheprovider -v -s test_acceptance.py::PlanOracle
```

Every file also runs directly: `python -B test_history.py --base-url URL [Class.test]`. In a
POSIX shell, export the same variables. Unset the optional flags to disable their groups.
Skipped groups say what they need.

## Coverage map

| Spec part | Tests |
|---|---|
| Amendments | `test_revisions.Amendments`: 401/403 (scanner, team, ops)/404, check order, 40+ malformed bodies (missing/extra fields, types, bounds, ranges, heron versions, keys), values preserved across sequential and same-day amendments, `amended_day`, section 12 replay after state change, `idempotency_key_reuse` (body, path, stale body), caller-scoped keys after token rotation, replay of a `withdrawn` refusal, ranges close/reopen (new `opened_day`), severity moving `fix_by`, `overdue` and risk now and `as_of` |
| Withdrawals | `test_revisions.Withdrawals`: auth, body is `day` only, replay, `409 withdrawn` for withdrawal/amendment/flag, stale before state, history before vs on/after withdrawal, late scan dated before it, no reopening, `not_exposed` acceptance |
| Exploits found late | `test_revisions.LateExploits`: `since` types and bounds, `before_publication` (and its replay), `already_exploited`, stale first, `since` = published day, omitted `since`, retroactive `exploited` and x10 weight by `as_of`, `known` before/after the flag for ops and team |
| Exposures over time, late scans | `test_history.LateScans`: 14-day bound (14 ok, 15 `stale_time`), 11 other endpoints still stale, `last_scan_day` and `as_of` deployments, earlier opening and `fix_by`, clean late scan splitting an exposure, superseded interval changes only the past, same-day ties by acceptance order, late scan versus publication, amendment and criticality change |
| Reading what was known | `test_history.Known`: `known` validity (without `as_of`, below `as_of`, above the highest day, non-integers, with pagination/filters, 401/403), equality when nothing was late, exact acceptance-prefix rule (a late scan accepted before vs after a request dated later than `known`), team scope, pagination, mixed acceptances/amendments/withdrawals |
| Order independence (oracle) | `test_history.Oracle`: three seeded quarters sent on time and with scans delayed by up to 14 days. Every `as_of` must match between the two orders and the model, and every `known` must match the model. Three live random histories with refusals (`stale_time`, `withdrawn`, `already_exploited`, `before_publication`, `not_exposed`, `not_found`), acceptances, plans and team reads |
| Concurrency | `test_history.Concurrency`: 50 same-key amendments, contested key with two bodies, 39 simultaneous late scans/amendments/acceptances, 40 scans across the 14/15-day bound, 30 same-key acceptances, 12 same-key plans and `already_planned` |
| Accepted risk | `test_acceptance.Acceptances`: auth, another team's / unknown deployment 404, `not_exposed` (unknown advisory, never scanned, closed), 20+ malformed bodies, `until == day`, stale before state, section 12 replay of 201 and of `not_exposed` after the state changed, key reuse across paths, caller-scoped keys, `accepted_until` max of overlaps, `from-1`/`until+1` bounds, weight 0 and not overdue while counted and still `exploited_open`, expiry, reopened exposure still covered, rule 4 ignoring accepted exposures and restored on expiry |
| Upgrades that fail | `test_acceptance.FailedUpgrades`: plan changes nothing; unperformed, partly performed and coordinated-set failures are planned again correctly |
| Plans (oracle) | `test_acceptance.PlanOracle`: six seeded quarters with windows, window changes, freezes, yanks, plain and shared heron slots, requirements, amendments, withdrawals, acceptances, late scans and failed upgrades. Every plan must satisfy rule 3 and an exhaustive rule 4 check. The one-day quality probe compares with the starting policy (printed; asserted with `QUALITY=1`) |
| State transfer, restarts | `test_transfer.Roundtrip`: Stage 4 export/import (twice) keeps replies, records, every `as_of`/`known`, late-scan window and continues. Malformed/foreign/truncated imports and invalid resets are 422 and change nothing. `kill` + `start` durability (`RESTART_CONTAINER`, or `restart.py`) |
| Stage 1/2/3 -> 4 | `test_transfer.Upgrade`: real exports of disposable earlier services. Exact replay including refusals, `amended_day`/`withdrawn_day`/`accepted_until` null, the floor (scan before the document's highest day `stale_time` even within 14 days; `known` below it 422; `as_of` below it 422 for stage 1/2), late scans after it, `known` prefix after import, amend/accept/withdraw imported data, floor kept through a later Stage 4 roundtrip |
| Budgets | `test_scale.Dependencies` (default): 28-package infeasible chain plus a cycle (30 packages), heron diamond sharing slots across deployments, then late scans, amendments and acceptances; every request within 1 s. `test_scale.Volume` (`SCALE=1`): 300 deployments x 30 packages, 600 advisories, 180 days, withdrawal/amendment/late scan/acceptance at full scale, `as_of`/`known` summaries and tail pages, 10 s import |
| Dashboard | `test_dashboard` (`BROWSER=1`): Chromium at 375 and 1440 px with zero horizontal overflow, all Stage 2 selectors, row order/first 50, accepted -> `open`, exploited+accepted -> `exploited`, overdue, amended due, withdrawn rows absent, invalid team token error with no fleet shown, held then failed reads, retry, keyboard (Enter/Space/arrows), filter kept on refresh, 64-character ids and versions, no request or resource from any other host |

## Limitations

- The reference model handles the canonical versions the suites use (plain `X.Y.Z`, heron
  integers). Exhaustive rule-4 search stops after 4,096 sets per deployment. It never reports
  a violation it has not verified, and a missed one is possible only on the 30-package chain.
- Precedence between two refusals that the specification does not order is not asserted:
  `withdrawn` vs `already_exploited`/`before_publication`, unknown deployment vs
  `not_exposed`, and the 422s among `limit`/`after`/`as_of`/`known`. Plan content beyond rules
  3/4 is not asserted, and nothing is asserted about the starting policy unless
  `QUALITY=1`.
- Tampered-but-well-formed exports cannot be told apart without knowing the service's format.
  The import tests use foreign, truncated and nulled documents.
- The upgrade tests need real earlier-stage services. The restart tests need a dedicated
  Docker container. Both skip when unset. The browser test checks observable behaviour. Visual
  polish needs human review.
- Two readings are taken as the plain meaning of the text. (1) A scan's `200 {"deployment"}`
  is the deployment's current record, also for a late scan, so it equals the following
  `GET /deployments/{id}`. (2) An acceptance covers its deployment and advisory, so it also
  covers an exposure that reopens within `[from, until]`.
- The suites were verified offline (compile, collection, fixtures, model self-checks). They
  have not been run against a Stage 4 service, because none exists yet.
