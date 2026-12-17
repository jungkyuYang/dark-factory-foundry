# Exposure Stage 2 black-box checks

Use disposable services. Tests reset both URLs and replace stored data. Run sequentially from the repository root using Python 3.10+, httpx and Playwright with its Chromium installed. The example assumes Stage 2 listens on port 8080 and the completed Stage 1 service on 8081. No source imports or server process management are involved.

~~~powershell
$py="$env:LOCALAPPDATA/df-harness/venv/Scripts/python.exe"
$env:PLAYWRIGHT_BROWSERS_PATH="$env:LOCALAPPDATA/df-harness/browsers"
$env:BASE_URL="http://127.0.0.1:8080"
$env:STAGE1_URL="http://127.0.0.1:8081"
& $py -B -m unittest discover -s stage-2/tests -k Fixtures -v
& $py -B -m unittest discover -s stage-2/tests -p test_api.py -v
& $py -B -m unittest discover -s stage-2/tests -p test_dashboard.py -v
& $py -B stage-2/tests/restart.py seed
# Kill and start the same disposable Stage 2 container with its disk intact.
# Once /health is ready, run the next command without an intervening reset.
& $py -B stage-2/tests/restart.py verify
$env:BENCHMARK="1"
& $py -B -m unittest discover -s stage-2/tests -k Benchmark -v
~~~

Set SHOTS to an absolute temporary directory outside the repository for browser screenshots. Use a local idle host for the one-second HTTP and ten-second reset/import budgets. The offline Fixtures command needs no service. Without a distinct STAGE1_URL the upgrade check skips. The optional benchmark compares immediate loss on six deterministic single-day scenarios. It is a quality diagnostic, separate from the binding plan rules and full quarter simulation.

| Cases | Coverage |
| --- | --- |
| versions, identity, order | Ascending adjacent bounds and reversals, aliases, length limits, sort order, ecosystem isolation, permutations, atomic refusals |
| validation, tokens, risk | Roles and hidden paths, nested input validation, replay and stale precedence, replacement scans, reopen and deadlines, exact risk |
| restrictions, races, sharing | Yank spellings, inclusive freezes, same-stage restore, concurrent keys and conflicts up to 50 requests, shared vs plain slots |
| randomized, Benchmark | Seeded window, freeze, yank, disjoint range and capacity combinations, independent weighted walk including tie breaks and continued sharing |
| scale, real_upgrade, restart.py | 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 54,000 exposures, cursors and team isolation, real legacy export and response replay, durable disk |
| Dashboard | Chromium at 375 and 1440, delayed fetch, empty and invalid sessions, recovery, keyboard, refresh, all filter options, first 50 rows, long values, state precedence, external request blocking and overflow |

The browser check delays a fetch when present and validates recovery without prescribing a loading indicator or rendering strategy. Visual legibility, startup timing and full-quarter scoring remain separate checks.
