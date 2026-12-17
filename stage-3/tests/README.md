# Exposure Stage 3 black-box checks

Use Python 3.10+ with httpx 0.28.1. Browser mode also uses Playwright and its Chromium binary. Run from stage-3/tests. **Every target must be disposable.** Tests reset the configured servers, including optional earlier versions. Never point two URLs at the same state. No production imports or organizer code are needed.

PowerShell with the local harness environment, substituting the actual loopback ports and dedicated container name:

```powershell
$py="$env:LOCALAPPDATA/df-harness/venv/Scripts/python.exe"
$env:PLAYWRIGHT_BROWSERS_PATH="$env:LOCALAPPDATA/df-harness/browsers"
& $py -B offline.py
$env:BASE_URL="http://127.0.0.1:8303"
& $py -B test_contract.py
$env:STAGE1_URL="http://127.0.0.1:8301"
$env:STAGE2_URL="http://127.0.0.1:8302"
& $py -B test_contract.py Transfer.test_stage1 Transfer.test_stage2
$env:RESTART_CONTAINER="disposable-stage3"
& $py -B test_contract.py Transfer.test_restart
$env:BROWSER="1"
& $py -B test_contract.py Dashboard
$env:SCALE="1"
& $py -B test_contract.py Volume
$env:QUALITY="1"
& $py -B test_contract.py Planning.test_quality_probe
```

In a POSIX shell, export the same variables and use `python -B test_contract.py` for all enabled groups. Unset optional flags to disable them. Restart kills and starts only the named Docker container. Run sequentially. HTTP timeouts are 1 s, or 10 s for import/reset. The suite prints plan, import and slow request wall times including transport. Use a separate overall timeout for each group (e.g. 300 s). A browser wait is a synchronization bound. It is independent of HTTP latency.

| Tests | Coverage |
|---|---|
| Records | Required fields, omitted and explicit lists, unknown fields, version equivalence, permissions, malformed input, stale and conflicting retries, 50 simultaneous requests, racing scans and plans, roots, diamonds, missing nodes, cycles, history, risk, filters and pagination |
| Planning | Simultaneous constraints, 2 vs 3 slots, spare capacity, transitive cycles, windows, freezes, yanks, shared vs private slots, ecosystem bounds, 15 graphs with seed 3187 in both insertion orders, exhaustive legal extensions |
| Transfer | Stage 1 and 2 replay, identity and floor, same-stage roundtrip, rejected import/reset, crash recovery, token rotation, negative replay |
| Dashboard | Chromium 375 and 1440, host isolation, keyboard open, pending client reads and retry, invalid token privacy, empty and populated rows, all selectors, filter, refresh, first 50 and overflow |
| Volume | 30-package infeasible chain with ten alternatives per node, 300 deployments with 600 advisories and 180 days, historical tail pagination and repeated restore |
| Planning.test_quality_probe | Seed 9201, independent upgrades with unique weights. Reports one-day residual loss against the starting walk. QUALITY enables a separate non-degradation assertion. |

The public API creates deployments only at reset. Tests cover never-scanned and unknown IDs, then later scans and publications. Invalid limit, after and as_of share one error code with free-form text, so precedence among those errors cannot be distinguished reliably. The browser checks observable layout and behavior. Visual polish needs human review. The independent loss probe does not estimate quarter scores. Run official standard, shared and staggered profiles separately with multiple fresh seeds such as 23, 59 and 97, auditing before and after restore. No particular discretionary plan or quarter score is required by these contract tests.
