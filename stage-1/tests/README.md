# Exposure Stage 1 black-box tests

Use Python 3.10+ with the standard library. Run from the repository root.
Live tests repeatedly **erase all service state**. Use a dedicated loopback instance.
No production files or organizer code are imported.

```sh
python -B -m unittest discover -v -s stage-1/tests
export BASE_URL=http://127.0.0.1:8080
python -B stage-1/tests/test_contract.py
RESTART_CONTAINER=disposable-exposure python -B stage-1/tests/test_contract.py Contract.test_crash
SCALE=1 TIMING=1 python -B stage-1/tests/test_contract.py Contract.test_volume
TIMING=1 python -B stage-1/tests/test_contract.py Contract.test_races
BENCHMARK=1 python -B stage-1/tests/test_contract.py Contract.test_loss
```

Without BASE_URL discovery runs the offline oracle and skips all service tests.
Set the same variables via PowerShell's $env: prefix on Windows. For crash testing,
supply the exact Docker container serving BASE_URL. This kills it without graceful
shutdown, starts the same container and leaves it running. Disable automatic restart.
Capture stdout and stderr together outside the repo for each invocation. Unittest
prints case names and failures. TIMING checks client wall time including connection
and transfer against 1 s ordinary and 10 s reset/import and prints peaks.
Use an isolated host for timing. The default suite checks semantics with a 20 s
socket guard. Run opt-ins sequentially.

| Sections | Methods and evidence |
|---|---|
| 1–5 | reset, access_and_precedence, validation check replacement, health, closed schemas, invalid tokens, scope, ordering and boundaries |
| 6–9, 11 | lifecycle, pages trace scan and publication, inclusive/exclusive versions, fixed deadlines, risk, team visibility and cursors |
| 1, 8–11 | windows_and_gaps, seeded_plans enumerate newer versions and check eligibility, uniqueness and remaining actionable pairs with permuted fixtures. Upgrade order and target choice are free |
| 2, 12–13 | transfer, crash replay all seven write paths, including a stored refusal, rotated identities and historical snapshots. races synchronizes 50 clients for equal keys, conflicting bodies, plan contention and independent writes |
| 2, 11, 13 | volume loads 20 teams, 300 deployments, 100 packages, 3000 releases, 600 advisories, 30 packages per deployment and 180 days. Checks 180000 exposures, 64-bit risk and restore |
| 11, 14 | loss compares 20 seeded one-day outcomes with a local starting policy. Aggregate non-degradation is an optional quality check, outside API conformance |

Full quarter loss, cold container startup, PORT, CPU/memory and network isolation
remain separate harness and simulator checks. Import internals are opaque. Tests
check foreign documents and observable replacement, not a prescribed encoding.
No browser or prior-stage upgrade applies.
