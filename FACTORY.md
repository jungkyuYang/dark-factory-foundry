# Foundry — Reusable 4-Seat Blind-Test-First Autonomous Software Factory

Foundry is a 100% generic, domain-independent, event-driven 4-seat software dark factory built for BAND Desktop. Any team can point `mandates/` at a brand-new multi-stage HTTP/UI service specification with **zero edits to the mandate files**.

---

## 1. Seat Roster & Cross-Model Topology

Foundry separates coordination/building from blind spec-first test authoring and adversarial review across distinct model families to eliminate confirmation bias. When Codex hit its weekly subscription cap at the end of Stage 3 (`2026-12-17 20:36 KST`, resetting after the hackathon deadline), the identical 4-seat generic mandate architecture continued seamlessly into Stage 4 on Antigravity ACP seats.

| Seat Handle | Stages | Role | Harness | Model | Effort | Git Identity |
| :--- | :---: | :--- | :--- | :--- | :---: | :--- |
| `@foundrylead` | 1–3 | Coordinator & Single Router | Codex (`codex-app-server`) | `gpt-6.2-sol` | `medium` | `foundrylead <foundrylead@local>` |
| `@foundrytest` | 1–3 | Blind Spec-First Black-Box Tester | Codex (`codex-app-server`) | `gpt-6.3-astra` | `medium` | `foundrytest <foundrytest@local>` |
| `@foundrybuild` | 1–3 | Full-Stack Service, Optimizer & UI Builder | Codex (`codex-app-server`) | `gpt-6.2-sol` | `medium` | `foundrybuild <foundrybuild@local>` |
| `@foundryreview` | 1–3 | Independent Adversarial Spec-Auditor | Codex (`codex-app-server`) | `gpt-6.3-astra` | `medium` | `foundryreview <foundryreview@local>` |
| `@agylead` | 4 | Stage 4 Coordinator & Single Router | Antigravity (`acp`) | `gemini-4-neon` | default | `agylead <agylead@local>` |
| `@agytest` | 4 | Stage 4 Blind Spec-First Black-Box Tester | Antigravity (`acp`) | `claude-opus-5-5` | default | `agytest <agytest@local>` |
| `@agybuild` | 4 | Stage 4 Full-Stack Service, Optimizer & UI Builder | Antigravity (`acp`) | `gemini-4-neon` | default | `agybuild <agybuild@local>` |
| `@agyreview` | 4 | Stage 4 Independent Adversarial Spec-Auditor | Antigravity (`acp`) | `claude-opus-5-5` | default | `agyreview <agyreview@local>` |

---

## 2. How to Stand Up This Factory on Any Track (Drop-In Reusability Guide)

Any team can stand up Foundry on a brand-new multi-stage HTTP/UI challenge **without editing a single line in `mandates/`**:

1. **Prerequisites**: Python 3.12+ (isolated venv with `harness/requirements.txt` and Playwright Chromium), Git, Docker Engine (with WSL2 Ubuntu Docker integration on Windows for `--mode isolated`), and BAND Desktop (`band preflight --json` returning `"ready": true`).
2. **Bootstrap clean repository**: `git init -b main` containing `README.md`, `FACTORY.md`, and `mandates/`. Verify zero track vocabulary leaks before starting via `python -m harness check --track <track> .`.
3. **Provision 4 persistent BAND seats** (one mandate file per seat matching the seat's Band display name):
   ```sh
   # Example: Codex seats (repeat for foundrylead, foundrytest, foundrybuild, foundryreview)
   band agent create foundrylead \
     --transport codex-app-server --runtime-auth subscription \
     --runtime-model gpt-6.2-sol --runtime-effort medium \
     --runtime-approval never --runtime-sandbox danger-full-access \
     --instructions-file mandates/foundrylead.md

   # Example: Antigravity ACP seats (repeat for agylead, agytest, agybuild, agyreview)
   band agent create agylead \
     --transport acp --spawn-command <agy-bin> \
     --spawn-arg=acp --spawn-arg=--dangerously-skip-permissions
   ```
   *(ACP seats read their committed `mandates/<seat>.md` verbatim on Turn 1.)*
4. **One clean room per stage (`room-1.json` .. `room-4.json`)**: Add only the 4 stage seats to a fresh private BAND room with empty memory. Dispatch **exactly one** autonomous prompt per stage to `@lead` using the generic template below, and send **zero human steering messages** afterward:
   ```text
   @lead Execute Stage <N> autonomously end-to-end with @test, @build, and @review.
   - Result repository (commit ONLY here): <ABS_RESULT_REPO>
   - Official harness root: <ABS_KICKOFF_DIR>
   - Track: <TRACK_NAME> | Target folder: stage-<N>/ (keep stage-1..stage-(N-1)/ byte-identical)
   - Current stage specification (read ONLY this stage): <ABS_SPEC_STAGE_N_PATH>
   - Official stage simulator/evaluator (if provided for Stage <N>): <ABS_SIMULATOR_PATH>
   - Sequential check commands:
     1) Stage <N> blind black-box suite under stage-<N>/tests/
     2) python -m harness run --track <TRACK_NAME> --repo <ABS_RESULT_REPO> --stage <N> --out <UNIQUE_HOST_OUT>
     3) python -m harness run --track <TRACK_NAME> --repo <ABS_RESULT_REPO> --stage <N> --mode isolated --out <UNIQUE_ISO_OUT>
   - Stop deadline (UTC): <ISO_UTC_DEADLINE> (allow an in-progress final review pass to finish cleanly).
   - Zero human interaction: resolve ambiguities from the specification and conclude with one factual sealed report.
   ```
5. **Independent verification & sealing**: After each stage finishes, verify prior `stage-1..N-1/` folders have zero diff, verify `--all --mode isolated` from a fresh Git clone, and export the unmodified full-session room JSON (`⋮ → Download → Download full session`) as `room-N.json`.
6. **Final submission gate**: Generate `usage.json` via `python -m harness usage <repo> --out <repo>/usage.json`, run `python -m harness check --track <track> <fresh-clone>` (0 problems), run `python -m harness run --track <track> --repo <fresh-clone> --all --mode isolated`, and manually follow every `stage-N/RUN.md`.

---

## 3. Key Design Choices, Deterministic Guardrails & Tradeoffs

```mermaid
flowchart TD
  D["Single Human Dispatch<br/>(Clean Stage Room)"] --> L["@lead: Spec Coverage Matrix<br/>+ Strict 1-Seat Router"]
  L -->|"@test"| T["Blind Black-Box Suite<br/>Committed First (stage-N/tests/)"]
  T --> L
  L -->|"@build (tests locked)"| B["Copy-Forward + Implement<br/>+ Optimize Against Simulator"]
  B --> V{"@lead Disk Check:<br/>git rev-parse HEAD & git show?"}
  V -->|"Stale / Hallucinated SHA<br/>(e.g. Stage 4 02ba2d3a)"| B
  V -->|"Verified On-Disk Commit"| R["@review (Separate Model Family):<br/>Isolated Harness + Max-Volume Stress + UI"]
  R -->|"REJECT + Repro + Budget"| L
  R -->|"Test Fixture Bug"| T
  R -->|"APPROVE / Verified Fix"| S["Seal stage-N/ (Immutable)"]
```

1. **Blind-Test-First Single-Router Topology (`lead → test → lead → build → lead → review → lead`)**:
   - The tester reads ONLY the raw stage spec and commits black-box holdout tests under `stage-N/tests/` **before** any service code is written. This eliminates confirmation bias, defends against hidden holdout suites (which cover 91–97% of graded checks on Exposure), and guarantees genuine distributed authorship in Git.
   - Single-router handoffs (one directed `@handle` at a time) eliminate concurrent working-tree races and duplicate builds.
2. **Cross-Model Verification (`gpt-6.2-sol × gpt-6.3-astra` and `gemini-4-neon × claude-opus-5-5`)**:
   - Pairing a fast implementation/coordination model with an independent high-reasoning auditor model consistently caught subtle spec, concurrency, restore, and latency bugs that self-review missed.
3. **Deterministic Anti-Hallucination & Anti-Loop Guardrails**:
   - **Disk-grounded commit verification**: `@lead` verifies `git rev-parse HEAD` and `git show` on disk before routing any builder claim to review (autonomously caught & blocked hallucinated SHA `02ba2d3a` in Stage 4).
   - **Test-tampering lock**: `@build` is forbidden from editing `@test`'s original suite; verified test bugs route back to `@test` in a separate commit (e.g., Stage 2 `9f9c8e1`).
   - **Bounded termination**: Seats stop only on explicit `@review APPROVE`, a terminal external blocker, 2 stalled attempts after a strategy change, or the stop clock — never self-approving on timeout or quota exhaustion.
4. **Per-Stage Clean Rooms (`room-1.json` .. `room-4.json`)**:
   - Guarantees strict chronological isolation of later-stage specs (zero accidental overshoot), keeps per-stage context windows crisp, and isolates blast radius so sealed earlier stages remain immutable if a later stage hits an external quota cap.
5. **Worst-Case Complexity Caps + Official Simulator Optimization**:
   - Mandates require upfront worst-case latency bounds (`<50%` of spec per-request budgets) plus non-regression simulator benchmarking against the starting policy, paired with spec-grounded reviewer acceptance so reviews block genuine defects while avoiding infinite micro-optimization loops.
6. **Strict Per-Seat Git Provenance & Copy-Forward Discipline**:
   - Every seat commits only its own artifacts via `git -c user.name=SEAT -c user.email=SEAT@local`, never amends/rebases/squashes, copies prior approved folders forward in a dedicated commit without nested `.git` directories, and leaves sealed earlier stages byte-identical (`git diff` empty).

### 3.1 Verified Distributed Git Authorship (`29` Autonomous Agent Commits · `0` Human Commits in `stage-1..4/`)

| Author (`git log`) | Role | Commits | Concrete Contributions |
| :--- | :--- | :---: | :--- |
| `foundrytest` / `agytest` | Blind Spec-First Tester | **6** (`4` + `2`) | Committed black-box holdout suites **before** production code in all 4 stages (`2cb9089`, `3aaf78b`, `68dcf49`, `230a42f`) + cross-seat fixture fix (`9f9c8e1`) |
| `foundrybuild` / `agybuild` | Service, Optimizer & UI Builder | **23** (`20` + `3`) | Dedicated copy-forward commits (`4f01563`, `f693d5b`, `61b828e`), Stage 1–4 services & dashboards, and reviewer-driven repair commits (`83c7194`, `bf6a76a`, `4e2b57e`, `3c3b19b`) |
| `foundrylead` / `agylead` | Coordinator & Single Router | Room-only | Spec Coverage Matrices, strict 1-seat routing, disk HEAD hallucination rejection (`02ba2d3a`), stage sealing |
| `foundryreview` / `agyreview` | Adversarial Spec-Auditor | Room-only | Independent isolated harness runs, max-volume stress probes, unseen `world_N` quarters, 375/1440px Chromium audits, blocking `REJECT`s & `APPROVE`s |
| `jungkyuYang` *(Human)* | Factory Operator | **0** in `stage-1..4/` | Repository bootstrap (`9086395`), generic Stage 4 mandate continuity (`6b54ec8`), and final `README.md`/`FACTORY.md`/`usage.json`/`room-1..4.json` packaging |

---

## 4. What We Tried That Failed — And How We Fixed the Factory

| Observed Failure | Where Caught | Root Cause | Generic Factory Fix Applied |
| :--- | :--- | :--- | :--- |
| Dual-mention seat races & duplicate triggers | Pre-launch rehearsal | Builder & reviewer tagged 2 seats in one turn | Enforced strict single-router protocol exclusively through `@lead` |
| Single-seat 90% Git commit monopoly | Early 3-seat prototype | No dedicated blind test author committing tests first | Promoted to 4-seat Blind-Test-First topology committing `stage-N/tests/` before code |
| Windows `claude-code-cli` launch failure (`os error 206`) | Pre-launch `band agent create --dry-run` | Windows command-line length overflow in CLI transport | Switched to `codex-app-server` (Stages 1–3) and `acp` (Stage 4) |
| PowerShell double-quoted here-string expanded `$HOME`/`$PATH` in WSL command | First Stage 1 attempt (`4da75829`, 48s, 0 commits) | Unescaped PowerShell `"..."` string in dispatch script | Immediately discarded 48s room and locked single-quoted literal `@' ... '@` templates for all clean rooms (`room-1..4`) |
| Artificial 150-min hard deadline cut off Stage 1 final review by 2.5 min | Stage 1 (`83c7194`, 0 defects found) | Tight fixed stop clock did not allow in-progress final review to finish | Widened Stage 2–4 budgets and added explicit clause allowing an in-progress final review pass to finish cleanly |
| Codex weekly subscription quota hit at `2026-12-17 20:36 KST` (resets after deadline) | End of Stage 3 final adversarial probe | High cumulative usage across Stages 1–3 | Sealed Stage 3 cleanly at `4e2b57e` (0 reruns) and stood up identical 4-seat generic mandates on Antigravity ACP (`agy*`) for Stage 4 |
| Antigravity ACP 0-byte silent turn restriction caused idle ping-pong replies | Stage 4 (`room-4.json`) | ACP server requires non-empty text output per turn | Parked idle completed seats locally via `band stop` (zero human messages sent into the room) and restarted seats only when `@agylead` routed work to them |
| Builder hallucinated nonexistent commit SHA `02ba2d3a` after restart | Stage 4 Round 2 (`room-4.json`) | Cold-restarted builder replied without running tools | `@agylead` independently checked `git rev-parse HEAD` & `git show` on disk, rejected the unverified claim autonomously, and forced real code edits & measurements (`3c3b19b`) |

---

## 5. Measured Results, Simulator Benchmarks & Real Defects Caught Autonomously

### 5.1 Stage-by-Stage Execution & Isolated Verification Table

Verified from a clean fresh Git clone via `harness run --track exposure --repo <fresh-clone> --all --mode isolated` (`runs/foundry-s1to4-isolated-3c3b19b/summary.json`, HEAD `3c3b19b4dc883cf8876f268b8fe16d48af452dd0`):

| Stage | Clean Room ID (`room-N.json`) | Final SHA | Active Wall-Clock | Isolated Result (`--mode isolated`) | Official Simulator (`world_N.py` vs Starting Policy) | Review Rounds |
| :--- | :---: | :---: | :---: | :---: | :--- | :---: |
| **Stage 1** | `ed9c4c1f` (`room-1.json`) | `83c7194` | `2h 29m 11s` | **PASS** (claims 1, share `1.0`, overshoot `null`) | 8 qtrs, 16 audits, 0 errors: Default `59.4% / 48.8%`, Largest `49.3% / 59.3%` (peak `29.1ms`) | 2 REJECT → repair + final pass |
| **Stage 2** | `e2ac69f5` (`room-2.json`) | `bf6a76a` | `2h 34m 12s` | **PASS** (claims 2, `1→2` upgrade, overshoot `null`) | 11 qtrs, 0 errors, peak `203.2ms`: Default `67.1 / 57.7 / 52.7%`, Compact `25.5–39.8%`, Max `65.1 / 60.8 / 61.0%` | Explicit **`APPROVE`** (after fixture + 3 defect fixes) |
| **Stage 3** | `9d959c6d` (`room-3.json`) | `4e2b57e` | `1h 58m 39s` | **PASS** (claims 3, `1→2→3` upgrades, overshoot `null`) | Builder 9/9 qtrs avg **69.7%** (peak **85.2%**); Independent reviewer 6/6 unseen qtrs avg **72.8%** (0 audit errors) | 2 build/perf cycles + independent 6-qtr audit |
| **Stage 4** | `5737dded` (`room-4.json`) | `3c3b19b` | `16h 25m` elapsed (~`5.5h` active excl. overnight host sleep) | **PASS** (claims 4, `1→2→3→4` upgrades, overshoot `null`) | Builder (`3c3b19b`, 12 qtrs, 4 profiles): avg **70.55%** (`std 65.0 / shr 73.8 / stg 72.3 / int 71.2`, peak **81.2%**); Reviewer unseen (`84f0094`, 12 qtrs, 36 audits): avg **73.5%** (`std 68.6 / shr 75.3 / stg 76.5 / int 73.7`, peak **79.6%**) | 1 REJECT (D1) + Lead hallucination block → `3c3b19b` fix verified; Round 2 re-review hit 5h third-party quota (lead honestly stopped without self-approving) |

### 5.2 Concrete Real Defects Caught & Recovered Autonomously (Zero Human Hints)

1. **Stage 1 (`51f860f` → `83c7194`) — Concurrent Plan Contention & 54k Restore Timeout**:
   - `@foundryreview` caught concurrent `POST /plans` bursting to **`12.634s`** (>1s limit), staggered deadlines hitting **`2.974s`**, interleaved exploit+summary hitting **`1.565s`**, 54k-scan import taking **`19.961s`** (>10s limit), and concurrent exports taking **`1.342s`**.
   - `@foundrybuild` added incremental risk cohorts, packed validated scan blocks, and equivalent-coverage cohort reuse: concurrent plans dropped **`12.634s → 11ms`**, staggered deadlines **`2.974s → 17ms`**, interleaved exploit+summary **`1.565s → 10ms`**, 54k import **`19.961s → 1.352s`**, concurrent exports **`1.342s → 20.84ms`**.
2. **Stage 2 (`9f9c8e1` & `ade875b` → `bf6a76a`) — Cross-Seat Fixture Repair + 3 Production Defects**:
   - `@foundrylead` routed a real test-fixture collision (`wren` release & restart keys) back to **`@foundrytest`** (`9f9c8e1`) while keeping `@foundrybuild` blocked from editing tests.
   - `@foundryreview` then caught 3 real service/UI defects: non-atomic `422` legacy retags, 9k dense restore exceeding 10s, and dashboard refresh/filter response race + 33-digit integer day precision loss. `@foundrybuild` fixed all 3 (`ade875b`, `bf6a76a`, restore down to `3.08–4.28s`), verified with 48 real Chromium screenshots (375px & 1440px, 0 overflow, 0 external requests) and explicit **`APPROVE`**.
3. **Stage 3 (`724cfb1`, `4e2b57e`) — 54k Daily-Churn Restore & Dependency Proof Reuse**:
   - Batched exposure deadlines during high-churn scan replay (`1.63–1.69s` restore on 54k scans) and reused equivalent dependency feasibility proofs so all 6 unseen reviewer quarters achieved **72.8% avg loss reduction** with **0/0 audit discrepancies** across pre-restore, cold restore, and warm restore.
4. **Stage 4 Blocking Defect D1 (`84f0094` → `3c3b19b`) — Cold `known` Reads Exceeding 1s at Max Spec Volume**:
   - `@agyreview` (`claude-opus-5-5`) built a full-spec volume stress test (`300 deployments × 30 packages, 100 packages × 30 releases, 600 advisories, 180 days, rescan every 3 days + 300 late scans dated day 170` on a `2 vCPU / 3 GiB` container) and caught cold first-call `known` reads taking **`1,028–1,329 ms`** (`1,089 ms` for 0-row `ecosystem=heron`, `1,075 ms` right after import) due to `fleet.py` replaying each deployment's entire day-0 history (`1.07M` `ranges_cover` calls).
   - `@agyreview` issued a hard **`REJECT`** with exact repro command and `<= 500ms` acceptance criteria.
   - When cold-restarted `@agybuild` first replied with a hallucinated commit SHA (`02ba2d3a`), **`@agylead` caught and rejected the unverified claim autonomously on disk** (`git rev-parse HEAD` still `84f0094`) without human intervention.
   - `@agybuild` then implemented bounded `<= 14`-day window replay (`replay_window`) with `bisect` on `cday`-sorted closed intervals, per-range-event coverage caching, and `dep.ecosystems` pre-filtering in **`3c3b19b`**:
     - Cold `GET /exposures?as_of=170&known=176&ecosystem=heron`: **`1,089 ms → 4.9 ms`** (**222× faster**)
     - Cold `GET /summary?as_of=170&known=179/178/177`: **`1,028–1,329 ms → 34.8 / 7.9 / 6.7 ms`** (**30×–185× faster**)
     - Cold post-import `known` summary: **`1,075 ms → 17.6 ms`** (**61× faster**)
     - 50 concurrent `known` summaries max: **`169.7 ms`**.

### 5.3 Room-to-Commit Traceability Matrix (Judge Audit Shortcut)

Every autonomous defect discovery, cross-seat routing decision, and fix in `room-1.json` .. `room-4.json` maps directly to immutable Git commits (`git log --stat`):

| Stage & Room Export | Room Event / Autonomous Governance Action | Resulting Commit SHA | Author Seat | Verified Outcome |
| :--- | :--- | :---: | :--- | :--- |
| **Stage 1** (`room-1.json`, `ed9c4c1f`) | Blind black-box holdout tests committed before service code | `2cb9089` | `foundrytest` | Spec contracts locked pre-implementation |
| **Stage 1** (`room-1.json`, `ed9c4c1f`) | `@foundryreview` REJECT Round 1 & 2 (12.63s burst, 19.96s 54k import) → cohort & packed-block refactor | `51f860f` .. `83c7194` | `foundrybuild` | `12.63s → 11ms`, `19.96s → 1.35s`, Stage 1 PASS |
| **Stage 2** (`room-2.json`, `e2ac69f5`) | Blind Stage 2 tests committed first (`3aaf78b`); Wren fixture collision routed back to `@foundrytest` | `3aaf78b`, `9f9c8e1` | `foundrytest` | Zero builder tampering with test suite |
| **Stage 2** (`room-2.json`, `e2ac69f5`) | `@foundryreview` caught atomic 422, 9k restore, dashboard race & bigint precision → fixed & explicit `APPROVE` | `c4488ac`, `ade875b`, `bf6a76a` | `foundrybuild` | 48 Chromium screenshots clean; Stage 1→2 upgrade PASS |
| **Stage 3** (`room-3.json`, `9d959c6d`) | Blind Stage 3 dependency/history tests committed first → high-churn restore batching & proof reuse | `68dcf49` → `724cfb1`, `4e2b57e` | `foundrytest` / `foundrybuild` | 54k restore `1.63–1.69s`; unseen avg **72.8%** |
| **Stage 4** (`room-4.json`, `5737dded`) | Blind Stage 4 tests (`230a42f`) + full Stage 4 service (`84f0094`) → `@agyreview` hard REJECT D1 (`1,089ms`) | `230a42f`, `84f0094` | `agytest` / `agybuild` | Blocking cold `known` defect isolated with repro |
| **Stage 4** (`room-4.json`, `5737dded`) | `@agylead` blocked hallucinated SHA `02ba2d3a` on disk → bounded 14-day window replay + coverage cache | `3c3b19b` | `agybuild` | `1,089ms → 4.9ms` (222×); Stage 1→4 isolated PASS |

---

## 6. Token Usage & Model Spend Transparency

### 6.1 Stages 1–3 (`usage.json` — Official `python -m harness usage` Telemetry)

Generated directly from local Codex session logs (`12` sessions across Stages 1–3 = 4 seats × 3 stages; 1 discarded 48-second setup session `01a2823a` with 705 output tokens excluded via `--exclude 01a2823a`):

| Model | Harness | Sessions | Input Tokens | Cache Read Tokens | Output Tokens | Catalog-Rate Estimate (`harness/usage.py` `PRICES`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `gpt-6.2-sol` | Codex Subscription | 6 (`foundrylead`, `foundrybuild` × 3 stages) | `1,288,594` | `113,120,484` | `356,753` | **~$17.46** floor equivalent (`$2.00/1M` in, `$0.10/1M` cache read, `$10.00/1M` out) |
| `gpt-6.3-astra` | Codex Subscription | 6 (`foundrytest`, `foundryreview` × 3 stages) | `523,208` | `18,294,428` | `82,897` | **Unpriced** in `harness/usage.py` `PRICES` (at `gpt-6.2-astra` catalog floor `$8/$0.40/$40`, equivalent ~$14.82) |

*Actual out-of-pocket API spend for Stages 1–3: **$0 incremental API spend** (covered by existing ChatGPT/Codex subscription).*

### 6.2 Stage 4 (Antigravity ACP — Transparent Disclosure)

Because Antigravity ACP (`agy.exe acp`) does not write JSONL session logs under `~/.claude*` or `~/.codex*`, `harness usage` records Stages 1–3 in `usage.json` while Stage 4 usage is documented here per `participant-guide.md`:
- **Models**: `gemini-4-neon` (`@agylead`, `@agybuild`) and `claude-opus-5-5` (`@agytest`, `@agyreview`) via Antigravity ACP subscription.
- **Sessions**: 4 persistent seat sessions in `room-4.json` (`5737dded-9e59-43d4-940c-b52f35b885e4`).
- **Peak context footprints observed in `room-4.json` telemetry**: `@agytest` `~331k / 1M`, `@agybuild` `~467k / 1M` (Round 1) + `~250k / 1M` (Round 2), `@agyreview` `~303k / 1M` (Round 1) + `~183k / 1M` (Round 2).
- **Actual out-of-pocket API spend for Stage 4**: **$0 incremental external API spend** (subscription runtime; zero external paid APIs called).
