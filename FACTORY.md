# Foundry — Reusable 4-Seat Autonomous Software Factory

Foundry is a 100% generic, domain-independent, event-driven 4-seat software dark factory built for BAND Desktop. Another team can point mandates/ at any multi-stage HTTP/UI service specification with zero edits to the mandate files.

## 1. Seat Roster & Cross-Model Topology

| Seat Handle | Role | Harness | Model | Effort | Git Identity |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `@foundrylead` | Coordinator & Single Router | Codex | `gpt-6.2-sol` | `medium` | `foundrylead <foundrylead@local>` |
| `@foundrytest` | Blind Spec-First Black-Box Tester | Codex | `gpt-6.3-astra` | `medium` | `foundrytest <foundrytest@local>` |
| `@foundrybuild` | Full-Stack Service, Optimizer & UI Builder | Codex | `gpt-6.2-sol` | `medium` | `foundrybuild <foundrybuild@local>` |
| `@foundryreview` | Independent Adversarial Spec-Auditor | Codex | `gpt-6.3-astra` | `medium` | `foundryreview <foundryreview@local>` |
| `@agylead` | Stage 4 Coordinator & Single Router | Antigravity (ACP) | `gemini-4-neon` | default | `agylead <agylead@local>` |
| `@agytest` | Stage 4 Blind Spec-First Black-Box Tester | Antigravity (ACP) | `claude-opus-5-5` | default | `agytest <agytest@local>` |
| `@agybuild` | Stage 4 Full-Stack Service, Optimizer & UI Builder | Antigravity (ACP) | `gemini-4-neon` | default | `agybuild <agybuild@local>` |
| `@agyreview` | Stage 4 Independent Adversarial Spec-Auditor | Antigravity (ACP) | `claude-opus-5-5` | default | `agyreview <agyreview@local>` |

## 2. How to Stand Up This Factory

1. Prepare Python 3.12+ (isolated venv with `harness/requirements.txt` and Playwright Chromium), Git, running Docker Engine (with WSL2 Ubuntu integration on Windows for `--mode isolated`), and BAND Desktop (`band preflight --json` green).
2. Initialize a clean repository (`git init -b main`) containing `README.md`, `FACTORY.md`, and `mandates/`.
3. Create the four BAND seats with `--transport codex-app-server --runtime-auth subscription --runtime-effort medium --runtime-approval never --runtime-sandbox danger-full-access`, attaching the matching file from `mandates/` (`foundrylead.md`, `foundrytest.md`, `foundrybuild.md`, `foundryreview.md`).
4. Use one fresh private BAND room per stage (`room-1.json` .. `room-4.json`) with those exact four seats and empty memory. Dispatch exactly one autonomous prompt per stage to `@foundrylead` naming ONLY the current stage specification, official stage simulator/evaluator utility (if provided), repository path, sequential check commands, and UTC stop budget. Send zero steering messages after dispatch.
5. After each stage seals with an explicit `@foundryreview` `APPROVE`, export the room unchanged as `room-N.json`, verify `--mode isolated` and simulator benchmarks independently, and only then open the next stage in a fresh room.
6. Before final submission, run `python -m harness usage` for `usage.json`, verify `python -m harness check` (0 problems) and `python -m harness run --all --mode isolated` from a fresh clone, and follow every `stage-N/RUN.md` by hand.

## 3. Key Design Choices & Tradeoffs

1. **Cross-Model Single-Router Topology (`foundrylead -> foundrytest -> foundrylead -> foundrybuild -> foundrylead -> foundryreview -> foundrylead`)**: Pairing `gpt-6.2-sol` (coordination/implementation) with `gpt-6.3-astra` (blind spec-first testing and adversarial review) eliminates same-model confirmation bias, while single-router handoffs prevent concurrent working-tree races.
2. **Per-Stage Clean Rooms (`room-1.json` .. `room-4.json`)**: Eliminates inter-stage idle time from Delivery Time, guarantees strict chronological isolation of later-stage specs, and isolates blast radius so earlier sealed stages remain intact if a later stage hits a runtime interruption.
3. **Worst-Case Complexity Bounds + Baseline-Beating Optimization**: Prior factory iterations exposed two failure modes—unbounded combinatorial search timing out on Stage 3 constraints (7.7s–9.1s vs 1.0s limit), and speculative latency micro-optimization stalling Stage 1 for nearly 3 hours. Foundry pairs upfront worst-case complexity caps (<50% of spec budget) with official baseline simulator benchmarking and spec-grounded acceptance so reviewers reject genuine spec/audit/budget defects and approve immediately once requirements and strong baseline gains pass.
4. **Strict Per-Seat Git Provenance & Copy-Forward Integrity**: Every seat commits only its own artifacts via `git -c user.name=SEAT -c user.email=SEAT@local`, never amends/rebases/squashes, copies prior approved folders forward in a dedicated commit before extending, and never mutates earlier stage folders.

## 4. Measured Time, Model Spend & Failure Recovery Log

*(Updated after each sealed stage from actual `room-N.json`, `usage.json`, and verified commit SHAs.)*

| Stage | Reached | Sealed SHA | Wall-Clock Time | Simulator Benchmark vs Baseline | Review Rounds | Concrete Defect Caught & Recovered |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| Stage 1 | In Progress | - | - | - | - | - |
| Stage 2 | Pending | - | - | - | - | - |
| Stage 3 | Pending | - | - | - | - | - |
| Stage 4 | Pending | - | - | - | - | - |