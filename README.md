# Foundry — 4-Seat Blind-Test-First Autonomous Software Dark Factory

- **Event**: Dark Factory Hackathon (BAND & Starfield Labs, December 2026)
- **Track**: `exposure`
- **Award Target**: BAND Overall Awards
- **Highest Completed Stage**: **Stage 4** (all 4 stages `stage-1/` .. `stage-4/` verified `claimed: true`, `share: 1.0`, `overshoot: null` in outbound-blocked `--mode isolated` Docker from a fresh clone)
- **Human Steering After Dispatch**: **0 messages** across all 4 stages (1 autonomous dispatch prompt per clean stage room; **29 autonomous agent commits** and **0 human commits** under `stage-1/`..`stage-4/`)

## Judging Rubric Quick Map

| Rubric Criterion | Weight | Where to Verify in This Repository |
| :--- | :---: | :--- |
| **Factory** *(Generic · Effective · Reusable)* | **25%** | [`FACTORY.md`](FACTORY.md) (drop-in setup + generic prompt template + failure log + spend) & [`mandates/`](mandates/) (**0 track keywords** across all 8 files) |
| **Exposure Score** *(Stages 1–4, 70% on S3–4)* | **30%** | [`stage-1/`](stage-1/)..[`stage-4/`](stage-4/) — `70.55–73.5%` avg Stage 4 loss reduction across all 4 profiles, `0` audit errors, `4.9–34.8ms` cold `known` reads |
| **Agent Teamwork** *(Distributed · Autonomous)* | **25%** | [`room-1.json`](room-1.json)..[`room-4.json`](room-4.json) + `git log` (**6 blind-test commits before code** + **23 build/repair commits**, real `REJECT → fix` cycles, 0 human steers) |
| **App** *(Coherent, Responsive, Offline UI)* | **20%** | `stage-2/`..`stage-4/` `/dashboard` — 100% offline-bundled (0 external requests), verified at `1440px` & `375px` (`0px` horizontal overflow, keyboard nav, error/retry states) |

## Scoreboard Summary (Fresh-Clone `--all --mode isolated` + Official Simulators)

| Stage | Sealed / Verified SHA | Isolated Grading (`--mode isolated`) | Official Simulator (`world_N.py` vs Starting Policy) | Real Autonomous Defect Recovery |
| :--- | :---: | :---: | :--- | :--- |
| **Stage 1** | `83c7194` | **PASS** (claims 1, overshoot `null`) | `48.8% – 59.4%` loss reduction (0 errors, 16 audits) | 2 full REJECT cycles: concurrent burst `12.63s → 11ms`, 54k import `19.96s → 1.35s` |
| **Stage 2** | `bf6a76a` | **PASS** (claims 2, `1→2` upgrade) | Default `67.1 / 57.7 / 52.7%`, Max `65.1 / 60.8 / 61.0%` | Fixture bug routed to tester (`9f9c8e1`) + 3 reviewer defects (atomic 422, 9k restore, race) |
| **Stage 3** | `4e2b57e` | **PASS** (claims 3, `1→2→3` upgrades) | 9 builder qtrs avg **69.7%**; 6 unseen reviewer qtrs avg **72.8%** | 54k daily-churn restore `1.63–1.69s`; dependency feasibility proof reuse |
| **Stage 4** | `3c3b19b` | **PASS** (claims 4, `1→2→3→4` upgrades) | 12 builder qtrs avg **70.55%** (peak **81.2%**); 12 unseen reviewer qtrs avg **73.5%** | Blocking D1 cold `known` reads `1028–1329ms → 4.9–34.8ms` (222× faster) + lead blocked hallucinated SHA on disk |

## Repository Layout

- `FACTORY.md` — Complete reusable factory blueprint, cross-model topology, setup instructions, failure/rehearsal iteration log, measured time/spend, and full defect recovery audit trail.
- `mandates/` — 100% generic, domain-independent seat mandates (0 track keywords):
  - Stages 1–3 (Codex): `foundrylead.md`, `foundrytest.md`, `foundrybuild.md`, `foundryreview.md`
  - Stage 4 (Antigravity ACP): `agylead.md`, `agytest.md`, `agybuild.md`, `agyreview.md`
- `room-1.json` .. `room-4.json` — Unmodified BAND Console full-session downloads (`scope: "full"`), one clean room per stage.
- `usage.json` — Official `python -m harness usage` telemetry across all 12 Codex sessions (Stages 1–3); Stage 4 Antigravity ACP usage is documented transparently in `FACTORY.md`.
- `stage-1/` .. `stage-4/` — Complete, self-contained, offline-runnable services per stage (`Dockerfile`, POSIX `RUN.md`, source code, responsive 375px/1440px offline-bundled dashboard UI from Stage 2+, and blind black-box `tests/`).

## Quick Verification (Fresh Clone)

```sh
# 1. Offline layout, mandate genericity (Gate 4), room provenance (Gate 2) & secret scan
python -m harness check --track exposure .

# 2. Full outbound-blocked isolated grading across all 4 stages and cross-stage upgrades
python -m harness run --track exposure --repo . --all --mode isolated

# 3. Run Stage 4 standalone (POSIX, zero outbound network required)
cd stage-4
docker build -t exposure-stage-4 .
docker run --name exposure-stage-4 -d -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-4
curl --fail http://127.0.0.1:8080/health
# Open http://127.0.0.1:8080/dashboard
```
