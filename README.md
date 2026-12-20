# Foundry — 4-Seat Blind-Test-First Autonomous Software Dark Factory

[![Track](https://img.shields.io/badge/Track-Exposure-0f766e?style=flat-square)](stage-4/)
[![Stages](https://img.shields.io/badge/Isolated_Grading-4%2F4_PASS_(share_1.0)-16a34a?style=flat-square)](FACTORY.md#5-measured-results-simulator-benchmarks--real-defects-caught-autonomously)
[![Gate 4](https://img.shields.io/badge/Gate_4_Mandates-0_Track_Keywords-2563eb?style=flat-square)](mandates/)
[![Autonomy](https://img.shields.io/badge/Mid--Stage_Human_Steers-0-7c3aed?style=flat-square)](room-4.json)
[![Agent Commits](https://img.shields.io/badge/Stage_1--4_Commits-29_Agent_%7C_0_Human-d97706?style=flat-square)](FACTORY.md#31-verified-distributed-git-authorship-29-autonomous-agent-commits--0-human-commits-in-stage-14)
[![Demo Video](https://img.shields.io/badge/Working_Factory_Demo-3%3A50_HD_YouTube-dc2626?style=flat-square)](https://youtu.be/whYCxxRNOaw)

- **Event**: Dark Factory Hackathon (BAND & Starfield Labs, December 2026)
- **Track**: `exposure` · **Award Target**: BAND Overall Awards
- **Working Factory Demo (3:50, 1080p HD, Chapters)**: **[Watch on YouTube](https://youtu.be/whYCxxRNOaw)** *(real BAND rooms, `@handle` handoffs, Stage 4 D1 `1,089ms → 4.9ms` recovery, disk-grounded hallucination block, and live Stage 4 offline container UI)*
- **Highest Completed Stage**: **Stage 4** (all 4 stages `stage-1/` .. `stage-4/` verified `claimed: true`, `share: 1.0`, `overshoot: null` in outbound-blocked `--mode isolated` Docker from a fresh clone)
- **Human Steering After Dispatch**: **0 messages** across all 4 stages (1 autonomous dispatch prompt per clean stage room; **29 autonomous agent commits** and **0 human commits** under `stage-1/`..`stage-4/`)

## Judging Rubric Quick Map

| Rubric Criterion | Weight | Where to Verify in This Repository |
| :--- | :---: | :--- |
| **Factory** *(Generic · Effective · Reusable)* | **25%** | [`FACTORY.md`](FACTORY.md) (drop-in setup + generic prompt template + failure log + spend) & [`mandates/`](mandates/) (**0 track keywords** across all 8 files) |
| **Exposure Score** *(Stages 1–4, 70% on S3–4)* | **30%** | [`stage-1/`](stage-1/)..[`stage-4/`](stage-4/) — `70.55–73.5%` avg Stage 4 loss reduction across all 4 profiles, `0` audit errors, `4.9–34.8ms` cold `known` reads |
| **Agent Teamwork** *(Distributed · Autonomous)* | **25%** | [`room-1.json`](room-1.json)..[`room-4.json`](room-4.json) + `git log` (**6 blind-test commits before code** + **23 build/repair commits**, real `REJECT → fix` cycles, 0 human steers) |
| **App** *(Coherent, Responsive, Offline UI)* | **20%** | `stage-2/`..`stage-4/` `/dashboard` — 100% offline-bundled (0 external requests), verified at `1440px` & `375px` (`0px` horizontal overflow, keyboard nav, error/retry states) — [Preview below](#live-stage-4-operations-dashboard-100-offline) |

## 4-Seat Blind-Test-First Single-Router Topology

```mermaid
flowchart LR
  H["1 Autonomous Dispatch<br/>(0 Human Steers After)"] --> L["@lead<br/>Coordinator & Single Router<br/>(gpt-6.2-sol / gemini-4-neon)"]
  L -->|"1. Blind Spec-Only Brief"| T["@test<br/>Black-Box Holdout Author<br/>(gpt-6.3-astra / claude-opus-5-5)"]
  T -->|"Commits stage-N/tests/<br/>BEFORE code"| L
  L -->|"2. Build & Optimize<br/>(Tests Locked)"| B["@build<br/>Service, Optimizer & UI<br/>(gpt-6.2-sol / gemini-4-neon)"]
  B -->|"Disk HEAD Verified<br/>(Blocks Hallucinated SHAs)"| L
  L -->|"3. Independent Audit<br/>(Cross-Model Family)"| R["@review<br/>Adversarial Spec-Auditor<br/>(gpt-6.3-astra / claude-opus-5-5)"]
  R -->|"REJECT (Repro + Budget)"| L
  R -->|"APPROVE / Verified Fix"| S["Sealed stage-N/<br/>(Byte-Identical Thereafter)"]
```

## Scoreboard Summary (Fresh-Clone `--all --mode isolated` + Official Simulators)

| Stage | Sealed / Verified SHA | Isolated Grading (`--mode isolated`) | Official Simulator (`world_N.py` vs Starting Policy) | Real Autonomous Defect Recovery |
| :--- | :---: | :---: | :--- | :--- |
| **Stage 1** | `83c7194` | **PASS** (claims 1, overshoot `null`) | `48.8% – 59.4%` loss reduction (0 errors, 16 audits) | 2 full REJECT cycles: concurrent burst `12.63s → 11ms`, 54k import `19.96s → 1.35s` |
| **Stage 2** | `bf6a76a` | **PASS** (claims 2, `1→2` upgrade) | Default `67.1 / 57.7 / 52.7%`, Max `65.1 / 60.8 / 61.0%` | Fixture bug routed to tester (`9f9c8e1`) + 3 reviewer defects (atomic 422, 9k restore, race) |
| **Stage 3** | `4e2b57e` | **PASS** (claims 3, `1→2→3` upgrades) | 9 builder qtrs avg **69.7%**; 6 unseen reviewer qtrs avg **72.8%** | 54k daily-churn restore `1.63–1.69s`; dependency feasibility proof reuse |
| **Stage 4** | `3c3b19b` | **PASS** (claims 4, `1→2→3→4` upgrades) | 12 builder qtrs avg **70.55%** (peak **81.2%**); 12 unseen reviewer qtrs avg **73.5%** | Blocking D1 cold `known` reads `1028–1329ms → 4.9–34.8ms` (222× faster) + lead blocked hallucinated SHA on disk |

## Live Stage 4 Operations Dashboard (100% Offline)

Built and audited autonomously by the factory inside `stage-4/dashboard/` with **0 external CDN requests**, **0 console/page errors**, and **0px horizontal overflow** across `1440px` desktop and `375px` mobile viewports. Shown below on a live clean Docker container inspecting bi-temporal Stage 4 history (`As of day 10`, `Known on day 15` revealing 2 late-scanned exposures across all 4 ecosystems):

<table>
  <tr>
    <td width="74%" valign="top">
      <img src="assets/stage4-dashboard-desktop.png" alt="Stage 4 Operations Dashboard Desktop 1440px showing bi-temporal As of day 10 Known on day 15 view" />
      <br /><sub><strong>Desktop (1440px)</strong> — Bi-temporal <code>as_of=10</code> / <code>known=15</code> view (7 open exposures, 2 overdue, 2 exploited, 4 ecosystems, 0 external requests)</sub>
    </td>
    <td width="26%" valign="top">
      <img src="assets/stage4-dashboard-mobile.png" alt="Stage 4 Operations Dashboard Mobile 375px with zero horizontal overflow" />
      <br /><sub><strong>Mobile (375px)</strong> — Responsive card grid, <code>0px</code> horizontal overflow</sub>
    </td>
  </tr>
</table>

## Repository Layout

- `FACTORY.md` — Complete reusable factory blueprint, cross-model topology, drop-in setup instructions, failure/rehearsal iteration log, measured time/spend, room-to-commit traceability matrix, and full defect recovery audit trail.
- `mandates/` — 100% generic, domain-independent seat mandates (0 track keywords):
  - Stages 1–3 (Codex): `foundrylead.md`, `foundrytest.md`, `foundrybuild.md`, `foundryreview.md`
  - Stage 4 (Antigravity ACP): `agylead.md`, `agytest.md`, `agybuild.md`, `agyreview.md`
- `room-1.json` .. `room-4.json` — Unmodified BAND Console full-session downloads (`scope: "full"`), one clean room per stage.
- `usage.json` — Official `python -m harness usage` telemetry across all 12 Codex sessions (Stages 1–3); Stage 4 Antigravity ACP usage is documented transparently in `FACTORY.md`.
- `stage-1/` .. `stage-4/` — Complete, self-contained, offline-runnable services per stage (`Dockerfile`, POSIX `RUN.md`, source code, responsive 375px/1440px offline-bundled dashboard UI from Stage 2+, and blind black-box `tests/`).
- `assets/` — Live Stage 4 clean-container desktop & mobile dashboard screenshots referenced above.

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
