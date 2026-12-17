# Foundry — 4-Seat Autonomous Software Dark Factory

- **Event**: Dark Factory Hackathon (BAND & Starfield Labs, 2026-12-15 ~ 2026-12-22 KST)
- **Track**: exposure
- **Award Target**: BAND Overall Awards
- **Factory Architecture**: 4-Seat Blind-Test-First, Cross-Model (gpt-6.2-sol x gpt-6.3-astra), Single-Router, Per-Stage Clean Rooms (oom-1.json .. oom-4.json)

## Repository Layout

- FACTORY.md — Complete reusable factory blueprint, setup steps, tradeoffs, measured time/spend, and defect recovery log
- mandates/ — 100% generic seat mandates (oundrylead.md, oundrytest.md, oundrybuild.md, oundryreview.md)
- oom-1.json .. oom-4.json — Unmodified BAND Desktop full-session exports, one clean room per stage
- usage.json — Official python -m harness usage token telemetry across all four seats
- stage-1/ .. stage-4/ — Complete, self-contained, buildable services per stage (Dockerfile, POSIX RUN.md, source, blind black-box 	ests/)