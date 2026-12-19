# DDoS Scholar Protocol — particle training pipeline

Goal: turn `particle` into the resident DDoS expert and author of the
definitive attack-methods book, with verified notes compounding into the
knowledge base. Repeatable, self-driving, verifiable.

## Components

- `PROTOCOL.md` (this file) — the procedure.
- `CURRICULUM.md` — 12 ordered modules; each = study scope + sources +
  chapter outline + quiz questions.
- `chapters/` — the book. One file per module: `NN-slug.md`.
- `notes/` — per-module study notes (particle's raw take before review).
- `reviews/` — reviewer-lane critique + pass/fail per module.

## The loop (one module per invocation — idempotent, resumable)

For module N:
1. STUDY: hive chat, solo `particle`, prompt = CURRICULUM.md module N scope.
   Output goes to `notes/NN-*.md` (via outDir).
2. AUTHOR: particle rewrites the notes into the chapter draft
   (`chapters/NN-slug.md`) — must cite at least 3 sources, must include a
   "RamShield mapping" section tying the method to detector/mitigator
   surfaces, and must state the telemetry signature a harness can encode.
3. EXAM: `reviewer` gets the chapter + 3 quiz questions from CURRICULUM and
   grades pass/fail with findings → `reviews/NN-*.md`.
4. FAIL → module re-runs (max 2 retries, then escalate to owner chat).
   PASS → chapter locked; next module unlocks.
5. Knowledge compounding: each PASS records the reusable lessons via the
   knowledge MCP (note_add) so later modules build on verified prior notes.

## Rules

- Serial: one module at a time (no quota smash; pacing-safe).
- Every chapter must survive adversarial review by a DIFFERENT lane
  (independence gate, same as maestro review).
- A chapter is not done until its telemetry signature is encoded as a
  load-test scenario in the RamShield wave harnesses — theory meets the
  live daemon, results append to PERF_EXERCISE_LOG.md.
- Cron "ddos school" advances one module per tick; skip if the previous
  module has not PASSed.

## Current state

See CURRICULUM.md progress table. Module 1 launched 2026-12-17.
