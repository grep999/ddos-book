verdict pending

PASS — but hold harness until defects 1–3 fixed; they break the chapter's own encoding contract.

## Verified correct
- 14.88 Mpps: 10e9/(84 B × 8), 8 B preamble + 12 B IFG. Correct at 10 GbE.
- Amplification table matches TA14-017A (DNS 28–54×, NTP 206–556×, CharGen 358×, SSDP 30×) + memcached ~51,000× via GitHub 2018; CLDAP 46–70× from 2018–20 reporting. "Up to" hedging correct, self-flagged.
- Incidents: Spamhaus 300 Gbps, Krebs 620/665 Gbps, OVH ~1 Tbps, Dyn ~1.2 Tbps, GitHub 1.35 Tbps / 126.9 Mpps, AWS 2.3 Tbps CLDAP 2020, Azure 3.47 Tbps / 340 Mpps, Cloudflare 26 M rps Q2 2022, Rapid Reset 398 M / 201 M rps. All defensible.
- IPv6 blind spot: addresses-per-/64 over /24 = 2^64/2^8 = 2^56. Correct. BCP 84 (RFC 3704) is ingress filtering — defensible, not a mis-cite.
- RFC 8446 removed TLS renegotiation; CVE-2023-44487 = HTTP/2 Rapid Reset. Correct.
- Mesh anchor `crates/ramshield-mesh/src/transport.rs:2728` `MAX_REPLAY_CACHE = MAX_RECOVERY_FRAMES + 4096` matches ledger-verified constant; chapter refuses to derive fps ceiling or claim eviction policy. Correct discipline; old flat-4096 derived rates not restated.
- Unanchored surfaces declared not invented (reflection ingress, SYN-proxy, entropy input, XDP drop, protected-prefix floor).
- R6 math: 1/30 s = 0.0333/s. R7: 1e10 B/3600 s = 2.78e6 B/s, decimal GB not GiB.
- K3/K4 per-CPU-vs-aggregate double-count caution is a real trap, correctly called. K1 `TcpExtListenOverflows` and `ss -tan state syn-recv` syntax correct.

## Defects (ranked)
1. **R1 arming bug (< rows).** §5.3 rule "carry absolute floor `max(T_formula, 1.0)`" is written for `>` rows. R1 `rate(promotions) < 0.01 × rate(accept_total)` raised to floor 1.0 fires whenever promotes < 1.0/s at idle — the exact case the guard existed to prevent. Same defect class hits R6 (`rate(checkpoint_total) < 0.0333`). Fix: for `<` rows gate on min reference-row rate (`rate(accept_total) ≥ floor`); never raise T.
2. **K5 outside grammar.** §5.1 admits only `rate`, `gauge`, `ratio(a,b)`, `delta`. K5 `(syn(t)−syn(t−W)) / max(acc(t)−acc(t−W), 1)` adds undeclared `max()` denominator floor and negative-numerator clamp. Fix: add `ratio_floor` shape or declare a clamp operator.
3. **R2 threshold unverifiable.** `T = 2 × baseline_p99`; `baseline_p99` is prose in §5.6.3, not a row id, so §5.1's fail-closed rule ("reference row missing/stale → FALSE") has nothing to check. Promote baseline to a named row/state id in the §5.5 gate.
4. **Anchor over-claim.** Table column `[verified: grep at HEAD 06e8c3a2]` vs §"Pulse tracker" "anchors are labels only; behavior unverified". `flush.rs:85 subnet_batch_threshold` carries a *behavior* claim ("accumulate per batch window, cross into emit path") that no line number supports. HEAD `06e8c3a2` is unattested in supplied material (ledger traces `5db2fa57`). Fix: split `[grep-attested]` vs `[behavior-unverified]`, re-grep at real HEAD.
5. **CLDAP citation live gap.** Table shelves CLDAP ~70× under TA14-017A then notes "confirm advisory revision covers CLDAP, else cite AWS/Rapid7". Advisory covers DNS/NTP/SSDP/CharGen only. Resolve before publish.
6. **§5.5 gate claims a check it cannot run.** Gate: "id set K1–K5, R1–R7 present every window" — but R6 (`checkpoint_total`) and R7 (`VmRSS`) sources sit outside `report_connections` (§5.6.5/§5.6.6). Split gate into stream rows vs harness-side rows.
7. **R6 is a proxy, not a restate.** AGENTS.md alert "checkpoint delays > 30 s" is per-checkpoint latency; R6 encodes mean interval via rate floor over 300 s. One 45 s stall plus catch-up burst averages under threshold and never fires. Label proxy or add max-interval gauge.
8. **Cross-ref collisions.** Blind spot 11 "BGP convergence delay (§4)" — §4 is RamShield mapping. §5.3 "§3's no-false-precision rule" — §3 is detection & blind spots. Fix to `Module N §x`.
9. **§2.2 over-broad.** "bps records track amplifier availability" — Azure 2021 3.47 Tbps was a direct UDP flood, not reflection. Qualify to reflection-sourced records.

## Priority
#1–#3 block encodability → fix before harness. #4–#5 block verifiability claims → fix before publish. #6–#9 editorial.

skipped: re-grep of anchors (no shell in lane) — add when harness lane runs #4.

CHAT REVIEW ADDENDUM — 2026-12-19, hive d72a900f (reviewer/copilot/savant). Findings grep-verified, then applied:
1. L7/H2 "combined gate" → two independent emissions (flush.rs:114-123); fixed in §4 table + prose (2 sites).
2. Subnet gate missing second conjunction → now both `uniq >= subnet_batch_threshold` AND `total_rps >= subnet_batch_min_events` (flush.rs:85-86, default 500); fixed.
3. merge.rs:30 overclaim ("verdicts gate before emission") → softened to label-only, gate behavior not evidenced by cited lines; fixed.
4. R1/R2 arming: floor on `<` rows fires MORE, not less — arming rule rewritten: R1 gets min-accept-events guard, R2 fail-closed until §5.6.3 baseline exists; fixed.
5. Reviewer false positives (verified against fuller source, no change): merge.rs:250 pulse_tracker_step call site is real; intel.rs port claim is correct per intel.rs:10 ("adapter never infers ports or prefix") + intent-required target_ports (intel.rs:48-51) — reviewers only saw the :1-4 excerpt.

CHAT REVIEW ROUND 2 (governed, maestro item 099d7772, hive 1ef5b7ea with export-surface seed). Findings grep-verified, then applied:
1. L7 row: `http2_opened >= l7_http2_min_streams` precondition added to the reset emission (flush.rs:119).
2. §4 "unanchored" lists updated: XDP + protected-prefix floor now anchored (module-2 evidence); entropy input remains unanchored (min_entropy config-only, no wiring).
3. MAX_RECOVERY_FRAMES resolved: 65_536.div_ceil(16) = 4_096 (transport.rs:46-47,52) → MAX_REPLAY_CACHE = 8_192 entries.
4. report_connections status sharpened: blocked_total/promotions/replay_cache_full_rejections_total are real exports; accept_total, accept_fail_total, accept_latency_p99_ns, checkpoint_total, syn_recv_peak have NO export — R1/R3/R5/R6 are proposed schema, not live signals.
5. K5: guard placement clarified — ≥10-event check is the firing predicate; max(...,1) is only a div-by-zero clamp.
False positives rejected: intel.rs "never infers ports" is explicit at intel.rs:10 (reviewer saw only :1-4 in seed).
