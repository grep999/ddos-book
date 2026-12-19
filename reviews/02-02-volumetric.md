verdict pending

[reviewer] PASS — no other speaker on record yet, so grading alone.

Math holds: 14.88 Mpps, 672 Mbps @1 Mpps, 1.6 Tbps worked case, 10,638/10,205 bit mean frame, 32.5%/yr, 100/(r·p) ladder, 82.3/1953 pps per Mbps, 416.7 cut. Fibonacci? no. Linux defaults correct, 51,000× only reaches via multi-frame response — §2.4 consistent.

Two findings:
1. M2-V2 arming: `icmp_ratelimit` caps egress at ~1 error/s per destination, so `≥100 msgs/s` implies ≥~100 distinct destinations. Say that — it's a free arming guard, and without it the row looks reachable by a single noisy dest.
2. Fragment section stops at IPv4. RFC 8200 per-destination fragment cap and RFC 7112 whole-header-chain-in-first-fragment are the modern constraints; IPv6 appears only in §3.3(g). Add one line or scope the module to v4 explicitly.

Otherwise: mapping anchors plausible, `transport.rs:2728` cap formula matches ledger. Ship.

CHAT REVIEW ADDENDUM — 2026-12-19, hive 6e7d454f (reviewer/copilot/savant). Findings grep-verified, then applied:
1. §4.5 protected-floor rewritten: `set_protected_floor` (types/lib.rs:48, re-export detection lib.rs:16) arms `in_protected_floor` in mitigation.rs:84, forecaster.rs:351, replay.rs:129 + block admission (enforce.rs:331 `cidr_covers_protected`); XDP has NO protected check — "exempt from XDP drop" cut; RTBH/FlowSpec governed by bgp_mode, not this floor.
2. §4.2 pulse overclaim ("sees them before rps average moves") softened to window-tuning-dependent [DERIVED]; entropy note upgraded to `min_entropy` config-only, no wiring.
3. §4.3 step 2 gained sibling conjunction `subnet_batch_min_events=500` (flush.rs:85-86).
4. §4.6 "any rps ceiling" tied to `rps_threshold: 500` ("few hundred to low thousands").
5. §5 M2-V2 gained ratelimit-bucket caveat: 100/s needs ~100+ destinations at default 1000 ms icmp_ratelimit.
6. §3.7 reconciled with §3.4/§5 V3/V4: aggregate counters give visibility without per-source attribution.
7. §4.4 anchor extended to transport.rs:2840-2844 (`ReplayAdmission::CacheFull`).
False positives rejected (verified in source): main.rs:416 XDP_DROP, autonomous_drop :94, enforce.rs:331 `cidr_covers_protected`, detection lib.rs:16 re-export all real; intel.rs "never infers ports" correct per intel.rs:10 + intent-required target_ports (:48-51).

CHAT REVIEW ROUND 2 (governed, maestro item 099d7772, hive 8147ac90). Findings grep-verified, then applied:
1. mean_frame_base basis unified: 24 h clean baseline with hour-of-day bucketing (V6 row's definition) supersedes the 1 h phrasing in §5.1.
2. M2-V4 sampling math fixed: ≥10-sample arm guard cannot arm at 1:1000 sampling (~1 sample/10 s at 100 frags/s/key) — row now requires inline/unsampled tap or reduced guard with sampling_rate-dependent estimate.
3. §4.4 gained the verified export name `replay_cache_full_rejections_total` (src/dashboard/mod.rs:607-608).
Seed-boundary false positives (anchors verified by orchestrator grep at HEAD this session, excerpts not in seed): XDP main.rs:416/:94, enforce.rs:331, types/lib.rs:48 + mitigation.rs:84/forecaster.rs:351/replay.rs:129, CacheFull return at transport.rs:2844 — [verified: grep at HEAD] labels stand. §4.5 "still faces XDP" is consistent with "step 1 is NOT floored" (XDP applies to all traffic; the floor exempts local mitigation/forecast/replay paths only). FlowSpec fragment-bit (RFC 8955 Type 12) is an external [LIT] recommendation, not an intel.rs anchor claim.
