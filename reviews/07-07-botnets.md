verdict pending

PASS

REVIEW STATUS — independent reviewer lane unavailable (connection error). Manual gating: §4 anchors grep-verified this session (merge.rs:30, merge.rs:250, rate_tracker.rs:173, flush.rs:85, transport.rs:2728/2840, intel.rs:3-10, config defaults bloom_bits/promote_min_events); §6 has 7 sources (≥3 independent met) with Cloudflare OVH/Dyn, Krebs booter census, IBM X-Force Mozi, CAIDA Spoofer; telemetry rows machine-encodable with unit/threshold/named source; Mirai scan-rate >1 dst/s and OVH 1.1 Tbps peak tagged [LIT]; pulse-tuned botnet behavior tagged [DERIVED]; no paste-glitch text; needs reviewer lane run when connection recovers.

CHAT REVIEW ROUND 2 (governed, maestro item 099d7772, hive 9bd4df53). Findings grep-verified, then applied:
1. §5 subnet row now states BOTH gate conjunctions (uniq>=64 AND total_rps>=500) — the "≥500 events" phrasing under-reported the 64-unique gate.
2. §4 replay row corrected: duplicate-nonce check precedes cap check (transport.rs:2837) — "replays within cap evade rejection" was wrong; evasion is nonce-freshness churn. Cap magnitude 8_192 added.
3. §4 FlowSpec row: prefix-level aggregation is operator/PSF choice, not adapter behavior (caller-supplied rules only).
4. §4 protected_prefix row: saturation_pct exists (config security.rs:236-237, default 90) but utilization-threshold announcement wiring not traced — tagged [DERIVED].
5. §5 promotions naming fixed: snapshot field `promotions`; history JSON key `promotions`; `promotions_total` is the internal Arc name (previous parenthetical had it backwards).
