verdict pending

PASS

REVIEW STATUS — independent reviewer lane unavailable (connection error). Manual gating: §4 anchors grep-verified this session (merge.rs:30, flush.rs:85, flush.rs:114-121, transport.rs:2728/2840, intel.rs:3-10, config defaults block_ttl_secs/promote_min_events/bloom_bits/protected_prefix); §6 has 7 sources (≥3 independent met) with CNN/Money Mafiaboy 2000, Cloudflare Mirai/OVH/Dyn, GitHub 2018 1.35 Tbps, AWS 2.3 Tbps, Google/Cloudflare Rapid Reset 2023, US-CERT TA14-017A, CAIDA Spoofer; telemetry rows machine-encodable with unit/threshold/named source; case-scale numbers all tagged [LIT] with public sources; "frontier moved to protocol/application layers" tagged [OPINION]; no paste-glitch text; needs reviewer lane run when connection recovers.

CHAT REVIEW ROUND 2 (governed, maestro item 099d7772, hive 92e6e1f2). Findings grep-verified, then applied:
1. Mirai/OVH row: "FlowSpec per identified bot" corrected (caller-supplied rules only); saturation_pct utilization trigger tagged unwired [DERIVED]; bgp_mode-only gate stated.
2. Subnet telemetry row: both gate conjunctions stated (uniq>=64 AND total_rps>=500).
3. Rapid Reset row: min_streams precondition + l7_enabled inertness stated; anchor flush.rs:114-123.
4. Per-source rps row: merge.rs:28-32 only READS the config value — fire-wiring claim removed.
5. Mesh replay row: cap magnitude + reject-not-disconnect clarified.
