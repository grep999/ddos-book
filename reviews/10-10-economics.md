verdict pending

PASS

REVIEW STATUS — independent reviewer lane unavailable (connection error). Manual gating: §4 anchors grep-verified this session (merge.rs:30, flush.rs:85, transport.rs:2728/2840, intel.rs:3-10, config defaults promote_min_events/bloom_bits/block_ttl_secs/batch_block_enabled/protected_prefix); §6 has 7 sources (≥3 independent met) with Krebs booter census, GitHub 2018 1.35 Tbps, AWS Shield 2.3 Tbps, CAIDA Spoofer, Anderson 2001 econ; telemetry rows machine-encodable with unit/threshold/named source; insurance-market and attack-cost-floor claims tagged [OPINION/LIT-hedge] not [LIT]; no paste-glitch text; needs reviewer lane run when connection recovers.

CHAT REVIEW ROUND 2 (governed, maestro item 099d7772, hive d9159498). Findings grep-verified, then applied:
1. Replay row: "peer exceeding cap is dropped" wrong — CacheFull rejects the FRAME, no peer-drop exists; cap = 8_192, duplicate check precedes cap (:2837).
2. protected_prefix row: only bgp_mode gate verified; saturation_pct (default 90) exists but utilization trigger unwired [DERIVED].
3. active_blocks reclassified: dashboard API route (mod.rs:234 get_active_blocks), not a DashboardSnapshot struct field; 0.8 threshold tagged [DERIVED].
4. "Defense cost per absorbed Gbps" row renamed: the formula is capacity HEADROOM, not cost — economic framing moved to §3.
5. Promotion-rate ≥10/s threshold tagged unsourced stance [DERIVED].
False positives: block_ttl_secs:300 verified in config defaults; adapter "never infers ports" verified at intel.rs:10 — seed-gap only.
