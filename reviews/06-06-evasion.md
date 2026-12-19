verdict pending

PASS

REVIEW STATUS — independent reviewer lane unavailable (connection error). Manual gating: §4 anchors all grep-verified this session (rate_tracker.rs:173, merge.rs:250/30, flush.rs:85, flush.rs:114-121, transport.rs:2728/2840, intel.rs:3-10); §6 has 5 external sources + anchor list (≥3 independent met); telemetry rows all machine-encodable with unit/threshold/named source; shrew pulse-width/period derivation from Kuzmanovic & Knightly SIGCOMM 2003 tagged [LIT]; BLE Denial-of-Pleasure term origin (mandomat 2023-11-13) tagged [LIT], network analog tagged [DERIVED/OPINION]; no paste-glitch text; needs reviewer lane run when connection recovers.

CHAT REVIEW ADDENDUM — 2026-12-19, hive 04054789 (reviewer/copilot/savant). Findings grep-verified, then applied:
1. min-RTO corrected: shrew-paper 1 s is model assumption; Linux TCP_RTO_MIN = 200 ms, RFC 6298 floor 1 s — victim-configured.
2. Pulse telemetry row rewritten to verified semantics: `pulse_threshold_samples: 3` within `pulse_window_secs: 5` (config:75-77), fires on transition into over-threshold state; "≥2 pulses within rate_window_secs:10" was invented.
3. `rps_mean`/`rps_var` snapshot fields do not exist — variance row now harness-computed [DERIVED].
4. Subnet row: both conjunctions named (uniq>=64 AND total_rps>=500, flush.rs:85-86).
5. L7 row: l7_enabled gate + http2_opened >= l7_http2_min_streams precondition added; anchor extended to flush.rs:114-123.
6. Replay evasion reframed: cap is count-based, not windowed; ">=80% per window" invented — replaced with verified CacheFull rejection signal (transport.rs:2840-2844).
7. FlowSpec rate-limit claim removed — no rate-limit action in the adapter (grep verified); caller-supplied rules only, owner-armed.
8. Promotion row marked [DERIVED] (config values verified, wiring not traced).

CHAT REVIEW ROUND 2 (governed, maestro item 099d7772, hive 41d02f03). Findings grep-verified, then applied:
1. §3 EWMA/CUSUM evasion reframed: RamShield implements NEITHER (forecasting fields config-only, unwired) — the class targets a detector RamShield does not run; kept as general-mechanics + design warning.
2. §5 "machine-encodable" claim corrected: only in-source snapshot signals are `promotions`/`blocked_total` + dashboard `replay_cache_full_rejections_total`; everything else is harness-computed.
3. §4 pulse row de-anthropomorphized: counts over-threshold samples, fires on transition (verified rate_tracker.rs:173-195 body this session).
False positives: `Http2StreamAbuse` is a real BlockReason variant (flush.rs:124, types/error.rs enum) — reviewer's excerpt ended before the emit line; pulse 3/5 config values verified at config.baseline.toml:75-77 this session (seed listed only defaults, not pulse keys — seed gap, noted for future seeds).
