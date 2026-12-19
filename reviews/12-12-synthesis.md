verdict: PASS

REVIEW STATUS — 2026-12-19 chat-mode independent review (hive 434f54e0, agents reviewer/copilot/savant; fanout reviewer exam also PASS via openrouter/auto). Chat review findings, all grep-verified then applied to chapter 12:

1. Slow drift row: `ewma_alpha`/`seasonality_period` are config-only forecasting fields (`forecasting.rs:7,10,19,22`); no detection-path wiring in crates — re-anchored to config only, [DERIVED], "unwired/aspirational" blind spot.
2. Low-rate/shrew + SYN rows: no change-point detector in source; `pulse_tracker_step` (`rate_tracker.rs:173`) is window-count threshold only — reworded, change-point removed.
3. Botnet fleet actuator: `intel.rs:3-4` — FlowSpec never inferred, caller supplies authorized rule; `bgp_mode="none"` default announces nothing — now "owner-armed, off by default".
4. Mesh row: `transport.rs:2837-2843` proves Duplicate + full-cache reject (`REPLAY_CACHE_FULL_REJECTIONS`); no peer-drop found in transport.rs — actuator now "reject" only.
5. Reflection row detection "post-spoof-filter pps" not evidenced at merge.rs:30-31 (only `rps_threshold`/`rate_window_secs`) — tagged [DERIVED].
6. Telemetry rows re-anchored: Blind-spot drift indicator → config only [DERIVED]; Actuator coverage → actuator log [DERIVED], `intel.rs:3-10` is BGP adapter only.
7. Verified correct by reviewers: subnet gate (`flush.rs:85`), HTTP/2 gate (`flush.rs:114-121`, `l7_rps_threshold` + `l7_http2_reset_ratio_pct=80`), replay-cache cap (`transport.rs:2728`).

Chapter 12 revised accordingly; every flagged anchor corrected or downgraded to [DERIVED]. Prior manual-gating note superseded by this chat review.
