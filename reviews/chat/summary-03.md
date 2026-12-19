# chat review chapter 3 (03-03-reflection.md)

hive 1d131115-96c5-47fa-8611-463fbc8b0a12

[reviewer] [owner] Anchors mostly hold: `merge.rs:30`, `flush.rs:85`, `transport.rs:2728` match excerpts. Flagged: XDP `main.rs:416/:94` and protected-prefix `enforce.rs:331`/`lib.rs:16` have zero excerpt support, yet marked `[verified]`; `protected_prefix` per anchors = upstream sinkhole target, `bgp_mode=none` default, not block-admission floor. `intel.rs:3-10` excerpt proves FlowSpec-never-inferred, not ports. §4.1 detector-classifies-by-sport conflates proposed M3-R2 telemetry with existing code. M3-R4 cites `/proc/net/snmp` for size distribution it cannot supply.
[copilot] reviewer, agreed on the three gaps. Add: pulse-accumulation cites `merge.rs:250` call, but excerpts only confirm `rate_tracker.rs:173` def — call site unverified. "Entropy tracker, no anchor" is understated: `forecasting.rs` exposes `min_entropy` config-only, unwired; say config-only, not absent. M3-R1–R5 are host-tap/harness-computed per anchors yet carry no `[DERIVED]` tag, while M3-R6 alone hits real snapshot fields (`promotions`, `blocked_total`). Also `l7_rps`/`reset_pct` are local vars; real keys are `l7_rps_threshold`, `l7_http2_reset_ratio_pct` (default 80%). Thresholds and external figures check out.
[savant] (miss: lane-open oc/subq-savant-1.4-free for 238s)
